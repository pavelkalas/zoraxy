package dynamicproxy

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ldap "github.com/go-ldap/ldap/v3"
)

func validLDAPSettings() *AuthenticationProvider {
	return &AuthenticationProvider{
		LDAPServerURL:  "ldaps://dc.example.com:636",
		LDAPBaseDN:     "DC=example,DC=com",
		LDAPUserFilter: defaultLDAPUserFilter,
	}
}

func TestValidateLDAPSettingsRequiresEncryptedConnection(t *testing.T) {
	if err := ValidateLDAPSettings(&AuthenticationProvider{}); err == nil {
		t.Fatal("empty LDAP configuration should not be enabled as an authentication method")
	}

	settings := validLDAPSettings()
	if err := ValidateLDAPSettings(settings); err != nil {
		t.Fatalf("valid LDAPS settings rejected: %v", err)
	}

	settings.LDAPAllowInsecure = true
	if err := ValidateLDAPSettings(settings); err == nil {
		t.Fatal("plaintext LDAP opt-in should not be accepted with ldaps://")
	}
	settings.LDAPAllowInsecure = false

	settings.LDAPServerURL = "ldap://dc.example.com:389"
	if err := ValidateLDAPSettings(settings); err == nil {
		t.Fatal("plaintext LDAP connection without explicit opt-in should be rejected")
	}

	settings.LDAPAllowInsecure = true
	if err := ValidateLDAPSettings(settings); err != nil {
		t.Fatalf("explicitly allowed plaintext LDAP settings rejected: %v", err)
	}

	settings.LDAPAllowInsecure = false
	settings.LDAPStartTLS = true
	if err := ValidateLDAPSettings(settings); err != nil {
		t.Fatalf("LDAP with StartTLS settings rejected: %v", err)
	}

	settings.LDAPAllowInsecure = true
	if err := ValidateLDAPSettings(settings); err == nil {
		t.Fatal("StartTLS and plaintext LDAP options should not be enabled together")
	}
}

func TestValidateLDAPSettingsRequiresSingleUsernamePlaceholder(t *testing.T) {
	settings := validLDAPSettings()
	settings.LDAPUserFilter = "(sAMAccountName=admin)"
	if err := ValidateLDAPSettings(settings); err == nil {
		t.Fatal("filter without a username placeholder should be rejected")
	}

	settings.LDAPUserFilter = "(|(uid=%s)(sAMAccountName=%s))"
	if err := ValidateLDAPSettings(settings); err == nil {
		t.Fatal("filter with multiple username placeholders should be rejected")
	}
}

func TestValidateLDAPSettingsRequiresServiceBindPassword(t *testing.T) {
	settings := validLDAPSettings()
	settings.LDAPBindDN = "CN=zoraxy,OU=Service Accounts,DC=example,DC=com"
	if err := ValidateLDAPSettings(settings); err == nil {
		t.Fatal("service bind DN without password should be rejected")
	}

	settings.LDAPBindPassword = "secret"
	if err := ValidateLDAPSettings(settings); err != nil {
		t.Fatalf("service bind credentials should be accepted: %v", err)
	}
}

func TestLDAPUserSearchFilterEscapesUsername(t *testing.T) {
	got := ldapUserSearchFilter("(sAMAccountName=%s)", "a*(b)")
	want := `(sAMAccountName=a\2a\28b\29)`
	if got != want {
		t.Fatalf("search filter = %q, want %q", got, want)
	}
}

func TestLDAPDirectoryUserFromEntryUsesStableObjectGUID(t *testing.T) {
	rawGUID := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	entry := &ldap.Entry{
		DN: "CN=Alice,OU=Staff,DC=example,DC=com",
		Attributes: []*ldap.EntryAttribute{
			{Name: "objectGUID", ByteValues: [][]byte{rawGUID}},
			{Name: "sAMAccountName", Values: []string{"alice"}},
			{Name: "displayName", Values: []string{"Alice Example"}},
			{Name: "mail", Values: []string{"alice@example.com"}},
			{Name: "userAccountControl", Values: []string{"512"}},
		},
	}

	user, err := ldapDirectoryUserFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	if user.ObjectGUID != hex.EncodeToString(rawGUID) || user.Username != "alice" ||
		user.DisplayName != "Alice Example" || user.Email != "alice@example.com" || !user.Enabled {
		t.Fatalf("unexpected directory identity: %+v", user)
	}
}

func TestLDAPDirectoryUserFromEntryRejectsDisabledOrMalformedAccounts(t *testing.T) {
	rawGUID := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	entry := &ldap.Entry{
		DN: "CN=Alice,OU=Staff,DC=example,DC=com",
		Attributes: []*ldap.EntryAttribute{
			{Name: "objectGUID", ByteValues: [][]byte{rawGUID}},
			{Name: "sAMAccountName", Values: []string{"alice"}},
			{Name: "userAccountControl", Values: []string{"514"}},
		},
	}
	user, err := ldapDirectoryUserFromEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	if user.Enabled {
		t.Fatal("disabled directory account was marked enabled")
	}

	entry.Attributes[0].ByteValues[0] = rawGUID[:8]
	if _, err := ldapDirectoryUserFromEntry(entry); err == nil {
		t.Fatal("malformed objectGUID should be rejected")
	}
}

func TestLDAPUserIsMemberOfAllowedGroup(t *testing.T) {
	membership := []string{
		"CN=Domain Users,CN=Users,DC=example,DC=com",
		"CN=Zoraxy Access,OU=Groups,DC=example,DC=com",
	}
	if !ldapUserIsMemberOfAllowedGroup(membership, "Domain Users") {
		t.Fatal("group CN should match the user's memberOf DN")
	}
	if !ldapUserIsMemberOfAllowedGroup(membership, "CN=Zoraxy Access,OU=Groups,DC=example,DC=com") {
		t.Fatal("full group DN should match the user's memberOf DN")
	}
	if ldapUserIsMemberOfAllowedGroup(membership, "Administrators") {
		t.Fatal("non-member group should not match")
	}
	if ldapUserIsMemberOfAllowedGroup([]string{"CN=Other,CN=AppUsers,DC=example,DC=com"}, "AppUsers") {
		t.Fatal("a parent CN must not be mistaken for the member group")
	}
}

func TestLDAPAllowedGroupDefaultsToUsersContainer(t *testing.T) {
	if !ldapUserIsAllowedByGroup("CN=alice,CN=Users,DC=example,DC=com", nil, DefaultLDAPAllowedGroup) {
		t.Fatal("a user in the default Users container should be allowed")
	}
	if ldapUserIsAllowedByGroup("CN=alice,OU=Staff,DC=example,DC=com", nil, DefaultLDAPAllowedGroup) {
		t.Fatal("a user outside the default Users container should not be allowed by default")
	}
	if !ldapUserIsAllowedByGroup("CN=alice,OU=Staff,DC=example,DC=com", []string{"CN=ProxyUsers,CN=Users,DC=example,DC=com"}, "ProxyUsers") {
		t.Fatal("custom group membership should allow a user outside the default container")
	}
}

func TestLDAPProxyAllowedGroupIsAdditionalConstraint(t *testing.T) {
	userDN := "CN=alice,OU=Staff,DC=example,DC=com"
	realmMembership := []string{"CN=RealmUsers,OU=Groups,DC=example,DC=com"}
	if !ldapUserIsAllowedByGroups(userDN, realmMembership, "RealmUsers", "") {
		t.Fatal("proxy without an additional group should use only the realm group")
	}
	if ldapUserIsAllowedByGroups(userDN, realmMembership, "RealmUsers", "AppUsers") {
		t.Fatal("proxy additional group must also be satisfied")
	}
	bothMemberships := append(realmMembership, "CN=AppUsers,OU=Groups,DC=example,DC=com")
	if !ldapUserIsAllowedByGroups(userDN, bothMemberships, "RealmUsers", "AppUsers") {
		t.Fatal("user belonging to both the realm and proxy groups should be allowed")
	}
}

func TestHandleLDAPAuthFailsClosedWhenConfigurationIsInvalid(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "password")
	recorder := httptest.NewRecorder()
	settings := validLDAPSettings()
	settings.LDAPServerURL = "ldap://dc.example.com:389"

	err := handleLDAPAuth(recorder, req, settings, nil)
	if err == nil {
		t.Fatal("request with incomplete LDAP settings should be rejected")
	}
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("response status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
	if recorder.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("unauthorized response should contain a Basic challenge")
	}
	if req.Header.Get("X-Remote-User") != "" {
		t.Fatal("failed authentication must not set X-Remote-User")
	}
}

func TestLDAPDebugRedactsUserPassword(t *testing.T) {
	const userPassword = "user-password-must-not-be-logged"
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("test-user", userPassword)
	recorder := httptest.NewRecorder()
	settings := validLDAPSettings()
	settings.LDAPServerURL = "http://not-an-ldap-server"

	var debugOutput strings.Builder
	debugLog := func(message string, err error) {
		debugOutput.WriteString(message)
		if err != nil {
			debugOutput.WriteString(err.Error())
		}
		debugOutput.WriteByte('\n')
	}

	if err := handleLDAPAuth(recorder, req, settings, debugLog); err == nil {
		t.Fatal("invalid LDAP settings should fail authentication")
	}
	if strings.Contains(debugOutput.String(), userPassword) {
		t.Fatal("LDAP debug output must not contain the Basic Authentication password")
	}
	if !strings.Contains(debugOutput.String(), `"test-user"`) {
		t.Fatal("LDAP debug output should include the quoted username")
	}
}
