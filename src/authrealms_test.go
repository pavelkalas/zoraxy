package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/info/logger"
)

func TestProvisionDirectoryAccountHasNoAccessByDefault(t *testing.T) {
	dir, err := os.MkdirTemp("", "zoraxy-directory-provision")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	db, err := database.NewDatabase(filepath.Join(dir, "test.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	systemLogger, err := logger.NewLogger("realm-provision-test", dir)
	if err != nil {
		t.Fatal(err)
	}
	agent := auth.NewAuthenticationAgent(
		"realm-provision-test",
		[]byte("0123456789abcdef0123456789abcdef"),
		db,
		false,
		systemLogger,
		func(http.ResponseWriter, *http.Request) {},
	)
	link := &auth.UserRealmLink{
		RealmID:             "ldap-test",
		DirectoryUsername:   "alice.ad",
		DirectoryObjectGUID: "00112233445566778899aabbccddeeff",
	}

	if err := provisionDirectoryAccount(agent, "alice", "alice@example.com", link); err != nil {
		t.Fatal(err)
	}
	if agent.GetUserRole("alice") != directoryPendingRoleName {
		t.Fatalf("new directory user has role %q, want %q", agent.GetUserRole("alice"), directoryPendingRoleName)
	}
	if permissions := agent.GetUserPermissions("alice"); len(permissions) != 0 {
		t.Fatalf("new directory user unexpectedly has permissions: %v", permissions)
	}
	if agent.UserCanAccessDomain("alice", "app.example.com") || agent.GetUserDomainsAll("alice") {
		t.Fatal("new directory user unexpectedly has proxy access")
	}
	savedLink, err := agent.GetUserRealmLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	if savedLink == nil || savedLink.DirectoryObjectGUID != link.DirectoryObjectGUID {
		t.Fatalf("directory identity was not linked: %+v", savedLink)
	}

	if err := provisionDirectoryAccount(agent, "alice", "alice@example.com", link); err == nil {
		t.Fatal("provisioning must not overwrite an existing local account")
	}
	if !agent.UserExists("alice") {
		t.Fatal("duplicate provisioning removed the existing local account")
	}
}

func TestAuthenticationRealmStoreCRUDAndDefaults(t *testing.T) {
	dir, err := os.MkdirTemp("", "zoraxy-auth-realms")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	db, err := database.NewDatabase(filepath.Join(dir, "test.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	store, err := newAuthenticationRealmStore(db)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.save(authenticationRealm{
		Name: "Local directory",
		Provider: dynamicproxy.AuthenticationProvider{
			LDAPServerURL:    "ldaps://dc.example.com:636",
			LDAPBaseDN:       "DC=example,DC=com",
			LDAPBindDN:       "CN=zoraxy,CN=Users,DC=example,DC=com",
			LDAPBindPassword: "service-account-secret",
			LDAPUserFilter:   "(&(objectClass=user)(sAMAccountName=%s))",
		},
	})
	if err != nil {
		t.Fatalf("save realm: %v", err)
	}
	if id == "" || id == localAccountRealmID {
		t.Fatalf("unexpected realm ID %q", id)
	}
	_, defaultID, err := store.listWithDefault()
	if err != nil {
		t.Fatal(err)
	}
	if defaultID != localAccountRealmID {
		t.Fatalf("initial default realm = %q, want %q", defaultID, localAccountRealmID)
	}
	realm, err := store.get(id)
	if err != nil {
		t.Fatalf("get realm: %v", err)
	}
	if realm.Name != "Local directory" || realm.Provider.LDAPAllowedGroup != dynamicproxy.DefaultLDAPAllowedGroup {
		t.Fatalf("realm fields/default group not persisted: %+v", realm)
	}
	responseJSON, err := json.Marshal(realmResponse(*realm))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(responseJSON), "service-account-secret") || strings.Contains(string(responseJSON), "ldapBindPassword") {
		t.Fatal("realm API response must not expose the service account password")
	}
	if err := store.setDefaultRealmID(id); err != nil {
		t.Fatalf("set default realm: %v", err)
	}
	realms, defaultID, err := store.listWithDefault()
	if err != nil {
		t.Fatal(err)
	}
	if defaultID != id {
		t.Fatalf("default realm = %q, want %q", defaultID, id)
	}
	options := buildAuthenticationRealmOptions(realms, defaultID)
	if len(options) != 2 || !options[1].IsDefault || options[0].IsDefault {
		t.Fatalf("default realm was not marked correctly in login options: %+v", options)
	}
	if err := store.setDefaultRealmID("missing-realm"); err == nil {
		t.Fatal("setting a nonexistent default realm should fail")
	}
	if _, err := store.save(authenticationRealm{
		Name: "local DIRECTORY",
		Provider: dynamicproxy.AuthenticationProvider{
			LDAPServerURL:  "ldaps://dc.example.com:636",
			LDAPBaseDN:     "DC=example,DC=com",
			LDAPUserFilter: "(&(objectClass=user)(sAMAccountName=%s))",
		},
	}); err == nil {
		t.Fatal("duplicate realm names should be rejected")
	}
	if err := store.delete(id); err != nil {
		t.Fatalf("delete realm: %v", err)
	}
	if _, err := store.get(id); err == nil {
		t.Fatal("deleted realm should not be found")
	}
	_, defaultID, err = store.listWithDefault()
	if err != nil {
		t.Fatal(err)
	}
	if defaultID != localAccountRealmID {
		t.Fatalf("deleting the default realm should restore Local account, got %q", defaultID)
	}
}
