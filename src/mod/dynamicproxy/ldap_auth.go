package dynamicproxy

import (
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

const (
	defaultLDAPUserFilter   = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))"
	DefaultLDAPAllowedGroup = "Users"
	ldapRequestTimeout      = 5 * time.Second
	ldapDirectoryPageSize   = 500
	ldapDirectoryUserLimit  = 5000
)

type ldapDebugLogFunc func(message string, err error)

type LDAPDirectoryUser struct {
	ObjectGUID  string `json:"objectGUID"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	DN          string `json:"-"`
	Enabled     bool   `json:"-"`
}

func debugLDAP(logFunc ldapDebugLogFunc, message string, err error) {
	if logFunc != nil {
		logFunc(message, err)
	}
}

func AuthenticateLDAP(settings *AuthenticationProvider, username, password string) error {
	return authenticateLDAP(settings, username, password, nil)
}

func AuthenticateLDAPWithDebug(settings *AuthenticationProvider, username, password string, debugLog func(string, error)) error {
	return authenticateLDAP(settings, username, password, debugLog)
}

func AuthenticateLDAPIdentityWithDebug(settings *AuthenticationProvider, username, password string, debugLog func(string, error)) (LDAPDirectoryUser, error) {
	return authenticateLDAPIdentity(settings, username, password, debugLog)
}

func FindLDAPDirectoryUser(settings *AuthenticationProvider, username string, debugLog func(string, error)) (LDAPDirectoryUser, error) {
	if strings.TrimSpace(username) == "" {
		return LDAPDirectoryUser{}, errors.New("directory username is required")
	}
	conn, err := openLDAPConnection(settings, debugLog)
	if err != nil {
		return LDAPDirectoryUser{}, err
	}
	defer conn.Close()

	entry, err := searchLDAPUser(conn, settings, username, debugLog)
	if err != nil {
		return LDAPDirectoryUser{}, err
	}
	user, err := ldapDirectoryUserFromEntry(entry)
	if err != nil {
		return LDAPDirectoryUser{}, err
	}
	if !user.Enabled {
		return LDAPDirectoryUser{}, errors.New("directory account is disabled")
	}
	if !ldapUserIsAllowedByGroup(user.DN, entry.GetAttributeValues("memberOf"), allowedLDAPGroup(settings)) {
		return LDAPDirectoryUser{}, fmt.Errorf("directory user is not a member of required group %q", allowedLDAPGroup(settings))
	}
	return user, nil
}

func ListLDAPDirectoryUsers(settings *AuthenticationProvider, debugLog func(string, error)) ([]LDAPDirectoryUser, error) {
	conn, err := openLDAPConnection(settings, debugLog)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	filter := strings.Replace(settings.LDAPUserFilter, "%s", "*", 1)
	pagingControl := ldap.NewControlPaging(ldapDirectoryPageSize)
	searchRequest := ldap.NewSearchRequest(
		strings.TrimSpace(settings.LDAPBaseDN),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		int(ldapRequestTimeout/time.Second),
		false,
		filter,
		[]string{"objectGUID", "sAMAccountName", "displayName", "mail", "userAccountControl", "memberOf"},
		[]ldap.Control{pagingControl},
	)

	entries := make([]*ldap.Entry, 0)
	for {
		result, err := conn.Search(searchRequest)
		if err != nil {
			debugLDAP(debugLog, "LDAP directory synchronization search failed", err)
			return nil, fmt.Errorf("search directory users: %w", err)
		}
		entries = append(entries, result.Entries...)
		if len(entries) > ldapDirectoryUserLimit {
			return nil, fmt.Errorf("directory sync exceeds the %d-user safety limit; narrow the base DN or search filter", ldapDirectoryUserLimit)
		}

		control := ldap.FindControl(result.Controls, ldap.ControlTypePaging)
		if control == nil {
			break
		}
		pagingResult, ok := control.(*ldap.ControlPaging)
		if !ok {
			return nil, errors.New("LDAP server returned an invalid paging control")
		}
		if len(pagingResult.Cookie) == 0 {
			break
		}
		if len(entries) >= ldapDirectoryUserLimit {
			return nil, fmt.Errorf("directory sync reached the %d-user safety limit; narrow the base DN or search filter", ldapDirectoryUserLimit)
		}
		pagingControl.Cookie = pagingResult.Cookie
	}

	users := make([]LDAPDirectoryUser, 0, len(entries))
	for _, entry := range entries {
		user, err := ldapDirectoryUserFromEntry(entry)
		if err != nil {
			return nil, err
		}
		if !user.Enabled || !ldapUserIsAllowedByGroup(user.DN, entry.GetAttributeValues("memberOf"), allowedLDAPGroup(settings)) {
			continue
		}
		users = append(users, user)
	}
	return users, nil
}

// ValidateLDAPSettings validates the LDAP connection and search settings before saving them.
func ValidateLDAPSettings(settings *AuthenticationProvider) error {
	if settings == nil {
		return errors.New("LDAP settings are missing")
	}

	serverURL := strings.TrimSpace(settings.LDAPServerURL)
	baseDN := strings.TrimSpace(settings.LDAPBaseDN)
	filter := settings.LDAPUserFilter
	if serverURL == "" || baseDN == "" {
		return errors.New("LDAP server URL and base DN are required")
	}

	parsedURL, err := url.Parse(serverURL)
	if err != nil || parsedURL.Hostname() == "" || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" || (parsedURL.Path != "" && parsedURL.Path != "/") {
		return errors.New("invalid LDAP server URL")
	}
	switch parsedURL.Scheme {
	case "ldaps":
		if settings.LDAPAllowInsecure {
			return errors.New("allow plaintext LDAP is only valid with ldap://")
		}
	case "ldap":
		if settings.LDAPStartTLS && settings.LDAPAllowInsecure {
			return errors.New("choose either StartTLS or plaintext LDAP, not both")
		}
		if !settings.LDAPStartTLS && !settings.LDAPAllowInsecure {
			return errors.New("use StartTLS or explicitly allow plaintext LDAP")
		}
	default:
		return errors.New("LDAP server URL must use ldap:// or ldaps://")
	}

	if strings.Count(filter, "%s") != 1 {
		return errors.New("LDAP user filter must contain exactly one %s placeholder")
	}
	if strings.TrimSpace(settings.LDAPBindDN) != "" && settings.LDAPBindPassword == "" {
		return errors.New("LDAP bind password is required when a bind DN is configured")
	}
	return nil
}

func authenticateLDAP(settings *AuthenticationProvider, username, password string, debugLog ldapDebugLogFunc) error {
	_, err := authenticateLDAPIdentityWithAdditionalGroup(settings, username, password, "", debugLog)
	return err
}

func authenticateLDAPIdentity(settings *AuthenticationProvider, username, password string, debugLog ldapDebugLogFunc) (LDAPDirectoryUser, error) {
	return authenticateLDAPIdentityWithAdditionalGroup(settings, username, password, "", debugLog)
}

func authenticateLDAPWithAdditionalGroup(settings *AuthenticationProvider, username, password, additionalGroup string, debugLog ldapDebugLogFunc) error {
	_, err := authenticateLDAPIdentityWithAdditionalGroup(settings, username, password, additionalGroup, debugLog)
	return err
}

func authenticateLDAPIdentityWithAdditionalGroup(settings *AuthenticationProvider, username, password, additionalGroup string, debugLog ldapDebugLogFunc) (LDAPDirectoryUser, error) {
	debugLDAP(debugLog, "validating LDAP settings", nil)
	if err := ValidateLDAPSettings(settings); err != nil {
		debugLDAP(debugLog, "LDAP settings validation failed", err)
		return LDAPDirectoryUser{}, err
	}
	if strings.TrimSpace(username) == "" || password == "" {
		err := errors.New("empty LDAP credentials")
		debugLDAP(debugLog, "username or user password is empty; password value redacted", err)
		return LDAPDirectoryUser{}, err
	}

	conn, err := openLDAPConnection(settings, debugLog)
	if err != nil {
		return LDAPDirectoryUser{}, err
	}
	defer conn.Close()

	entry, err := searchLDAPUser(conn, settings, username, debugLog)
	if err != nil {
		return LDAPDirectoryUser{}, err
	}

	user, err := ldapDirectoryUserFromEntry(entry)
	if err != nil {
		return LDAPDirectoryUser{}, err
	}
	if !user.Enabled {
		err = errors.New("directory account is disabled")
		debugLDAP(debugLog, "LDAP directory account is disabled", err)
		return LDAPDirectoryUser{}, err
	}
	allowedGroup := allowedLDAPGroup(settings)
	additionalGroup = strings.TrimSpace(additionalGroup)
	memberOf := entry.GetAttributeValues("memberOf")
	if !ldapUserIsAllowedByGroups(user.DN, memberOf, allowedGroup, additionalGroup) {
		if !ldapUserIsAllowedByGroup(user.DN, memberOf, allowedGroup) {
			err = fmt.Errorf("LDAP user is not a member of required group %q", allowedGroup)
			debugLDAP(debugLog, "LDAP user is not a member of the required group", err)
			return LDAPDirectoryUser{}, err
		}
		err = fmt.Errorf("LDAP user is not a member of the proxy's required group %q", additionalGroup)
		debugLDAP(debugLog, "LDAP user is not a member of the proxy's required group", err)
		return LDAPDirectoryUser{}, err
	}
	debugLDAP(debugLog, fmt.Sprintf("LDAP user is a member of required group %q", allowedGroup), nil)
	if additionalGroup != "" {
		debugLDAP(debugLog, fmt.Sprintf("LDAP user is a member of the proxy's required group %q", additionalGroup), nil)
	}
	debugLDAP(debugLog, fmt.Sprintf("binding as found user DN %q (user password value redacted)", user.DN), nil)
	if err = conn.Bind(user.DN, password); err != nil {
		debugLDAP(debugLog, "user bind failed; password value redacted", err)
		return LDAPDirectoryUser{}, fmt.Errorf("bind as LDAP user: %w", err)
	}
	debugLDAP(debugLog, "LDAP authentication succeeded", nil)
	return user, nil
}

func openLDAPConnection(settings *AuthenticationProvider, debugLog ldapDebugLogFunc) (*ldap.Conn, error) {
	debugLDAP(debugLog, "validating LDAP settings", nil)
	if err := ValidateLDAPSettings(settings); err != nil {
		debugLDAP(debugLog, "LDAP settings validation failed", err)
		return nil, err
	}

	parsedURL, _ := url.Parse(strings.TrimSpace(settings.LDAPServerURL))
	debugLDAP(debugLog, fmt.Sprintf("connecting to LDAP server %q", parsedURL.Host), nil)
	conn, err := ldap.DialURL(
		strings.TrimSpace(settings.LDAPServerURL),
		ldap.DialWithDialer(&net.Dialer{Timeout: ldapRequestTimeout}),
	)
	if err != nil {
		debugLDAP(debugLog, "LDAP connection failed", err)
		return nil, fmt.Errorf("connect to LDAP server: %w", err)
	}
	conn.SetTimeout(ldapRequestTimeout)

	if parsedURL.Scheme == "ldap" && settings.LDAPStartTLS {
		debugLDAP(debugLog, "starting TLS on LDAP connection", nil)
		if err := conn.StartTLS(&tls.Config{
			ServerName: parsedURL.Hostname(),
			MinVersion: tls.VersionTLS12,
		}); err != nil {
			debugLDAP(debugLog, "LDAP StartTLS failed", err)
			conn.Close()
			return nil, fmt.Errorf("start TLS for LDAP connection: %w", err)
		}
		debugLDAP(debugLog, "LDAP StartTLS succeeded", nil)
	} else if parsedURL.Scheme == "ldap" {
		debugLDAP(debugLog, "using plaintext LDAP as explicitly configured", nil)
	} else {
		debugLDAP(debugLog, "using LDAPS", nil)
	}

	bindDN := strings.TrimSpace(settings.LDAPBindDN)
	if bindDN != "" {
		debugLDAP(debugLog, fmt.Sprintf("binding service account DN %q (password configured: %t; value redacted)", bindDN, settings.LDAPBindPassword != ""), nil)
		if err := conn.Bind(bindDN, settings.LDAPBindPassword); err != nil {
			debugLDAP(debugLog, "service account bind failed", err)
			conn.Close()
			return nil, fmt.Errorf("bind to LDAP server: %w", err)
		}
		debugLDAP(debugLog, "service account bind succeeded", nil)
	} else {
		debugLDAP(debugLog, "no service account configured; attempting anonymous directory search", nil)
	}
	return conn, nil
}

func searchLDAPUser(conn *ldap.Conn, settings *AuthenticationProvider, username string, debugLog ldapDebugLogFunc) (*ldap.Entry, error) {
	filter := ldapUserSearchFilter(settings.LDAPUserFilter, username)
	debugLDAP(debugLog, fmt.Sprintf("searching for user %s under base DN %q", strconv.Quote(username), strings.TrimSpace(settings.LDAPBaseDN)), nil)
	searchRequest := ldap.NewSearchRequest(
		strings.TrimSpace(settings.LDAPBaseDN),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		int(ldapRequestTimeout/time.Second),
		false,
		filter,
		[]string{"objectGUID", "sAMAccountName", "displayName", "mail", "userAccountControl", "memberOf"},
		nil,
	)
	searchResult, err := conn.Search(searchRequest)
	if err != nil {
		debugLDAP(debugLog, "LDAP user search failed", err)
		return nil, fmt.Errorf("search LDAP user: %w", err)
	}
	if len(searchResult.Entries) != 1 {
		err = fmt.Errorf("LDAP user search returned %d entries; expected exactly one", len(searchResult.Entries))
		debugLDAP(debugLog, "LDAP user search did not return exactly one entry", err)
		return nil, err
	}
	return searchResult.Entries[0], nil
}

func ldapDirectoryUserFromEntry(entry *ldap.Entry) (LDAPDirectoryUser, error) {
	guid := entry.GetRawAttributeValue("objectGUID")
	username := strings.TrimSpace(entry.GetAttributeValue("sAMAccountName"))
	if len(guid) != 16 || username == "" {
		return LDAPDirectoryUser{}, errors.New("directory entry is missing a valid objectGUID or sAMAccountName")
	}
	displayName := strings.TrimSpace(entry.GetAttributeValue("displayName"))
	if displayName == "" {
		displayName = username
	}
	enabled := true
	if rawAccountControl := strings.TrimSpace(entry.GetAttributeValue("userAccountControl")); rawAccountControl != "" {
		accountControl, err := strconv.ParseUint(rawAccountControl, 10, 32)
		if err != nil {
			return LDAPDirectoryUser{}, errors.New("directory entry has an invalid userAccountControl value")
		}
		enabled = accountControl&2 == 0
	}
	return LDAPDirectoryUser{
		ObjectGUID:  hex.EncodeToString(guid),
		Username:    username,
		DisplayName: displayName,
		Email:       strings.TrimSpace(entry.GetAttributeValue("mail")),
		DN:          entry.DN,
		Enabled:     enabled,
	}, nil
}

func allowedLDAPGroup(settings *AuthenticationProvider) string {
	group := strings.TrimSpace(settings.LDAPAllowedGroup)
	if group == "" {
		return DefaultLDAPAllowedGroup
	}
	return group
}

func ldapUserIsMemberOfAllowedGroup(memberOf []string, allowedGroup string) bool {
	allowedGroup = strings.TrimSpace(allowedGroup)
	for _, groupDN := range memberOf {
		groupDN = strings.TrimSpace(groupDN)
		if strings.EqualFold(groupDN, allowedGroup) {
			return true
		}
		parsedDN, err := ldap.ParseDN(groupDN)
		if err != nil {
			continue
		}
		if len(parsedDN.RDNs) == 0 {
			continue
		}
		for _, attribute := range parsedDN.RDNs[0].Attributes {
			if strings.EqualFold(attribute.Type, "CN") && strings.EqualFold(attribute.Value, allowedGroup) {
				return true
			}
		}
	}
	return false
}

func ldapUserIsAllowedByGroup(userDN string, memberOf []string, allowedGroup string) bool {
	if strings.EqualFold(strings.TrimSpace(allowedGroup), "Users") && ldapUserIsInContainer(userDN, "Users") {
		return true
	}
	return ldapUserIsMemberOfAllowedGroup(memberOf, allowedGroup)
}

func ldapUserIsAllowedByGroups(userDN string, memberOf []string, realmGroup, additionalGroup string) bool {
	if !ldapUserIsAllowedByGroup(userDN, memberOf, realmGroup) {
		return false
	}
	additionalGroup = strings.TrimSpace(additionalGroup)
	return additionalGroup == "" || ldapUserIsMemberOfAllowedGroup(memberOf, additionalGroup)
}

func ldapUserIsInContainer(userDN, containerName string) bool {
	parsedDN, err := ldap.ParseDN(userDN)
	if err != nil || len(parsedDN.RDNs) < 2 {
		return false
	}
	for _, rdn := range parsedDN.RDNs[1:] {
		for _, attribute := range rdn.Attributes {
			if (strings.EqualFold(attribute.Type, "CN") || strings.EqualFold(attribute.Type, "OU")) &&
				strings.EqualFold(attribute.Value, containerName) {
				return true
			}
		}
	}
	return false
}

func ldapUserSearchFilter(filter, username string) string {
	return strings.Replace(filter, "%s", ldap.EscapeFilter(username), 1)
}
