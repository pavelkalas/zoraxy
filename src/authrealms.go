package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	authRealmsTable     = "auth_realms"
	localAccountRealmID = "local"
	ldapRealmKeyPrefix  = "realm/"
	defaultRealmKey     = "default-login-realm"
)

type authenticationRealm struct {
	ID       string                              `json:"id"`
	Name     string                              `json:"name"`
	Provider dynamicproxy.AuthenticationProvider `json:"provider"`
}

type authenticationRealmStore struct {
	db *database.Database
	mu sync.RWMutex
}

var authRealms *authenticationRealmStore

func newAuthenticationRealmStore(db *database.Database) (*authenticationRealmStore, error) {
	if err := db.NewTable(authRealmsTable); err != nil {
		return nil, err
	}
	return &authenticationRealmStore{db: db}, nil
}

func (s *authenticationRealmStore) get(id string) (*authenticationRealm, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if id == "" || id == localAccountRealmID {
		return nil, errors.New("directory realm not found")
	}
	if !s.db.KeyExists(authRealmsTable, ldapRealmKeyPrefix+id) {
		return nil, errors.New("directory realm not found")
	}
	var realm authenticationRealm
	if err := s.db.Read(authRealmsTable, ldapRealmKeyPrefix+id, &realm); err != nil {
		return nil, errors.New("directory realm not found")
	}
	return &realm, nil
}

func (s *authenticationRealmStore) listLocked() ([]authenticationRealm, error) {
	entries, err := s.db.ListTable(authRealmsTable)
	if err != nil {
		return nil, err
	}
	realms := make([]authenticationRealm, 0, len(entries))
	for _, entry := range entries {
		if len(entry) < 2 || !strings.HasPrefix(string(entry[0]), ldapRealmKeyPrefix) {
			continue
		}
		var realm authenticationRealm
		if err := json.Unmarshal(entry[1], &realm); err != nil {
			continue
		}
		if realm.ID == "" || realm.Name == "" {
			continue
		}
		realms = append(realms, realm)
	}
	sort.Slice(realms, func(i, j int) bool {
		return strings.ToLower(realms[i].Name) < strings.ToLower(realms[j].Name)
	})
	return realms, nil
}

func (s *authenticationRealmStore) list() ([]authenticationRealm, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listLocked()
}

func (s *authenticationRealmStore) listWithDefault() ([]authenticationRealm, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	defaultID, err := s.defaultRealmIDLocked()
	if err != nil {
		return nil, "", err
	}
	realms, err := s.listLocked()
	return realms, defaultID, err
}

func (s *authenticationRealmStore) defaultRealmIDLocked() (string, error) {
	if !s.db.KeyExists(authRealmsTable, defaultRealmKey) {
		return localAccountRealmID, nil
	}
	var id string
	if err := s.db.Read(authRealmsTable, defaultRealmKey, &id); err != nil {
		return "", err
	}
	id = strings.TrimSpace(id)
	if id == localAccountRealmID {
		return id, nil
	}
	if id == "" || !s.db.KeyExists(authRealmsTable, ldapRealmKeyPrefix+id) {
		return "", errors.New("configured default directory realm does not exist")
	}
	return id, nil
}

func (s *authenticationRealmStore) setDefaultRealmID(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("a default realm must be selected")
	}
	if id != localAccountRealmID {
		if !s.db.KeyExists(authRealmsTable, ldapRealmKeyPrefix+id) {
			return errors.New("selected default directory realm does not exist")
		}
		var realm authenticationRealm
		if err := s.db.Read(authRealmsTable, ldapRealmKeyPrefix+id, &realm); err != nil {
			return err
		}
		if realm.ID != id || realm.Name == "" {
			return errors.New("selected default directory realm is invalid")
		}
	}
	return s.db.Write(authRealmsTable, defaultRealmKey, id)
}

func (s *authenticationRealmStore) save(realm authenticationRealm) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	realm.ID = strings.TrimSpace(realm.ID)
	realm.Name = strings.TrimSpace(realm.Name)
	if realm.Name == "" {
		return "", errors.New("realm name is required")
	}
	if strings.EqualFold(realm.ID, localAccountRealmID) {
		return "", errors.New("the built-in Local account realm cannot be changed")
	}
	if realm.ID == "" {
		var err error
		realm.ID, err = newAuthenticationRealmID()
		if err != nil {
			return "", err
		}
	}

	realms, err := s.listLocked()
	if err != nil {
		return "", err
	}
	for _, existing := range realms {
		if existing.ID != realm.ID && strings.EqualFold(existing.Name, realm.Name) {
			return "", errors.New("a realm with this name already exists")
		}
	}

	realm.Provider.LDAPServerURL = strings.TrimSpace(realm.Provider.LDAPServerURL)
	realm.Provider.LDAPBaseDN = strings.TrimSpace(realm.Provider.LDAPBaseDN)
	realm.Provider.LDAPBindDN = strings.TrimSpace(realm.Provider.LDAPBindDN)
	realm.Provider.LDAPUserFilter = strings.TrimSpace(realm.Provider.LDAPUserFilter)
	realm.Provider.LDAPAllowedGroup = strings.TrimSpace(realm.Provider.LDAPAllowedGroup)
	if realm.Provider.LDAPUserFilter == "" {
		realm.Provider.LDAPUserFilter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))"
	}
	if realm.Provider.LDAPAllowedGroup == "" {
		realm.Provider.LDAPAllowedGroup = dynamicproxy.DefaultLDAPAllowedGroup
	}
	if err := dynamicproxy.ValidateLDAPSettings(&realm.Provider); err != nil {
		return "", err
	}
	if err := s.db.Write(authRealmsTable, ldapRealmKeyPrefix+realm.ID, realm); err != nil {
		return "", err
	}
	return realm.ID, nil
}

func (s *authenticationRealmStore) delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || id == localAccountRealmID {
		return errors.New("the built-in Local account realm cannot be deleted")
	}
	if !s.db.KeyExists(authRealmsTable, ldapRealmKeyPrefix+id) {
		return errors.New("directory realm not found")
	}
	defaultID, err := s.defaultRealmIDLocked()
	if err != nil {
		return err
	}
	if defaultID == id {
		if err := s.db.Write(authRealmsTable, defaultRealmKey, localAccountRealmID); err != nil {
			return err
		}
	}
	return s.db.Delete(authRealmsTable, ldapRealmKeyPrefix+id)
}

func newAuthenticationRealmID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "ldap-" + hex.EncodeToString(raw), nil
}

func resolveLDAPRealmSettings(id string) (*dynamicproxy.AuthenticationProvider, error) {
	if authRealms == nil {
		return nil, errors.New("directory realm store is unavailable")
	}
	realm, err := authRealms.get(id)
	if err != nil {
		return nil, err
	}
	return &realm.Provider, nil
}

type authenticationRealmOption struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	IsDefault bool   `json:"isDefault"`
}

func listAuthenticationRealmOptions() ([]authenticationRealmOption, error) {
	if authRealms == nil {
		return buildAuthenticationRealmOptions(nil, localAccountRealmID), nil
	}
	realms, defaultID, err := authRealms.listWithDefault()
	if err != nil {
		return nil, err
	}
	return buildAuthenticationRealmOptions(realms, defaultID), nil
}

func buildAuthenticationRealmOptions(realms []authenticationRealm, defaultID string) []authenticationRealmOption {
	options := []authenticationRealmOption{{
		ID:        localAccountRealmID,
		Name:      "Local account",
		Type:      "local",
		IsDefault: defaultID == localAccountRealmID,
	}}
	for _, realm := range realms {
		options = append(options, authenticationRealmOption{
			ID:        realm.ID,
			Name:      realm.Name,
			Type:      "ldap",
			IsDefault: realm.ID == defaultID,
		})
	}
	return options
}

func HandleAuthenticationRealmOptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	options, err := listAuthenticationRealmOptions()
	if err != nil {
		utils.SendErrorResponse(w, "Unable to load authentication realms")
		return
	}
	js, err := json.Marshal(options)
	if err != nil {
		utils.SendErrorResponse(w, "Unable to marshal authentication realms")
		return
	}
	utils.SendJSONResponse(w, string(js))
}

func HandleAuthenticationRealmLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	username, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Username not defined or empty.")
		return
	}
	password, err := utils.PostPara(r, "password")
	if err != nil {
		utils.SendErrorResponse(w, "Password not defined or empty.")
		return
	}

	realmID := strings.TrimSpace(r.FormValue("realmID"))
	if realmID == "" {
		realmID = localAccountRealmID
	}
	if realmID == localAccountRealmID {
		link, err := authAgent.GetUserRealmLink(username)
		if err != nil {
			utils.SendErrorResponse(w, "Unable to validate account login")
			return
		}
		if link != nil {
			utils.SendErrorResponse(w, "This account must sign in through its linked directory realm")
			return
		}
		authAgent.HandleLogin(w, r)
		return
	}

	provider, err := resolveLDAPRealmSettings(realmID)
	if err != nil {
		utils.SendErrorResponse(w, "Invalid username, password, or realm")
		return
	}
	debugLDAPLogin := func(message string, originalError error) {
		if provider.LDAPDebug {
			authAgent.Logger.PrintAndLog("ldap-auth-debug", "control-panel realm "+realmID+": "+message, originalError)
		}
	}
	directoryUser, err := dynamicproxy.AuthenticateLDAPIdentityWithDebug(provider, username, password, debugLDAPLogin)
	if err != nil {
		authAgent.Logger.PrintAndLog("auth", "directory login rejected for realm "+realmID, err)
		utils.SendErrorResponse(w, "Invalid username, password, or realm")
		return
	}
	localUsername, link, err := authAgent.FindUserByRealmIdentity(realmID, directoryUser.ObjectGUID, directoryUser.Username)
	if err != nil {
		utils.SendErrorResponse(w, "Unable to resolve the linked Zoraxy account")
		return
	}
	if link == nil {
		utils.SendErrorResponse(w, "This directory account has not been synced and linked to a Zoraxy account")
		return
	}
	if link.DirectoryObjectGUID == "" {
		link.DirectoryObjectGUID = directoryUser.ObjectGUID
		link.DirectoryUsername = directoryUser.Username
		if err := authAgent.SetUserRealmLink(localUsername, link); err != nil {
			utils.SendErrorResponse(w, "Unable to migrate the linked directory identity")
			return
		}
	}

	rememberMe := r.FormValue("rmbme") == "true"
	authAgent.LoginUserByRequestInRealm(w, r, localUsername, rememberMe, realmID)
	authAgent.Logger.PrintAndLog("auth", localUsername+" logged in through directory realm "+realmID, nil)
	utils.SendOK(w)
}

type authenticationRealmResponse struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	LDAPServerURL     string `json:"ldapServerURL"`
	LDAPStartTLS      bool   `json:"ldapStartTLS"`
	LDAPAllowInsecure bool   `json:"ldapAllowInsecure"`
	LDAPDebug         bool   `json:"ldapDebug"`
	LDAPBaseDN        string `json:"ldapBaseDN"`
	LDAPBindDN        string `json:"ldapBindDN"`
	LDAPAllowedGroup  string `json:"ldapAllowedGroup"`
	LDAPUserFilter    string `json:"ldapUserFilter"`
	HasBindPassword   bool   `json:"hasBindPassword"`
}

func realmResponse(realm authenticationRealm) authenticationRealmResponse {
	return authenticationRealmResponse{
		ID:                realm.ID,
		Name:              realm.Name,
		LDAPServerURL:     realm.Provider.LDAPServerURL,
		LDAPStartTLS:      realm.Provider.LDAPStartTLS,
		LDAPAllowInsecure: realm.Provider.LDAPAllowInsecure,
		LDAPDebug:         realm.Provider.LDAPDebug,
		LDAPBaseDN:        realm.Provider.LDAPBaseDN,
		LDAPBindDN:        realm.Provider.LDAPBindDN,
		LDAPAllowedGroup:  realm.Provider.LDAPAllowedGroup,
		LDAPUserFilter:    realm.Provider.LDAPUserFilter,
		HasBindPassword:   realm.Provider.LDAPBindPassword != "",
	}
}

func RegisterAuthenticationRealmAPIs(router *auth.RouterDef) {
	router.HandleFunc("/api/realms/list", handleAuthenticationRealmList)
	router.HandleFunc("/api/realms/save", handleAuthenticationRealmSave)
	router.HandleFunc("/api/realms/delete", handleAuthenticationRealmDelete)
	router.HandleFunc("/api/realms/default", handleAuthenticationRealmSetDefault)
	router.HandleFunc("/api/realms/users", handleAuthenticationRealmDirectoryUsers)
	router.HandleFunc("/api/realms/linkUser", handleAuthenticationRealmLinkUser)
	router.HandleFunc("/api/realms/provisionUser", handleAuthenticationRealmProvisionUser)
}

type authenticationRealmDirectoryUser struct {
	ObjectGUID          string `json:"objectGUID"`
	Username            string `json:"username"`
	DisplayName         string `json:"displayName"`
	Email               string `json:"email"`
	LinkedLocalUsername string `json:"linkedLocalUsername,omitempty"`
}

type authenticationRealmDirectoryUsersResponse struct {
	Users         []authenticationRealmDirectoryUser `json:"users"`
	LocalAccounts []authenticationRealmLocalAccount  `json:"localAccounts"`
}

type authenticationRealmLocalAccount struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

func requireRealmUserManagement(w http.ResponseWriter, r *http.Request) bool {
	username, err := authAgent.GetUsernameFromRequest(r)
	if err != nil {
		utils.SendErrorResponse(w, "user not logged in")
		return false
	}
	if !authAgent.UserTabAllowed(username, auth.PermissionUsers) {
		utils.SendErrorResponse(w, "user management permission is required to link or create directory accounts")
		return false
	}
	return true
}

func realmLDAPDebugLogger(realmID string, provider *dynamicproxy.AuthenticationProvider) func(string, error) {
	return func(message string, originalError error) {
		if provider != nil && provider.LDAPDebug && authAgent != nil && authAgent.Logger != nil {
			authAgent.Logger.PrintAndLog("ldap-auth-debug", "realm "+realmID+" directory sync: "+message, originalError)
		}
	}
}

func handleAuthenticationRealmDirectoryUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRealmUserManagement(w, r) {
		return
	}
	realmID := strings.TrimSpace(r.URL.Query().Get("realmID"))
	provider, err := resolveLDAPRealmSettings(realmID)
	if err != nil {
		utils.SendErrorResponse(w, "Selected directory realm does not exist")
		return
	}
	directoryUsers, err := dynamicproxy.ListLDAPDirectoryUsers(provider, realmLDAPDebugLogger(realmID, provider))
	if err != nil {
		utils.SendErrorResponse(w, "Unable to sync directory users: "+err.Error())
		return
	}

	linkedByGUID := make(map[string]string)
	legacyLinksByUsername := make(map[string]string)
	localAccounts := make([]authenticationRealmLocalAccount, 0)
	localUsernames := authAgent.ListUsers()
	for _, localUsername := range localUsernames {
		link, err := authAgent.GetUserRealmLink(localUsername)
		if err != nil {
			utils.SendErrorResponse(w, "Unable to read existing directory account links")
			return
		}
		if link != nil && strings.EqualFold(link.RealmID, realmID) {
			if link.DirectoryObjectGUID != "" {
				linkedByGUID[strings.ToLower(link.DirectoryObjectGUID)] = localUsername
			} else {
				legacyLinksByUsername[strings.ToLower(link.DirectoryUsername)] = localUsername
			}
		}
		localAccounts = append(localAccounts, authenticationRealmLocalAccount{
			Username: localUsername,
			Role:     authAgent.GetUserRole(localUsername),
		})
	}

	users := make([]authenticationRealmDirectoryUser, 0, len(directoryUsers))
	for _, directoryUser := range directoryUsers {
		localUsername := linkedByGUID[strings.ToLower(directoryUser.ObjectGUID)]
		if localUsername == "" {
			localUsername = legacyLinksByUsername[strings.ToLower(directoryUser.Username)]
		}
		users = append(users, authenticationRealmDirectoryUser{
			ObjectGUID:          directoryUser.ObjectGUID,
			Username:            directoryUser.Username,
			DisplayName:         directoryUser.DisplayName,
			Email:               directoryUser.Email,
			LinkedLocalUsername: localUsername,
		})
	}
	sort.Slice(users, func(i, j int) bool {
		return strings.ToLower(users[i].Username) < strings.ToLower(users[j].Username)
	})
	response := authenticationRealmDirectoryUsersResponse{
		Users:         users,
		LocalAccounts: localAccounts,
	}
	js, err := json.Marshal(response)
	if err != nil {
		utils.SendErrorResponse(w, "Unable to marshal directory users")
		return
	}
	utils.SendJSONResponse(w, string(js))
}

func verifiedRealmDirectoryUser(realmID, directoryUsername, expectedGUID string) (dynamicproxy.LDAPDirectoryUser, error) {
	provider, err := resolveLDAPRealmSettings(realmID)
	if err != nil {
		return dynamicproxy.LDAPDirectoryUser{}, errors.New("selected directory realm does not exist")
	}
	user, err := dynamicproxy.FindLDAPDirectoryUser(provider, directoryUsername, realmLDAPDebugLogger(realmID, provider))
	if err != nil {
		return dynamicproxy.LDAPDirectoryUser{}, errors.New("directory account is unavailable or not allowed by this realm")
	}
	if expectedGUID == "" || !strings.EqualFold(user.ObjectGUID, expectedGUID) {
		return dynamicproxy.LDAPDirectoryUser{}, errors.New("directory account changed since the user list was loaded; sync the realm again")
	}
	return user, nil
}

func handleAuthenticationRealmLinkUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRealmUserManagement(w, r) {
		return
	}
	realmID := strings.TrimSpace(r.FormValue("realmID"))
	localUsername := strings.TrimSpace(r.FormValue("localUsername"))
	if !authAgent.UserExists(localUsername) {
		utils.SendErrorResponse(w, "selected Zoraxy account does not exist")
		return
	}
	directoryUser, err := verifiedRealmDirectoryUser(
		realmID,
		strings.TrimSpace(r.FormValue("directoryUsername")),
		strings.TrimSpace(r.FormValue("objectGUID")),
	)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	link := &auth.UserRealmLink{
		RealmID:             realmID,
		DirectoryUsername:   directoryUser.Username,
		DirectoryObjectGUID: directoryUser.ObjectGUID,
	}
	if err := authAgent.SetUserRealmLink(localUsername, link); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	actor, _ := authAgent.GetUsernameFromRequest(r)
	authAgent.Logger.PrintAndLog("auth", "Admin "+actor+" linked directory account "+directoryUser.Username+" to Zoraxy account "+localUsername+" in realm "+realmID, nil)
	utils.SendOK(w)
}

const directoryPendingRoleName = "directory-pending"

func ensureDirectoryPendingRole(agent *auth.AuthAgent) error {
	if agent.RoleExists(directoryPendingRoleName) {
		return nil
	}
	return agent.SaveRole(&auth.Role{
		Name:        directoryPendingRoleName,
		Description: "New directory accounts awaiting explicit permissions",
		Permissions: []string{},
	})
}

func newOpaqueDirectoryPassword() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return hex.EncodeToString(secret), nil
}

func rollbackDirectoryAccount(agent *auth.AuthAgent, username string, cause error) error {
	if err := agent.UnregisterUser(username); err != nil {
		return fmt.Errorf("%w (account rollback failed: %v)", cause, err)
	}
	return cause
}

func provisionDirectoryAccount(agent *auth.AuthAgent, localUsername, email string, link *auth.UserRealmLink) error {
	if agent.UserExists(localUsername) {
		return errors.New("Zoraxy account already exists; choose Link existing account instead")
	}
	if err := ensureDirectoryPendingRole(agent); err != nil {
		return fmt.Errorf("create the no-permission directory role: %w", err)
	}
	opaquePassword, err := newOpaqueDirectoryPassword()
	if err != nil {
		return fmt.Errorf("create the external account: %w", err)
	}
	if err := agent.CreateUserAccountFull(localUsername, opaquePassword, email, directoryPendingRoleName, false); err != nil {
		return err
	}
	if err := agent.SetUserDomains(localUsername, []string{}); err != nil {
		return rollbackDirectoryAccount(agent, localUsername, err)
	}
	if err := agent.SetUserDomainsAll(localUsername, false); err != nil {
		return rollbackDirectoryAccount(agent, localUsername, err)
	}
	permissions := make(map[string]auth.TabPermission, len(auth.AllPermissions))
	for _, permission := range auth.AllPermissions {
		permissions[permission] = auth.TabPermission{Allow: false, ViewOnly: false}
	}
	if err := agent.SetUserTabPermissions(localUsername, permissions); err != nil {
		return rollbackDirectoryAccount(agent, localUsername, err)
	}
	if err := agent.SetUserRealmLink(localUsername, link); err != nil {
		return rollbackDirectoryAccount(agent, localUsername, err)
	}
	return nil
}

func handleAuthenticationRealmProvisionUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRealmUserManagement(w, r) {
		return
	}
	realmID := strings.TrimSpace(r.FormValue("realmID"))
	directoryUser, err := verifiedRealmDirectoryUser(
		realmID,
		strings.TrimSpace(r.FormValue("directoryUsername")),
		strings.TrimSpace(r.FormValue("objectGUID")),
	)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	localUsername := strings.TrimSpace(r.FormValue("localUsername"))
	if localUsername == "" {
		localUsername = directoryUser.Username
	}
	if strings.ContainsAny(localUsername, "/\\") {
		utils.SendErrorResponse(w, "Zoraxy username contains invalid characters")
		return
	}
	for _, existingUsername := range authAgent.ListUsers() {
		if strings.EqualFold(existingUsername, localUsername) {
			utils.SendErrorResponse(w, "Zoraxy account already exists; choose it in Link existing account instead")
			return
		}
	}
	if existingUsername, _, err := authAgent.FindUserByRealmIdentity(realmID, directoryUser.ObjectGUID, directoryUser.Username); err != nil {
		utils.SendErrorResponse(w, "Unable to check existing directory links")
		return
	} else if existingUsername != "" {
		utils.SendErrorResponse(w, "directory account is already linked to Zoraxy account "+existingUsername)
		return
	}
	if err := provisionDirectoryAccount(authAgent, localUsername, directoryUser.Email, &auth.UserRealmLink{
		RealmID:             realmID,
		DirectoryUsername:   directoryUser.Username,
		DirectoryObjectGUID: directoryUser.ObjectGUID,
	}); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	actor, _ := authAgent.GetUsernameFromRequest(r)
	authAgent.Logger.PrintAndLog("auth", "Admin "+actor+" provisioned pending directory account "+localUsername+" from realm "+realmID, nil)
	utils.SendOK(w)
}

func handleAuthenticationRealmList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if authRealms == nil {
		utils.SendErrorResponse(w, "Directory realm store is unavailable")
		return
	}
	realms, err := authRealms.list()
	if err != nil {
		utils.SendErrorResponse(w, "Unable to load directory realms")
		return
	}
	response := make([]authenticationRealmResponse, 0, len(realms))
	for _, realm := range realms {
		response = append(response, realmResponse(realm))
	}
	js, err := json.Marshal(response)
	if err != nil {
		utils.SendErrorResponse(w, "Unable to marshal directory realms")
		return
	}
	utils.SendJSONResponse(w, string(js))
}

func handleAuthenticationRealmSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if authRealms == nil {
		utils.SendErrorResponse(w, "Directory realm store is unavailable")
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	name := strings.TrimSpace(r.FormValue("name"))
	realm := authenticationRealm{ID: id, Name: name}
	if id != "" {
		existing, err := authRealms.get(id)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		realm.Provider = existing.Provider
	}

	realm.Provider.LDAPServerURL = strings.TrimSpace(r.FormValue("ldapServerURL"))
	realm.Provider.LDAPBaseDN = strings.TrimSpace(r.FormValue("ldapBaseDN"))
	realm.Provider.LDAPBindDN = strings.TrimSpace(r.FormValue("ldapBindDN"))
	realm.Provider.LDAPUserFilter = strings.TrimSpace(r.FormValue("ldapUserFilter"))
	realm.Provider.LDAPAllowedGroup = strings.TrimSpace(r.FormValue("ldapAllowedGroup"))
	realm.Provider.LDAPBindPassword = r.FormValue("ldapBindPassword")
	realm.Provider.LDAPStartTLS = r.FormValue("ldapStartTLS") == "true"
	realm.Provider.LDAPAllowInsecure = r.FormValue("ldapAllowInsecure") == "true"
	realm.Provider.LDAPDebug = r.FormValue("ldapDebug") == "true"

	if realm.Provider.LDAPBindPassword == "" && id != "" {
		existing, err := authRealms.get(id)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		realm.Provider.LDAPBindPassword = existing.Provider.LDAPBindPassword
	}
	if realm.Provider.LDAPBindDN == "" {
		realm.Provider.LDAPBindPassword = ""
	}

	if _, err := authRealms.save(realm); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	utils.SendOK(w)
}

func handleAuthenticationRealmDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if authRealms == nil {
		utils.SendErrorResponse(w, "Directory realm store is unavailable")
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	inUse, err := realmIsInUse(id)
	if err != nil {
		utils.SendErrorResponse(w, "Unable to check whether the realm is in use")
		return
	}
	if inUse {
		utils.SendErrorResponse(w, "Realm is assigned to a proxy endpoint or user account")
		return
	}
	if err := authRealms.delete(id); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	utils.SendOK(w)
}

func handleAuthenticationRealmSetDefault(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if authRealms == nil {
		utils.SendErrorResponse(w, "Directory realm store is unavailable")
		return
	}
	realmID := strings.TrimSpace(r.FormValue("realmID"))
	if err := authRealms.setDefaultRealmID(realmID); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	actor, _ := authAgent.GetUsernameFromRequest(r)
	authAgent.Logger.PrintAndLog("auth", "Admin "+actor+" changed the default sign-in realm to "+realmID, nil)
	utils.SendOK(w)
}

func realmIsInUse(id string) (bool, error) {
	if dynamicProxyRouter != nil {
		if endpoint := dynamicProxyRouter.Root; endpoint != nil &&
			endpoint.AuthenticationProvider != nil &&
			endpoint.AuthenticationProvider.AuthMethod == dynamicproxy.AuthMethodLDAP &&
			endpoint.AuthenticationProvider.LDAPRealmID == id {
			return true, nil
		}
		inUse := false
		if dynamicProxyRouter.ProxyEndpoints != nil {
			dynamicProxyRouter.ProxyEndpoints.Range(func(_, value interface{}) bool {
				endpoint, ok := value.(*dynamicproxy.ProxyEndpoint)
				if ok && endpoint.AuthenticationProvider != nil &&
					endpoint.AuthenticationProvider.AuthMethod == dynamicproxy.AuthMethodLDAP &&
					endpoint.AuthenticationProvider.LDAPRealmID == id {
					inUse = true
					return false
				}
				return true
			})
		}
		if inUse {
			return true, nil
		}
	}
	if authAgent != nil {
		for _, user := range authAgent.ListUsers() {
			link, err := authAgent.GetUserRealmLink(user)
			if err != nil {
				return false, err
			}
			if link != nil && link.RealmID == id {
				return true, nil
			}
		}
	}
	return false, nil
}
