package auth

/*
	rbac.go

	Role-based access control pro management rozhraní Zoraxy.

	Tady je definovaný jednoduchý RBAC systém. Každý uživatel má přiřazenou
	roli a každá role má seznam oprávnění (permission). Oprávnění odpovídají
	jednotlivým sekcím management rozhraní (Status, Ingress, Reverse Proxy, ...).

	Role jsou uložené v databázové tabulce "roles" pod klíčem "role/<název>".
	Přiřazení role a flag "musí si změnit heslo" jsou uložené v tabulce "auth"
	pod klíči "role/<username>" a "mustchangepw/<username>".
*/

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Tabulka pro ukládání definic rolí
const TableRoles = "roles"

// Předpona klíče pro role v tabulce "roles"
const roleKeyPrefix = "role/"

// Název výchozí administrátorské role. Tahle role má vždycky všechna oprávnění.
const DefaultRoleName = "admin"

// Jednotlivá oprávnění. Každé odpovídá jedné záložce / podkategorii
// v management rozhraní (jemnější než původní sekce).
const (
	PermissionStatus      = "status"
	PermissionIngress     = "ingress"
	PermissionSetRoot     = "setroot"
	PermissionHttpRp      = "httprp"
	PermissionVdir        = "vdir"
	PermissionRules       = "rules"
	PermissionStreamProxy = "streamproxy"
	PermissionRedirectSet = "redirectset"
	PermissionAccess      = "access"
	PermissionTrustProxy  = "trustproxy"
	PermissionCert        = "cert"
	PermissionAcme        = "acme"
	PermissionSso         = "sso"
	PermissionWebServ     = "webserv"
	PermissionUtm         = "utm"
	PermissionNetworkTool = "networktool"
	PermissionIface       = "iface"
	PermissionStats       = "stats"
	PermissionUtilities   = "utils"
	PermissionAppStore    = "appstore"
	PermissionPlugins     = "plugins"
	PermissionUsers       = "users"
	PermissionAuthRealms  = "authrealms"
)

// AllPermissions je seznam všech známých oprávnění (záložek). Používá se pro
// výchozí admin roli a pro vykreslení permission matrix ve webovém UI.
var AllPermissions = []string{
	PermissionStatus,
	PermissionIngress,
	PermissionSetRoot,
	PermissionHttpRp,
	PermissionVdir,
	PermissionRules,
	PermissionStreamProxy,
	PermissionRedirectSet,
	PermissionAccess,
	PermissionTrustProxy,
	PermissionCert,
	PermissionAcme,
	PermissionSso,
	PermissionWebServ,
	PermissionUtm,
	PermissionNetworkTool,
	PermissionIface,
	PermissionStats,
	PermissionUtilities,
	PermissionAppStore,
	PermissionPlugins,
	PermissionUsers,
	PermissionAuthRealms,
}

// TabPermission popisuje oprávnění na jednu záložku: jestli má uživatel přístup
// a jestli jen pro čtení (view only) nebo může i měnit.
type TabPermission struct {
	Allow    bool `json:"allow"`
	ViewOnly bool `json:"viewOnly"`
}

// Vrátí mapu oprávnění pro všechny záložky (pro admina plný přístup).
func fullTabPermissions() map[string]TabPermission {
	out := map[string]TabPermission{}
	for _, k := range AllPermissions {
		out[k] = TabPermission{Allow: true, ViewOnly: false}
	}
	return out
}

// Role reprezentuje jednu roli v systému.
type Role struct {
	Name        string   `json:"name"`        // Jedinečný název role
	Description string   `json:"description"` // Volitelný popis
	Permissions []string `json:"permissions"` // Seznam oprávnění
}

// UserInfo je datová struktura, kterou vracíme do UI pro seznam uživatelů.
type UserInfo struct {
	Username            string                   `json:"username"`
	Email               string                   `json:"email"`
	Role                string                   `json:"role"`
	MustChangePassword  bool                     `json:"mustChangePassword"`
	Domains             []string                 `json:"domains"`        // konkrétní proxy domény, ke kterým má uživatel přístup
	DomainsAll          bool                     `json:"domainsAll"`     // true = uživatel vidí všechny domény (globální oprávnění)
	TabPermissions      map[string]TabPermission `json:"tabPermissions"` // permission matrix po jednotlivých záložkách
	RealmID             string                   `json:"realmID"`
	DirectoryUsername   string                   `json:"directoryUsername"`
	DirectoryObjectGUID string                   `json:"directoryObjectGUID,omitempty"`
}

func (a *AuthAgent) roleKey(name string) string {
	return roleKeyPrefix + name
}

func isKnownPermission(perm string) bool {
	for _, p := range AllPermissions {
		if p == perm {
			return true
		}
	}
	return false
}

// normalizePermissions pročistí seznam oprávnění: odstraní duplicity, prázdné
// hodnoty a neznámá oprávnění.
func normalizePermissions(perms []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range perms {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] || !isKnownPermission(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ensureDefaultRole vytvoří výchozí admin roli, pokud ještě neexistuje.
func (a *AuthAgent) ensureDefaultRole() {
	if a.RoleExists(DefaultRoleName) {
		return
	}
	adminRole := &Role{
		Name:        DefaultRoleName,
		Description: "Built-in administrator role with full access",
		Permissions: append([]string{}, AllPermissions...),
	}
	_ = a.SaveRole(adminRole)
}

// backfillExistingUsers doplní chybějící role a flag "musí si změnit heslo"
// uživatelům, kteří vznikli ještě před zavedením RBAC (např. starý admin účet).
func (a *AuthAgent) backfillExistingUsers() {
	for _, username := range a.ListUsers() {
		if !a.Database.KeyExists("auth", "role/"+username) {
			_ = a.Database.Write("auth", "role/"+username, DefaultRoleName)
		}
		if !a.Database.KeyExists("auth", "mustchangepw/"+username) {
			_ = a.Database.Write("auth", "mustchangepw/"+username, false)
		}
	}
}

func (a *AuthAgent) RoleExists(name string) bool {
	return a.Database.KeyExists(TableRoles, a.roleKey(name))
}

func (a *AuthAgent) GetRole(name string) (*Role, error) {
	if !a.RoleExists(name) {
		return nil, errors.New("role not found")
	}
	role := &Role{}
	if err := a.Database.Read(TableRoles, a.roleKey(name), role); err != nil {
		return nil, err
	}
	if role.Name == "" {
		role.Name = name
	}
	return role, nil
}

func (a *AuthAgent) SaveRole(role *Role) error {
	if role == nil || strings.TrimSpace(role.Name) == "" {
		return errors.New("role name cannot be empty")
	}
	role.Name = strings.TrimSpace(role.Name)
	if strings.ContainsAny(role.Name, "/\\") {
		return errors.New("role name contains invalid characters")
	}
	role.Permissions = normalizePermissions(role.Permissions)
	return a.Database.Write(TableRoles, a.roleKey(role.Name), role)
}

func (a *AuthAgent) DeleteRole(name string) error {
	if name == DefaultRoleName {
		return errors.New("the default admin role cannot be deleted")
	}
	if !a.RoleExists(name) {
		return errors.New("role not found")
	}

	// Nesmíme smazat roli, která je pořád přiřazená nějakému uživateli.
	for _, username := range a.ListUsers() {
		if a.GetUserRole(username) == name {
			return errors.New("role is still assigned to one or more users")
		}
	}

	return a.Database.Delete(TableRoles, a.roleKey(name))
}

func (a *AuthAgent) ListRoles() ([]*Role, error) {
	entries, err := a.Database.ListTable(TableRoles)
	if err != nil {
		// Tabulka zatím neexistuje, vrať prázdný seznam.
		return []*Role{}, nil
	}

	roles := []*Role{}
	for _, keypairs := range entries {
		if len(keypairs) < 2 {
			continue
		}
		key := string(keypairs[0])
		if !strings.HasPrefix(key, roleKeyPrefix) {
			continue
		}
		name := strings.TrimPrefix(key, roleKeyPrefix)
		role := &Role{}
		if err := json.Unmarshal(keypairs[1], role); err != nil {
			continue
		}
		if role.Name == "" {
			role.Name = name
		}
		roles = append(roles, role)
	}
	return roles, nil
}

// GetUserRole vrátí název role přiřazené uživateli. Když role chybí, vrací admin.
func (a *AuthAgent) GetUserRole(username string) string {
	var role string
	if err := a.Database.Read("auth", "role/"+username, &role); err != nil {
		return DefaultRoleName
	}
	if strings.TrimSpace(role) == "" {
		return DefaultRoleName
	}
	return role
}

func (a *AuthAgent) SetUserRole(username, role string) error {
	role = strings.TrimSpace(role)
	if !a.RoleExists(role) {
		return errors.New("role does not exist")
	}
	return a.Database.Write("auth", "role/"+username, role)
}

func (a *AuthAgent) GetUserMustChangePassword(username string) bool {
	var must bool
	if err := a.Database.Read("auth", "mustchangepw/"+username, &must); err != nil {
		return false
	}
	return must
}

func (a *AuthAgent) SetUserMustChangePassword(username string, must bool) error {
	return a.Database.Write("auth", "mustchangepw/"+username, must)
}

// GetUserPermissions vrátí seznam klíčů záložek, ke kterým má uživatel přístup.
// Admin má vždycky všechno.
func (a *AuthAgent) GetUserPermissions(username string) []string {
	if a.GetUserRole(username) == DefaultRoleName {
		return append([]string{}, AllPermissions...)
	}
	perms := a.GetUserTabPermissions(username)
	out := []string{}
	for _, key := range AllPermissions {
		if p, ok := perms[key]; ok && p.Allow {
			out = append(out, key)
		}
	}
	return out
}

// GetUserTabPermissions vrátí celou permission matrix uživatele (allow + viewOnly).
func (a *AuthAgent) GetUserTabPermissions(username string) map[string]TabPermission {
	perms := map[string]TabPermission{}
	_ = a.Database.Read("auth", "perm/"+username, &perms)
	return perms
}

// SetUserTabPermissions uloží permission matrix uživatele.
func (a *AuthAgent) SetUserTabPermissions(username string, perms map[string]TabPermission) error {
	return a.Database.Write("auth", "perm/"+username, perms)
}

// GetUserFullTabPermissions vrátí permission matrix uživatele. Admin dostane
// plný přístup ke všem záložkám.
func (a *AuthAgent) GetUserFullTabPermissions(username string) map[string]TabPermission {
	if a.GetUserRole(username) == DefaultRoleName {
		return fullTabPermissions()
	}
	return a.GetUserTabPermissions(username)
}

// UserTabAllowed zjistí, jestli má uživatel přístup k dané záložce.
func (a *AuthAgent) UserTabAllowed(username, key string) bool {
	if a.GetUserRole(username) == DefaultRoleName {
		return true
	}
	p, ok := a.GetUserTabPermissions(username)[key]
	return ok && p.Allow
}

// UserTabViewOnly zjistí, jestli má uživatel k záložce jen čtení.
func (a *AuthAgent) UserTabViewOnly(username, key string) bool {
	if a.GetUserRole(username) == DefaultRoleName {
		return false
	}
	p, ok := a.GetUserTabPermissions(username)[key]
	return ok && p.Allow && p.ViewOnly
}

// UserViewOnly zjistí z requestu, jestli má aktuální uživatel k záložce jen čtení.
func (a *AuthAgent) UserViewOnly(r *http.Request, key string) bool {
	username, err := a.GetUsernameFromRequest(r)
	if err != nil {
		return false
	}
	return a.UserTabViewOnly(username, key)
}

// GetUsernameFromRequest vytáhne jméno přihlášeného uživatele ze session,
// aniž by cokoli zapisovala do odpovědi. Hodí se pro kontrolu oprávnění.
func (a *AuthAgent) GetUsernameFromRequest(r *http.Request) (string, error) {
	session, err := a.SessionStore.Get(r, a.SessionName)
	if err != nil {
		return "", err
	}
	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		return "", errors.New("user not logged in")
	}
	username, ok := session.Values["username"].(string)
	if !ok || username == "" {
		return "", errors.New("username not found in session")
	}
	return username, nil
}

// UserHasPermission zkontroluje, jestli má přihlášený uživatel dané oprávnění.
func (a *AuthAgent) UserHasPermission(r *http.Request, permission string) bool {
	if permission == "" {
		return true
	}
	username, err := a.GetUsernameFromRequest(r)
	if err != nil {
		return false
	}
	if a.GetUserRole(username) == DefaultRoleName {
		return true
	}
	for _, p := range a.GetUserPermissions(username) {
		if p == permission {
			return true
		}
	}
	return false
}

// IsAdmin vrátí true, pokud je přihlášený uživatel v admin roli.
func (a *AuthAgent) IsAdmin(r *http.Request) bool {
	username, err := a.GetUsernameFromRequest(r)
	if err != nil {
		return false
	}
	return a.GetUserRole(username) == DefaultRoleName
}

// MustChangePassword vrátí true, pokud má přihlášený uživatel nastavenou
// povinnou změnu hesla při příštím přihlášení.
func (a *AuthAgent) MustChangePassword(r *http.Request) bool {
	if realmID := a.GetLoginRealm(r); realmID != "" && realmID != "local" {
		return false
	}
	username, err := a.GetUsernameFromRequest(r)
	if err != nil {
		return false
	}
	return a.GetUserMustChangePassword(username)
}

// IsPasswordChangeAllowedEndpoint říká, které API endpointy smí volat uživatel,
// který si ještě nezměnil heslo.
func (a *AuthAgent) IsPasswordChangeAllowedEndpoint(endpoint string) bool {
	switch endpoint {
	case "/api/auth/changePassword",
		"/api/auth/logout",
		"/api/auth/checkLogin",
		"/api/auth/username",
		"/api/auth/authEnabled",
		"/api/auth/myPermissions",
		"/api/auth/myRole",
		"/api/auth/mustChangePassword":
		return true
	}
	return false
}

// PermissionForPath namapuje URL endpoint na oprávnění, které je pro něj potřeba.
// Vrací prázdný string u endpointů, které nepotřebují žádné konkrétní oprávnění
// (ty jsou registrované přímo na targetMux a kontrolují si auth samy).
func (a *AuthAgent) PermissionForPath(path string) string {
	// Endpointy pod /api/auth/ jsou registrované zvlášť (RegisterAuthAPIs)
	// a oprávnění nepotřebují.
	if strings.HasPrefix(path, "/api/auth/") {
		return ""
	}

	// Správa uživatelů a rolí.
	if strings.HasPrefix(path, "/api/users/") {
		return PermissionUsers
	}
	if strings.HasPrefix(path, "/api/realms/") {
		return PermissionAuthRealms
	}

	// Ingress (globální nastavení) – konkrétní proxy endpointy.
	switch path {
	case "/api/proxy/setIncoming",
		"/api/proxy/useHttpsRedirect",
		"/api/proxy/listenPort80",
		"/api/proxy/requestIsProxied",
		"/api/proxy/developmentMode",
		"/api/proxy/proxyProtocol",
		"/api/proxy/quic",
		"/api/proxy/timeouts":
		return PermissionIngress
	}
	if strings.HasPrefix(path, "/api/proxy/listeningPorts/") {
		return PermissionIngress
	}

	if strings.HasPrefix(path, "/api/proxy/vdir/") {
		return PermissionVdir
	}
	if strings.HasPrefix(path, "/api/proxy/upstream/") ||
		strings.HasPrefix(path, "/api/proxy/header/") ||
		strings.HasPrefix(path, "/api/proxy/auth/") ||
		strings.HasPrefix(path, "/api/proxy/domainPermissions") {
		return PermissionHttpRp
	}
	if strings.HasPrefix(path, "/api/proxy/") {
		return PermissionHttpRp
	}
	if strings.HasPrefix(path, "/api/streamprox/") {
		return PermissionStreamProxy
	}
	if strings.HasPrefix(path, "/api/cert/") {
		return PermissionCert
	}
	if strings.HasPrefix(path, "/api/acme/") {
		return PermissionAcme
	}
	if strings.HasPrefix(path, "/api/sso/") {
		return PermissionSso
	}
	if strings.HasPrefix(path, "/api/redirect/") {
		return PermissionRedirectSet
	}
	if strings.HasPrefix(path, "/api/access/") ||
		strings.HasPrefix(path, "/api/blacklist/") ||
		strings.HasPrefix(path, "/api/whitelist/") ||
		strings.HasPrefix(path, "/api/quickban/") ||
		strings.HasPrefix(path, "/api/pathrule/") {
		return PermissionAccess
	}
	if strings.HasPrefix(path, "/api/trustedproxy/") {
		return PermissionTrustProxy
	}
	if path == "/api/stats/listnic" || path == "/api/sysinfo/nic" {
		return PermissionIface
	}
	if strings.HasPrefix(path, "/api/stats/") || strings.HasPrefix(path, "/api/sysinfo/") {
		return PermissionStatus
	}
	if strings.HasPrefix(path, "/api/analytic/") {
		return PermissionStats
	}
	if strings.HasPrefix(path, "/api/webserv/") {
		return PermissionWebServ
	}
	if strings.HasPrefix(path, "/api/utm/") {
		return PermissionUtm
	}
	if strings.HasPrefix(path, "/api/tools/") ||
		strings.HasPrefix(path, "/api/mdns/") ||
		strings.HasPrefix(path, "/api/info/geoip") ||
		strings.HasPrefix(path, "/api/info/ipcheck") ||
		strings.HasPrefix(path, "/api/geodb/") {
		return PermissionNetworkTool
	}
	if strings.HasPrefix(path, "/api/plugins/store/") {
		return PermissionAppStore
	}
	if strings.HasPrefix(path, "/api/plugins/") {
		return PermissionPlugins
	}
	if strings.HasPrefix(path, "/api/conf/") ||
		strings.HasPrefix(path, "/api/log/") ||
		strings.HasPrefix(path, "/api/logger/") {
		return PermissionUtilities
	}
	if strings.HasPrefix(path, "/api/docker/") {
		return PermissionHttpRp
	}

	// Neznámý endpoint: vyžaduje admina.
	return ""
}

// ListUserObjects vrátí seznam uživatelů včetně role, emailu, flagu
// "musí si změnit heslo" a přiřazených domén pro vykreslení v UI.
func (a *AuthAgent) ListUserObjects() []UserInfo {
	results := []UserInfo{}
	for _, username := range a.ListUsers() {
		email := ""
		_ = a.Database.Read("auth", "email/"+username, &email)
		link, _ := a.GetUserRealmLink(username)
		realmID, directoryUsername, directoryObjectGUID := "", "", ""
		if link != nil {
			realmID = link.RealmID
			directoryUsername = link.DirectoryUsername
			directoryObjectGUID = link.DirectoryObjectGUID
		}
		results = append(results, UserInfo{
			Username:            username,
			Email:               email,
			Role:                a.GetUserRole(username),
			MustChangePassword:  a.GetUserMustChangePassword(username),
			Domains:             a.GetUserDomains(username),
			DomainsAll:          a.GetUserDomainsAll(username),
			TabPermissions:      a.GetUserFullTabPermissions(username),
			RealmID:             realmID,
			DirectoryUsername:   directoryUsername,
			DirectoryObjectGUID: directoryObjectGUID,
		})
	}
	return results
}

// GetUserDomains vrátí seznam proxy domén, které má uživatel přiřazené.
// Admin má vždycky přístup ke všem doménám bez ohledu na tenhle seznam.
func (a *AuthAgent) GetUserDomains(username string) []string {
	domains := []string{}
	if err := a.Database.Read("auth", "domains/"+username, &domains); err != nil {
		return []string{}
	}
	return domains
}

// SetUserDomains uloží seznam proxy domén pro daného uživatele.
func (a *AuthAgent) SetUserDomains(username string, domains []string) error {
	return a.Database.Write("auth", "domains/"+username, domains)
}

// UserCanAccessDomain zjistí, jestli uživatel smí vidět / spravovat danou
// proxy doménu. Admin a uživatelé s globálním oprávněním (domainsAll) mají
// přístup vždy, ostatní jen k přiřazeným doménám.
func (a *AuthAgent) UserCanAccessDomain(username, host string) bool {
	if a.GetUserRole(username) == DefaultRoleName {
		return true
	}
	if a.GetUserDomainsAll(username) {
		return true
	}
	for _, d := range a.GetUserDomains(username) {
		if d == host {
			return true
		}
	}
	return false
}

// GetUserDomainsAll vrátí true, pokud má uživatel globální oprávnění vidět
// všechny proxy domény (bez ohledu na konkrétní přiřazené domény).
func (a *AuthAgent) GetUserDomainsAll(username string) bool {
	var all bool
	if err := a.Database.Read("auth", "domainsall/"+username, &all); err != nil {
		return false
	}
	return all
}

// SetUserDomainsAll nastaví globální oprávnění vidět všechny proxy domény.
func (a *AuthAgent) SetUserDomainsAll(username string, all bool) error {
	return a.Database.Write("auth", "domainsall/"+username, all)
}

// CreateUserAccountFull vytvoří uživatele i s rolí a flagem povinné změny hesla.
func (a *AuthAgent) CreateUserAccountFull(newusername, password, email, role string, mustChangePassword bool) error {
	if a.UserExists(newusername) {
		return errors.New("user with same name already exists")
	}

	role = strings.TrimSpace(role)
	if role == "" {
		role = DefaultRoleName
	}
	if !a.RoleExists(role) {
		return errors.New("role does not exist")
	}

	key := newusername
	if err := a.Database.Write("auth", "passhash/"+key, Hash(password)); err != nil {
		return err
	}
	if email != "" {
		if err := a.Database.Write("auth", "email/"+key, email); err != nil {
			return err
		}
	}
	if err := a.Database.Write("auth", "role/"+key, role); err != nil {
		return err
	}
	if err := a.Database.Write("auth", "mustchangepw/"+key, mustChangePassword); err != nil {
		return err
	}
	return nil
}

// ChangePassword změní heslo uživatele a zruší flag "musí si změnit heslo".
func (a *AuthAgent) ChangePassword(username, newPassword string) error {
	if !a.UserExists(username) {
		return errors.New("user does not exist")
	}
	if err := a.Database.Write("auth", "passhash/"+username, Hash(newPassword)); err != nil {
		return err
	}
	return a.SetUserMustChangePassword(username, false)
}
