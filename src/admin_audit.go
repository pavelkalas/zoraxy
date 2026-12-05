package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	adminAuditTable = "admin_audit"
	adminAuditKey   = "events"
	adminAuditLimit = 5000
)

type adminAuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target,omitempty"`
	Result    string    `json:"result"`
	Status    int       `json:"status"`
}

var adminAuditMu sync.Mutex

type adminAuditTargetContextKey struct{}

func setAdminAuditTarget(r *http.Request, target string) {
	if target == "" {
		return
	}
	*r = *r.WithContext(context.WithValue(r.Context(), adminAuditTargetContextKey{}, target))
}

func recordAdminMutationAudit(r *http.Request, status int, responseHasError bool) {
	actor, err := authAgent.GetUsernameFromRequest(r)
	if err != nil {
		actor = "unknown"
	}

	targetParts := make([]string, 0, 3)
	if target, ok := r.Context().Value(adminAuditTargetContextKey{}).(string); ok && target != "" {
		targetParts = append(targetParts, target)
	}
	for _, key := range []string{"rootname", "oldHostname", "newHostname", "domain", "domains", "host", "ep", "id", "realmID", "username", "users", "name", "ruleid"} {
		value := strings.TrimSpace(r.FormValue(key))
		if value == "" {
			continue
		}
		if key == "ep" && strings.IndexFunc(value, func(character rune) bool {
			return !((character >= 'a' && character <= 'z') ||
				(character >= 'A' && character <= 'Z') ||
				(character >= '0' && character <= '9') ||
				strings.ContainsRune(".*-_", character))
		}) >= 0 {
			continue
		}
		if len(value) > 256 {
			value = value[:256]
		}
		targetParts = append(targetParts, key+"="+value)
	}

	result := "success"
	if status >= http.StatusBadRequest || responseHasError {
		result = "failure"
	}
	event := adminAuditEvent{
		Timestamp: time.Now().UTC(),
		Actor:     actor,
		Action:    r.Method + " " + r.URL.Path,
		Target:    strings.Join(targetParts, ", "),
		Result:    result,
		Status:    status,
	}
	if err := appendAdminAuditEvent(event); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("audit", "Unable to persist an administrative audit event", err)
	}
}

func appendAdminAuditEvent(event adminAuditEvent) error {
	if sysdb == nil {
		return errors.New("system database is unavailable")
	}
	adminAuditMu.Lock()
	defer adminAuditMu.Unlock()

	events := make([]adminAuditEvent, 0, adminAuditLimit)
	if sysdb.KeyExists(adminAuditTable, adminAuditKey) {
		if err := sysdb.Read(adminAuditTable, adminAuditKey, &events); err != nil {
			return err
		}
	}
	events = append(events, event)
	if len(events) > adminAuditLimit {
		events = append([]adminAuditEvent(nil), events[len(events)-adminAuditLimit:]...)
	}
	return sysdb.Write(adminAuditTable, adminAuditKey, events)
}

func listAdminAuditEvents(limit int) ([]adminAuditEvent, error) {
	if sysdb == nil {
		return nil, errors.New("system database is unavailable")
	}
	adminAuditMu.Lock()
	defer adminAuditMu.Unlock()

	events := []adminAuditEvent{}
	if sysdb.KeyExists(adminAuditTable, adminAuditKey) {
		if err := sysdb.Read(adminAuditTable, adminAuditKey, &events); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Timestamp.After(events[j].Timestamp)
	})
	if limit > len(events) {
		limit = len(events)
	}
	return events[:limit], nil
}

func RegisterAdminToolsAPIs(router *auth.RouterDef) {
	router.HandleFunc("/api/admin/tools", handleAdminToolsAvailability)
	router.HandleFunc("/api/admin/audit", handleAdminAuditList)
	router.HandleFunc("/api/admin/proxyBackups/list", handleProxyBackupList)
	router.HandleFunc("/api/admin/proxyBackups/compare", handleProxyBackupCompare)
	router.HandleFunc("/api/admin/proxyBackups/restore", handleProxyBackupRestore)
	router.HandleFunc("/api/proxy/export", handleProxyRuleExport)
	router.HandleFunc("/api/proxy/import", handleProxyRuleImport)
}

func requireAdminToolsAccess(w http.ResponseWriter, r *http.Request) bool {
	if authAgent != nil && authAgent.IsAdmin(r) {
		return true
	}
	utils.SendErrorResponse(w, "insufficient permission")
	return false
}

func handleAdminToolsAvailability(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminToolsAccess(w, r) {
		return
	}
	utils.SendOK(w)
}

func handleAdminAuditList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminToolsAccess(w, r) {
		return
	}
	limit := 250
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 {
			utils.SendErrorResponse(w, "invalid audit event limit")
			return
		}
		limit = parsed
	}
	if limit > 500 {
		limit = 500
	}
	events, err := listAdminAuditEvents(limit)
	if err != nil {
		utils.SendErrorResponse(w, "unable to load audit events")
		return
	}
	js, err := json.Marshal(events)
	if err != nil {
		utils.SendErrorResponse(w, "unable to encode audit events")
		return
	}
	utils.SendJSONResponse(w, string(js))
}
