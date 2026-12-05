package auth

import (
	"bytes"
	"net/http"
	"strings"
)

type auditResponseWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (w *auditResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *auditResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.body.Len() < 4096 {
		remaining := 4096 - w.body.Len()
		captured := data
		if len(captured) > remaining {
			captured = captured[:remaining]
		}
		_, _ = w.body.Write(captured)
	}
	return w.ResponseWriter.Write(data)
}

func (w *auditResponseWriter) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *auditResponseWriter) hasError() bool {
	body := bytes.TrimSpace(w.body.Bytes())
	return w.statusCode() >= http.StatusBadRequest ||
		bytes.HasPrefix(body, []byte(`{"error"`)) ||
		bytes.HasPrefix(body, []byte(`{ "error"`))
}

func isAuditedMutation(path, method string) bool {
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return false
	}
	return strings.HasPrefix(path, "/api/proxy/") ||
		strings.HasPrefix(path, "/api/realms/") ||
		strings.HasPrefix(path, "/api/users/") ||
		path == "/api/admin/proxyBackups/restore" ||
		strings.HasPrefix(path, "/api/access/") ||
		strings.HasPrefix(path, "/api/cert/")
}
