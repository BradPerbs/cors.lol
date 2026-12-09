package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cors.lol/internal/security"
)

// handleMock serves /mock (similar to mock.cors.sh) so developers can test CORS behavior,
// preflights, status codes, delays, custom headers, and SSE streams without hitting external servers.
func (h *Handler) handleMock(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	corsMode := strings.ToLower(strings.TrimSpace(q.Get("cors")))

	if corsMode != "block" && corsMode != "none" {
		setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))
	}
	w.Header().Set("X-Cors-Proxy", "cors.lol")
	if h.cfg.ProxyRegion != "" {
		w.Header().Set("X-Cors-Region", h.cfg.ProxyRegion)
	}

	if r.Method == http.MethodOptions {
		if corsMode == "block" || corsMode == "none" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if delayStr := strings.TrimSpace(q.Get("delay")); delayStr != "" {
		if ms, err := strconv.Atoi(delayStr); err == nil && ms > 0 {
			if ms > 5000 {
				ms = 5000
			}
			select {
			case <-time.After(time.Duration(ms) * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
	}

	status := http.StatusOK
	if stStr := strings.TrimSpace(q.Get("status")); stStr != "" {
		if code, err := strconv.Atoi(stStr); err == nil && code >= 200 && code <= 599 {
			status = code
		}
	}

	contentType := strings.ToLower(strings.TrimSpace(q.Get("content_type")))
	if contentType == "sse" {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(status)
		flusher, _ := w.(http.Flusher)
		for i := 1; i <= 3; i++ {
			_, _ = fmt.Fprintf(w, "id: %d\nevent: message\ndata: {\"chunk\":%d,\"region\":%q}\n\n", i, i, h.cfg.ProxyRegion)
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-time.After(50 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		return
	}

	if contentType == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "cors.lol mock ok (%s, status %d)\n", r.Method, status)
		return
	}

	echoHeaders := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "x-api-key" || lk == "x-cors-api-key" {
			continue
		}
		echoHeaders[k] = strings.Join(vals, ", ")
	}

	echoQuery := make(map[string]string, len(q))
	for k, vals := range q {
		echoQuery[k] = strings.Join(vals, ", ")
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"mock":      true,
		"method":    r.Method,
		"path":      r.URL.Path,
		"status":    status,
		"cors":      corsMode != "block" && corsMode != "none",
		"origin":    origin,
		"client_ip": security.ExtractClientIP(r, h.cfg.TrustedProxyCIDRs),
		"region":    h.cfg.ProxyRegion,
		"query":     echoQuery,
		"headers":   echoHeaders,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}
