package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cors.lol/internal/auth"
	"cors.lol/internal/config"
	"cors.lol/internal/db"
	"cors.lol/internal/ratelimit"
	"cors.lol/internal/security"
	"cors.lol/internal/usage"
)

type KeyResolver interface {
	Resolve(ctx context.Context, rawKey string) (*db.APIKeyRecord, error)
}

type HealthChecker interface {
	Ping(ctx context.Context) error
}

type Handler struct {
	cfg        *config.Config
	resolver   KeyResolver
	limiter    ratelimit.Limiter
	blocklist  *security.Blocklist
	tracker    *usage.Tracker
	client     *http.Client
	dbHealth   HealthChecker
	redisPing  func(context.Context) error
}

var allowedMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodOptions: true,
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Set-Cookie":          true,
	"Set-Cookie2":         true,
}

var forwardRequestHeaders = []string{
	"Accept",
	"Accept-Language",
	"Content-Type",
	"If-None-Match",
	"If-Modified-Since",
	"Range",
	"Cache-Control",
}

func NewHandler(
	cfg *config.Config,
	resolver KeyResolver,
	limiter ratelimit.Limiter,
	blocklist *security.Blocklist,
	tracker *usage.Tracker,
	dbHealth HealthChecker,
	redisPing func(context.Context) error,
	customTransport http.RoundTripper,
) *Handler {
	tr := customTransport
	if tr == nil {
		tr = &http.Transport{
			DialContext:           security.SafeDialContext(blocklist, nil, 10*time.Second),
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   20,
			MaxConnsPerHost:       50,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		}
	}

	h := &Handler{
		cfg:       cfg,
		resolver:  resolver,
		limiter:   limiter,
		blocklist: blocklist,
		tracker:   tracker,
		dbHealth:  dbHealth,
		redisPing: redisPing,
	}

	h.client = &http.Client{
		Timeout:   cfg.UpstreamTimeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("%w: too many redirects", security.ErrBlockedDestination)
			}
			if _, reason, err := security.ValidateTargetURL(req.URL.String(), cfg.AllowedPorts, blocklist); err != nil {
				return fmt.Errorf("%w: redirect blocked (%s)", security.ErrBlockedDestination, reason)
			}
			return nil
		},
	}

	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		h.handleHealth(w, r)
		return
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))

	// Always allow CORS preflight OPTIONS before authentication so browser requests work cleanly.
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if !allowedMethods[r.Method] {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method is not allowed")
		return
	}

	start := time.Now()
	clientIP := security.ExtractClientIP(r, h.cfg.TrustedProxyCIDRs)

	rawKey, consumedAuth := auth.ExtractAPIKey(r)
	if rawKey == "" {
		h.recordAbuseOrInvalid(clientIP, origin, r.URL.Query().Get("url"), "missing_api_key")
		writeJSONError(w, http.StatusUnauthorized, "api_key_required", "API key is required. Register at https://cors.lol/register to get a free API key.")
		return
	}

	// Guard against brute-force key guessing per real client IP.
	rec, err := h.resolver.Resolve(r.Context(), rawKey)
	if err != nil {
		logJSON("error", "key_lookup_failed", clientIP, "", "", "", r.Method, "", http.StatusServiceUnavailable, 0, time.Since(start), origin, err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication service temporarily unavailable")
		return
	}
	if rec == nil || rec.KeyStatus != "active" || rec.UserStatus != "active" {
		if h.limiter != nil {
			res := h.limiter.AllowInvalidIP(r.Context(), clientIP, h.cfg.InvalidKeyRPM)
			if !res.Allowed {
				setRateLimitHeaders(w, res)
				writeJSONError(w, http.StatusTooManyRequests, "too_many_invalid_attempts", "Too many invalid API key attempts")
				return
			}
		}
		reason := "invalid_api_key"
		if rec != nil && rec.KeyStatus != "active" {
			reason = "revoked_api_key"
		} else if rec != nil && rec.UserStatus != "active" {
			reason = "suspended_account"
		}
		h.recordAbuseOrInvalid(clientIP, origin, r.URL.Query().Get("url"), reason)
		writeJSONError(w, http.StatusUnauthorized, reason, "API key is invalid, revoked, or account is suspended")
		return
	}

	if !security.MatchesAllowedOrigin(origin, rec.AllowedOrigins) {
		h.recordUsage(usage.Event{
			Timestamp:   start,
			UserID:      rec.UserID,
			APIKeyID:    rec.KeyID,
			IsLegacy:    rec.IsLegacy,
			StatusCode:  http.StatusForbidden,
			Blocked:     true,
			LatencyMS:   time.Since(start).Milliseconds(),
			Origin:      origin,
			ClientIP:    clientIP,
			AbuseReason: "origin_not_allowed",
		})
		writeJSONError(w, http.StatusForbidden, "origin_not_allowed", "Origin is not in this API key's allowlist")
		return
	}

	limits := h.cfg.LimitsForPlan(rec.Plan)

	// Per-key / per-user rate limit
	if h.limiter != nil {
		subject := "key:" + rec.KeyID
		if rec.IsLegacy {
			subject = "legacy:" + clientIP
		}
		res := h.limiter.Allow(r.Context(), subject, limits.RPM, limits.DailyLimit)
		setRateLimitHeaders(w, res)
		if !res.Allowed {
			h.recordUsage(usage.Event{
				Timestamp:   start,
				UserID:      rec.UserID,
				APIKeyID:    rec.KeyID,
				IsLegacy:    rec.IsLegacy,
				StatusCode:  http.StatusTooManyRequests,
				RateLimited: true,
				LatencyMS:   time.Since(start).Milliseconds(),
				Origin:      origin,
				ClientIP:    clientIP,
			})
			logJSON("warn", "rate_limited", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, "", http.StatusTooManyRequests, 0, time.Since(start), origin, res.Reason)
			writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded", res.Reason)
			return
		}
	}

	rawTarget := r.URL.Query().Get("url")
	if rawTarget == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_url", "Query parameter 'url' is required")
		return
	}

	parsedTarget, blockReason, err := security.ValidateTargetURL(rawTarget, h.cfg.AllowedPorts, h.blocklist)
	if err != nil {
		status := http.StatusBadRequest
		code := "invalid_url"
		if errors.Is(err, security.ErrBlockedDestination) {
			status = http.StatusForbidden
			code = "blocked_destination"
		}
		targetHost, targetPath := safeHostPath(rawTarget)
		h.recordUsage(usage.Event{
			Timestamp:   start,
			UserID:      rec.UserID,
			APIKeyID:    rec.KeyID,
			IsLegacy:    rec.IsLegacy,
			StatusCode:  status,
			Blocked:     status == http.StatusForbidden,
			LatencyMS:   time.Since(start).Milliseconds(),
			TargetHost:  targetHost,
			Origin:      origin,
			ClientIP:    clientIP,
			TargetPath:  targetPath,
			AbuseReason: blockReason,
		})
		logJSON("warn", code, clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, targetHost, status, 0, time.Since(start), origin, blockReason)
		writeJSONError(w, status, code, err.Error())
		return
	}

	// Cap incoming request body by plan limit
	var reqBody io.Reader
	var bytesIn int64
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		limited := &countingReader{r: io.LimitReader(r.Body, limits.MaxRequestBytes+1)}
		reqBody = limited
		defer func() {
			bytesIn = limited.n
		}()
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, parsedTarget.String(), reqBody)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request_build_failed", "Failed to build upstream request")
		return
	}

	// Copy safe request headers and attach honest proxy identification + X-Forwarded-For
	for _, hdr := range forwardRequestHeaders {
		if v := r.Header.Get(hdr); v != "" {
			upReq.Header.Set(hdr, v)
		}
	}
	if !consumedAuth {
		if authz := r.Header.Get("Authorization"); authz != "" {
			upReq.Header.Set("Authorization", authz)
		}
	}
	if upReq.Header.Get("Accept") == "" {
		upReq.Header.Set("Accept", "*/*")
	}
	upReq.Header.Set("User-Agent", h.cfg.UserAgent)
	upReq.Header.Set("Via", "1.1 cors.lol")
	if clientIP != "" {
		upReq.Header.Set("X-Forwarded-For", clientIP)
	}

	resp, err := h.client.Do(upReq)
	if err != nil {
		status := http.StatusBadGateway
		code := "upstream_error"
		msg := "Failed to fetch upstream URL"
		abuseReason := ""
		blocked := false

		if errors.Is(err, security.ErrBlockedDestination) {
			status = http.StatusForbidden
			code = "blocked_destination"
			msg = "Target resolved to a blocked or private IP address"
			abuseReason = "ssrf_blocked_ip"
			blocked = true
		} else if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			status = http.StatusGatewayTimeout
			code = "upstream_timeout"
			msg = "Upstream request timed out"
		}

		h.recordUsage(usage.Event{
			Timestamp:   start,
			UserID:      rec.UserID,
			APIKeyID:    rec.KeyID,
			IsLegacy:    rec.IsLegacy,
			StatusCode:  status,
			Blocked:     blocked,
			BytesIn:     bytesIn,
			LatencyMS:   time.Since(start).Milliseconds(),
			TargetHost:  parsedTarget.Hostname(),
			Origin:      origin,
			ClientIP:    clientIP,
			TargetPath:  parsedTarget.EscapedPath(),
			AbuseReason: abuseReason,
		})
		logJSON("warn", code, clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, parsedTarget.Hostname(), status, 0, time.Since(start), origin, err.Error())
		writeJSONError(w, status, code, msg)
		return
	}
	defer resp.Body.Close()

	// Reject early if upstream declares Content-Length above plan limit
	if resp.ContentLength > limits.MaxResponseBytes {
		h.recordUsage(usage.Event{
			Timestamp:  start,
			UserID:     rec.UserID,
			APIKeyID:   rec.KeyID,
			IsLegacy:   rec.IsLegacy,
			StatusCode: http.StatusBadGateway,
			BytesIn:    bytesIn,
			LatencyMS:  time.Since(start).Milliseconds(),
			TargetHost: parsedTarget.Hostname(),
			Origin:     origin,
			ClientIP:   clientIP,
		})
		writeJSONError(w, http.StatusBadGateway, "response_too_large", fmt.Sprintf("Upstream response exceeds %d MB plan limit", limits.MaxResponseBytes>>20))
		return
	}

	// Copy upstream headers safely (strip hop-by-hop, Set-Cookie, and upstream Access-Control-*)
	for key, values := range resp.Header {
		canon := http.CanonicalHeaderKey(key)
		if hopByHopHeaders[canon] || strings.HasPrefix(canon, "Access-Control-") {
			continue
		}
		for _, v := range values {
			w.Header().Add(canon, v)
		}
	}

	// Enforce clean CORS headers
	setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))
	w.Header().Set("X-Cors-Proxy", "cors.lol")
	w.WriteHeader(resp.StatusCode)

	written, copyErr := io.Copy(w, io.LimitReader(resp.Body, limits.MaxResponseBytes))
	if copyErr != nil {
		logJSON("warn", "response_copy_error", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, parsedTarget.Hostname(), resp.StatusCode, written, time.Since(start), origin, copyErr.Error())
	}

	h.recordUsage(usage.Event{
		Timestamp:  start,
		UserID:     rec.UserID,
		APIKeyID:   rec.KeyID,
		IsLegacy:   rec.IsLegacy,
		StatusCode: resp.StatusCode,
		BytesIn:    bytesIn,
		BytesOut:   written,
		LatencyMS:  time.Since(start).Milliseconds(),
		TargetHost: parsedTarget.Hostname(),
		Origin:     origin,
		ClientIP:   clientIP,
	})
	logJSON("info", "proxied", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, parsedTarget.Hostname(), resp.StatusCode, written, time.Since(start), origin, "")
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	status := http.StatusOK
	dbState := "disabled"
	if h.dbHealth != nil {
		if err := h.dbHealth.Ping(ctx); err != nil {
			dbState = "error"
			status = http.StatusServiceUnavailable
		} else {
			dbState = "ok"
		}
	}
	redisState := "disabled"
	if h.redisPing != nil {
		if err := h.redisPing(ctx); err != nil {
			redisState = "degraded"
		} else {
			redisState = "ok"
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": map[bool]string{true: "ok", false: "degraded"}[status == http.StatusOK],
		"db":     dbState,
		"redis":  redisState,
	})
}

func (h *Handler) recordUsage(ev usage.Event) {
	if h.tracker != nil {
		h.tracker.Record(ev)
	}
}

func (h *Handler) recordAbuseOrInvalid(clientIP, origin, rawTarget, reason string) {
	if h.tracker == nil {
		return
	}
	host, path := safeHostPath(rawTarget)
	h.tracker.Record(usage.Event{
		Timestamp:   time.Now().UTC(),
		ClientIP:    clientIP,
		Origin:      origin,
		TargetHost:  host,
		TargetPath:  path,
		AbuseReason: reason,
	})
}

func setCORSHeaders(w http.ResponseWriter, origin, reqHeaders string) {
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	} else {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
	if reqHeaders != "" {
		w.Header().Set("Access-Control-Allow-Headers", reqHeaders)
	} else {
		w.Header().Set("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization, X-API-Key, X-Cors-Api-Key")
	}
	w.Header().Set("Access-Control-Expose-Headers", "X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-Cors-Proxy")
	w.Header().Set("Access-Control-Max-Age", "86400")
}

func setRateLimitHeaders(w http.ResponseWriter, res ratelimit.Result) {
	if res.Limit > 0 {
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(res.Limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(res.ResetAt.Unix(), 10))
	}
	if !res.Allowed {
		sec := int(res.RetryAfter.Seconds())
		if sec < 1 {
			sec = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(sec))
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}

func safeHostPath(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", ""
	}
	return u.Hostname(), u.EscapedPath()
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func logJSON(level, event, clientIP, userID, keyID, plan, method, targetHost string, status int, bytesOut int64, latency time.Duration, origin, detail string) {
	entry := map[string]interface{}{
		"ts":          time.Now().UTC().Format(time.RFC3339),
		"level":       level,
		"event":       event,
		"client_ip":   clientIP,
		"user_id":     userID,
		"key_id":      keyID,
		"plan":        plan,
		"method":      method,
		"target_host": targetHost,
		"status":      status,
		"bytes_out":   bytesOut,
		"latency_ms":  latency.Milliseconds(),
		"origin":      origin,
	}
	if detail != "" {
		entry["detail"] = detail
	}
	b, _ := json.Marshal(entry)
	log.Println(string(b))
}
