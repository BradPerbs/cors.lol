package proxy

import (
	"bytes"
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
	"sync"
	"time"

	"cors.lol/internal/auth"
	"cors.lol/internal/cache"
	"cors.lol/internal/config"
	"cors.lol/internal/db"
	"cors.lol/internal/ratelimit"
	"cors.lol/internal/secrets"
	"cors.lol/internal/security"
	"cors.lol/internal/transform"
	"cors.lol/internal/usage"
)

type KeyResolver interface {
	Resolve(ctx context.Context, rawKey string) (*db.APIKeyRecord, error)
}

type SecretResolver interface {
	GetUserSecrets(ctx context.Context, userID string) (map[string]string, error)
}

type AlertStore interface {
	LoadActiveQuotaAlert(ctx context.Context, userID string) (*db.QuotaAlertRow, error)
	MarkQuotaAlertTriggered(ctx context.Context, userID string, statusCode int) error
}

type HealthChecker interface {
	Ping(ctx context.Context) error
}

type Handler struct {
	cfg        *config.Config
	resolver   KeyResolver
	secrets    SecretResolver
	cacheStore cache.Store
	alertStore AlertStore
	limiter    ratelimit.Limiter
	blocklist  *security.Blocklist
	tracker    *usage.Tracker
	client     *http.Client
	dbHealth   HealthChecker
	redisPing  func(context.Context) error

	alertMu       sync.Mutex
	alertCooldown map[string]time.Time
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

// strippedIncomingHeaders are never forwarded verbatim from the incoming client request.
var strippedIncomingHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Host":                true,
	"Origin":              true,
	"Referer":             true,
	"Cookie":              true,
	"User-Agent":          true,
	"X-Api-Key":           true,
	"X-Cors-Api-Key":      true,
	"X-Cors-Headers":      true,
	"X-Cors-Cache":        true,
	"X-Cors-Format":       true,
	"X-Cors-Extract":      true,
	"X-Cors-Callback":     true,
	"X-Cors-Iframe":       true,
	"X-Cors-Stream":       true,
	"X-Forwarded-For":     true,
	"X-Forwarded-Host":    true,
	"X-Forwarded-Proto":   true,
	"X-Forwarded-Port":    true,
	"X-Forwarded-Server":  true,
	"X-Real-Ip":           true,
	"Forwarded":           true,
	"True-Client-Ip":      true,
	"Cf-Connecting-Ip":    true,
	"Cf-Ipcountry":        true,
	"Cf-Ray":              true,
	"Cf-Visitor":          true,
	"Content-Length":      true,
	"Accept-Encoding":     true, // let Go http.Transport manage transparent gzip cleanly
}

var blockedOverrideHeaders = map[string]bool{
	"Host":                true,
	"Connection":          true,
	"Keep-Alive":          true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Proxy-Authorization": true,
	"Proxy-Authenticate":  true,
	"Content-Length":      true,
	"Te":                  true,
	"Trailers":            true,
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
	headerTimeout := cfg.UpstreamTimeout
	if headerTimeout <= 0 {
		headerTimeout = 30 * time.Second
	}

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
			ResponseHeaderTimeout: headerTimeout,
		}
	}

	h := &Handler{
		cfg:           cfg,
		resolver:      resolver,
		limiter:       limiter,
		blocklist:     blocklist,
		tracker:       tracker,
		dbHealth:      dbHealth,
		redisPing:     redisPing,
		alertCooldown: make(map[string]time.Time),
	}

	// No global Client.Timeout so SSE/long streaming responses can stay open up to plan MaxStreamDuration.
	// Standard requests apply a per-request context timeout before client.Do.
	h.client = &http.Client{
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

func (h *Handler) SetSecrets(s SecretResolver) {
	h.secrets = s
}

func (h *Handler) SetCache(c cache.Store) {
	h.cacheStore = c
}

func (h *Handler) SetAlertStore(a AlertStore) {
	h.alertStore = a
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		h.handleHealth(w, r)
		return
	}
	if r.URL.Path == "/mock" || strings.HasPrefix(r.URL.Path, "/mock/") {
		h.handleMock(w, r)
		return
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))
	if h.cfg.ProxyRegion != "" {
		w.Header().Set("X-Cors-Region", h.cfg.ProxyRegion)
	}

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

	rawTarget, isQueryStyle := extractTargetURL(r)

	rawKey, consumedAuth := auth.ExtractAPIKey(r)
	if rawKey == "" {
		h.recordAbuseOrInvalid(clientIP, origin, rawTarget, "missing_api_key")
		writeJSONError(w, http.StatusUnauthorized, "api_key_required", "API key is required. Register and activate a Pro plan at https://cors.lol/register to get an API key.")
		return
	}

	rec, err := h.resolver.Resolve(r.Context(), rawKey)
	if err != nil {
		logJSON("error", "key_lookup_failed", clientIP, "", "", "", r.Method, "", http.StatusServiceUnavailable, 0, time.Since(start), origin, err.Error())
		writeJSONError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication service temporarily unavailable")
		return
	}
	if rec != nil && rec.KeyStatus == "active" && rec.UserStatus != "suspended" && rec.Plan != "pro" && rec.Role != "admin" && (!h.cfg.AllowFreePlan || rec.UserStatus == "upgrade_required") {
		h.recordUsage(usage.Event{
			Timestamp:   start,
			UserID:      rec.UserID,
			APIKeyID:    rec.KeyID,
			IsLegacy:    rec.IsLegacy,
			StatusCode:  http.StatusPaymentRequired,
			Blocked:     true,
			LatencyMS:   time.Since(start).Milliseconds(),
			Origin:      origin,
			ClientIP:    clientIP,
			AbuseReason: "upgrade_required",
		})
		writeJSONError(
			w,
			http.StatusPaymentRequired,
			"upgrade_required",
			"The Free plan is currently unavailable. Upgrade to Pro at https://cors.lol/dashboard?tab=billing to continue.",
		)
		return
	}

	if rec == nil || rec.KeyStatus != "active" || (rec.UserStatus != "active" && !(rec.UserStatus == "upgrade_required" && rec.Plan == "pro")) {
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
		h.recordAbuseOrInvalid(clientIP, origin, rawTarget, reason)
		writeJSONError(w, http.StatusUnauthorized, reason, "API key is invalid, revoked, or account is suspended")
		return
	}

	if !rec.IsLegacy && !rec.EmailVerified {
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
			AbuseReason: "email_not_verified",
		})
		writeJSONError(
			w,
			http.StatusForbidden,
			"email_not_verified",
			"Please verify your email address at https://cors.lol/dashboard before using the API.",
		)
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
			h.maybeTriggerQuotaAlert(rec.UserID, rec.KeyID, "rate_limit_exceeded", res.Reason)
			logJSON("warn", "rate_limited", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, "", http.StatusTooManyRequests, 0, time.Since(start), origin, res.Reason)
			writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded", res.Reason)
			return
		}
	}

	if rawTarget == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_url", "Target URL is required via ?url=<encoded>, /?https://..., or /https://...")
		return
	}

	// Parse X-Cors-Headers override JSON if provided
	overrideHeaders, err := parseOverrideHeaders(r.Header.Get("X-Cors-Headers"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_cors_headers", err.Error())
		return
	}

	// Parse transform and cache options
	tOpts, err := parseTransformOptions(r, isQueryStyle)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_transform_option", err.Error())
		return
	}
	wantStream := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Cors-Stream")), "1") ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Cors-Stream")), "true") ||
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")

	rawCacheSpec := strings.TrimSpace(r.Header.Get("X-Cors-Cache"))
	if rawCacheSpec == "" && isQueryStyle {
		rawCacheSpec = strings.TrimSpace(r.URL.Query().Get("cache"))
	}
	cacheTTL, wantCache := cache.ParseTTL(rawCacheSpec, limits.MaxCacheTTL)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		wantCache = false
	}
	if wantStream {
		wantCache = false
	}

	// Resolve encrypted user secrets if any {{SECRET_NAME}} placeholder exists
	needsSecrets := secrets.HasPlaceholder(rawTarget)
	if !needsSecrets {
		for _, vals := range r.Header {
			for _, v := range vals {
				if secrets.HasPlaceholder(v) {
					needsSecrets = true
					break
				}
			}
			if needsSecrets {
				break
			}
		}
	}
	if !needsSecrets {
		for _, v := range overrideHeaders {
			if secrets.HasPlaceholder(v) {
				needsSecrets = true
				break
			}
		}
	}

	var userSecrets map[string]string
	if needsSecrets && !rec.IsLegacy && h.secrets != nil {
		userSecrets, err = h.secrets.GetUserSecrets(r.Context(), rec.UserID)
		if err != nil {
			logJSON("error", "secrets_lookup_failed", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, "", http.StatusServiceUnavailable, 0, time.Since(start), origin, err.Error())
			writeJSONError(w, http.StatusServiceUnavailable, "secrets_unavailable", "Failed to load account secrets")
			return
		}
	}

	expandedTarget := rawTarget
	usedSecretInTarget := false
	if needsSecrets {
		var missing []string
		expandedTarget, usedSecretInTarget, missing = secrets.Expand(rawTarget, userSecrets)
		if len(missing) > 0 {
			writeJSONError(w, http.StatusBadRequest, "missing_secret", fmt.Sprintf("Secret %q is not defined in your dashboard Secrets vault", missing[0]))
			return
		}
	}

	// Validate target URL AFTER secret expansion so a secret cannot sneak past SSRF checks.
	parsedTarget, blockReason, err := security.ValidateTargetURL(expandedTarget, h.cfg.AllowedPorts, h.blocklist)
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

	// Per-key target host allowlist check
	if !security.MatchesAllowedTarget(parsedTarget.Hostname(), rec.AllowedTargets) {
		h.recordUsage(usage.Event{
			Timestamp:   start,
			UserID:      rec.UserID,
			APIKeyID:    rec.KeyID,
			IsLegacy:    rec.IsLegacy,
			StatusCode:  http.StatusForbidden,
			Blocked:     true,
			LatencyMS:   time.Since(start).Milliseconds(),
			TargetHost:  parsedTarget.Hostname(),
			Origin:      origin,
			ClientIP:    clientIP,
			TargetPath:  parsedTarget.EscapedPath(),
			AbuseReason: "target_not_allowed",
		})
		writeJSONError(w, http.StatusForbidden, "target_not_allowed", "Target host is not in this API key's allowed_targets list")
		return
	}

	// Build outbound headers (forward safe client headers + apply X-Cors-Headers overrides + expand secrets)
	outHeaders := make(http.Header)
	for k, vals := range r.Header {
		canon := http.CanonicalHeaderKey(k)
		if strippedIncomingHeaders[canon] {
			continue
		}
		if consumedAuth && canon == "Authorization" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(canon), "x-cors-") {
			continue
		}
		for _, v := range vals {
			if needsSecrets {
				var missing []string
				v, _, missing = secrets.Expand(v, userSecrets)
				if len(missing) > 0 {
					writeJSONError(w, http.StatusBadRequest, "missing_secret", fmt.Sprintf("Secret %q is not defined in your dashboard Secrets vault", missing[0]))
					return
				}
			}
			outHeaders.Add(canon, v)
		}
	}
	if outHeaders.Get("Accept") == "" {
		outHeaders.Set("Accept", "*/*")
	}
	outHeaders.Set("User-Agent", h.cfg.UserAgent)
	outHeaders.Set("Via", "1.1 cors.lol")
	if clientIP != "" {
		outHeaders.Set("X-Forwarded-For", clientIP)
	}

	// Apply X-Cors-Headers overrides (allows setting forbidden browser headers such as User-Agent, Referer, Origin, Cookie)
	for k, v := range overrideHeaders {
		canon := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if canon == "" || blockedOverrideHeaders[canon] {
			continue
		}
		if needsSecrets {
			var missing []string
			v, _, missing = secrets.Expand(v, userSecrets)
			if len(missing) > 0 {
				writeJSONError(w, http.StatusBadRequest, "missing_secret", fmt.Sprintf("Secret %q is not defined in your dashboard Secrets vault", missing[0]))
				return
			}
		}
		outHeaders.Set(canon, v)
	}

	// Response cache lookup (strictly user-scoped)
	var cacheKey string
	if wantCache && h.cacheStore != nil {
		cacheKey = cache.BuildKey(rec.UserID, r.Method, parsedTarget.String(), outHeaders, tOpts.Signature())
		if cached, ok := h.cacheStore.Get(r.Context(), cacheKey); ok {
			for k, vals := range cached.Headers {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))
			w.Header().Set("X-Cors-Proxy", "cors.lol")
			if h.cfg.ProxyRegion != "" {
				w.Header().Set("X-Cors-Region", h.cfg.ProxyRegion)
			}
			w.Header().Set("X-Cors-Cache", "HIT")
			w.Header().Set("X-Cors-Cache-TTL", strconv.Itoa(cached.TTLSeconds))
			w.WriteHeader(cached.StatusCode)
			written, _ := w.Write(cached.Body)
			h.recordUsage(usage.Event{
				Timestamp:  start,
				UserID:     rec.UserID,
				APIKeyID:   rec.KeyID,
				IsLegacy:   rec.IsLegacy,
				StatusCode: cached.StatusCode,
				BytesOut:   int64(written),
				LatencyMS:  time.Since(start).Milliseconds(),
				TargetHost: parsedTarget.Hostname(),
				Origin:     origin,
				ClientIP:   clientIP,
			})
			logJSON("info", "cache_hit", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, parsedTarget.Hostname(), cached.StatusCode, int64(written), time.Since(start), origin, "")
			return
		}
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

	// Per-request timeout: longer for SSE streams, standard UpstreamTimeout for normal requests
	reqTimeout := h.cfg.UpstreamTimeout
	if reqTimeout <= 0 {
		reqTimeout = 30 * time.Second
	}
	if wantStream && limits.MaxStreamDuration > reqTimeout {
		reqTimeout = limits.MaxStreamDuration
	}
	upCtx, cancel := context.WithTimeout(r.Context(), reqTimeout)
	defer cancel()

	upReq, err := http.NewRequestWithContext(upCtx, r.Method, parsedTarget.String(), reqBody)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request_build_failed", "Failed to build upstream request")
		return
	}
	upReq.Header = outHeaders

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

		loggedPath := parsedTarget.EscapedPath()
		if usedSecretInTarget {
			loggedPath = "[redacted]"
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
			TargetPath:  loggedPath,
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

	// Build cleaned response headers: strip hop-by-hop, upstream Access-Control-*, and map Set-Cookie -> X-Cors-Set-Cookie
	respHeaders := make(http.Header)
	for key, values := range resp.Header {
		canon := http.CanonicalHeaderKey(key)
		if canon == "Set-Cookie" {
			for _, v := range values {
				respHeaders.Add("X-Cors-Set-Cookie", v)
			}
			continue
		}
		if hopByHopHeaders[canon] || strings.HasPrefix(canon, "Access-Control-") {
			continue
		}
		for _, v := range values {
			respHeaders.Add(canon, v)
		}
	}

	if tOpts.Iframe {
		transform.ApplyIframeHeaders(respHeaders)
	}

	respCT := strings.ToLower(respHeaders.Get("Content-Type"))
	isSSE := wantStream || strings.Contains(respCT, "text/event-stream") || strings.Contains(respCT, "application/x-ndjson")

	// Buffered path: when transforms or response caching are requested (and not streaming)
	if !isSSE && (tOpts.NeedsBuffer() || (wantCache && h.cacheStore != nil)) {
		readLimit := limits.MaxResponseBytes
		if !tOpts.NeedsBuffer() && limits.MaxCacheBytes > 0 && resp.ContentLength > limits.MaxCacheBytes {
			// Too large to cache: fall through to streaming copy below
			goto streamDirectly
		}

		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, readLimit+1))
		if readErr != nil {
			writeJSONError(w, http.StatusBadGateway, "upstream_read_error", "Failed to read upstream response")
			return
		}
		if int64(len(bodyBytes)) > readLimit {
			writeJSONError(w, http.StatusBadGateway, "response_too_large", fmt.Sprintf("Upstream response exceeds %d MB plan limit", limits.MaxResponseBytes>>20))
			return
		}

		finalBody := bodyBytes
		if tOpts.NeedsBuffer() {
			transformed, newCT, tErr := transform.Apply(bodyBytes, respHeaders.Get("Content-Type"), tOpts)
			if tErr != nil {
				writeJSONError(w, http.StatusUnprocessableEntity, "transform_failed", tErr.Error())
				return
			}
			finalBody = transformed
			respHeaders.Set("Content-Type", newCT)
			respHeaders.Del("Content-Length")
			respHeaders.Del("Content-Encoding")
			if tOpts.Callback != "" {
				respHeaders.Set("X-Content-Type-Options", "nosniff")
			}
		}

		cacheStatus := ""
		if wantCache && h.cacheStore != nil {
			if resp.StatusCode < 500 && int64(len(finalBody)) <= limits.MaxCacheBytes {
				h.cacheStore.Set(r.Context(), cacheKey, &cache.Entry{
					StatusCode: resp.StatusCode,
					Headers:    respHeaders,
					Body:       finalBody,
					CachedAt:   time.Now().Unix(),
					TTLSeconds: int(cacheTTL.Seconds()),
				}, cacheTTL)
				cacheStatus = "MISS"
			} else {
				cacheStatus = "BYPASS"
			}
		}

		for k, vals := range respHeaders {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))
		w.Header().Set("X-Cors-Proxy", "cors.lol")
		if h.cfg.ProxyRegion != "" {
			w.Header().Set("X-Cors-Region", h.cfg.ProxyRegion)
		}
		if cacheStatus != "" {
			w.Header().Set("X-Cors-Cache", cacheStatus)
			w.Header().Set("X-Cors-Cache-TTL", strconv.Itoa(int(cacheTTL.Seconds())))
		}
		w.WriteHeader(resp.StatusCode)
		written, _ := w.Write(finalBody)

		h.recordUsage(usage.Event{
			Timestamp:  start,
			UserID:     rec.UserID,
			APIKeyID:   rec.KeyID,
			IsLegacy:   rec.IsLegacy,
			StatusCode: resp.StatusCode,
			BytesIn:    bytesIn,
			BytesOut:   int64(written),
			LatencyMS:  time.Since(start).Milliseconds(),
			TargetHost: parsedTarget.Hostname(),
			Origin:     origin,
			ClientIP:   clientIP,
		})
		logJSON("info", "proxied", clientIP, rec.UserID, rec.KeyID, rec.Plan, r.Method, parsedTarget.Hostname(), resp.StatusCode, int64(written), time.Since(start), origin, "")
		return
	}

streamDirectly:
	for k, vals := range respHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	setCORSHeaders(w, origin, r.Header.Get("Access-Control-Request-Headers"))
	w.Header().Set("X-Cors-Proxy", "cors.lol")
	if h.cfg.ProxyRegion != "" {
		w.Header().Set("X-Cors-Region", h.cfg.ProxyRegion)
	}
	if wantCache {
		w.Header().Set("X-Cors-Cache", "BYPASS")
	}
	if isSSE {
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.WriteHeader(resp.StatusCode)

	var written int64
	var copyErr error
	if isSSE {
		written, copyErr = flushCopy(w, io.LimitReader(resp.Body, limits.MaxResponseBytes))
	} else {
		written, copyErr = io.Copy(w, io.LimitReader(resp.Body, limits.MaxResponseBytes))
	}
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

// extractTargetURL supports three formats:
// 1. Query param:  /?url=https%3A%2F%2Fapi.example.com%2Fv1
// 2. Path-style:   /https://api.example.com/v1?foo=bar
// 3. Raw query:    /?https://api.example.com/v1?foo=bar
func extractTargetURL(r *http.Request) (target string, isQueryStyle bool) {
	if u := strings.TrimSpace(r.URL.Query().Get("url")); u != "" {
		return u, true
	}

	// Path-style: /https://example.com/path?a=1
	rawPath := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	if strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://") ||
		strings.HasPrefix(rawPath, "http:/") || strings.HasPrefix(rawPath, "https:/") {
		// Traefik / http.ServeMux may collapse "https://" into "https:/" in r.URL.Path
		t := strings.TrimPrefix(r.URL.Path, "/")
		if strings.HasPrefix(t, "https:/") && !strings.HasPrefix(t, "https://") {
			t = "https://" + strings.TrimPrefix(t, "https:/")
		} else if strings.HasPrefix(t, "http:/") && !strings.HasPrefix(t, "http://") {
			t = "http://" + strings.TrimPrefix(t, "http:/")
		}
		if r.URL.RawQuery != "" {
			t += "?" + r.URL.RawQuery
		}
		return t, false
	}

	// Raw query style (Corsfix style): /?https://example.com/path?a=1
	rawQ := strings.TrimSpace(r.URL.RawQuery)
	if strings.HasPrefix(rawQ, "http://") || strings.HasPrefix(rawQ, "https://") {
		return rawQ, false
	}
	if dec, err := url.QueryUnescape(rawQ); err == nil {
		dec = strings.TrimSpace(dec)
		if strings.HasPrefix(dec, "http://") || strings.HasPrefix(dec, "https://") {
			return dec, false
		}
	}

	return "", true
}

func parseOverrideHeaders(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 16384 {
		return nil, errors.New("X-Cors-Headers exceeds 16 KB limit")
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, errors.New("X-Cors-Headers must be a valid JSON object of string key-value pairs")
	}
	if len(parsed) > 32 {
		return nil, errors.New("X-Cors-Headers supports at most 32 headers")
	}
	return parsed, nil
}

func parseTransformOptions(r *http.Request, isQueryStyle bool) (transform.Options, error) {
	q := r.URL.Query()
	getOpt := func(headerName, queryName string) string {
		if v := strings.TrimSpace(r.Header.Get(headerName)); v != "" {
			return v
		}
		if isQueryStyle {
			return strings.TrimSpace(q.Get(queryName))
		}
		return ""
	}

	opts := transform.Options{
		Format:      strings.ToLower(getOpt("X-Cors-Format", "format")),
		Extract:     getOpt("X-Cors-Extract", "extract"),
		Callback:    getOpt("X-Cors-Callback", "callback"),
		ImageFit:    strings.ToLower(getOpt("X-Cors-Image-Fit", "img_fit")),
		ImageFormat: strings.ToLower(getOpt("X-Cors-Image-Format", "img_format")),
	}
	if opts.Format != "" && opts.Format != "json" {
		return opts, errors.New("format must be 'json'")
	}
	if opts.Callback != "" && !transform.ValidateCallback(opts.Callback) {
		return opts, errors.New("invalid JSONP callback name")
	}
	iframeVal := strings.ToLower(getOpt("X-Cors-Iframe", "iframe"))
	opts.Iframe = iframeVal == "1" || iframeVal == "true" || iframeVal == "yes"

	if wStr := getOpt("X-Cors-Image-Width", "img_w"); wStr != "" {
		w, err := strconv.Atoi(wStr)
		if err != nil || w < 1 || w > 2048 {
			return opts, errors.New("img_w must be between 1 and 2048")
		}
		opts.ImageWidth = w
	}
	if hStr := getOpt("X-Cors-Image-Height", "img_h"); hStr != "" {
		hv, err := strconv.Atoi(hStr)
		if err != nil || hv < 1 || hv > 2048 {
			return opts, errors.New("img_h must be between 1 and 2048")
		}
		opts.ImageHeight = hv
	}
	if qStr := getOpt("X-Cors-Image-Quality", "img_q"); qStr != "" {
		qv, err := strconv.Atoi(qStr)
		if err != nil || qv < 1 || qv > 100 {
			return opts, errors.New("img_q must be between 1 and 100")
		}
		opts.ImageQual = qv
	}
	return opts, nil
}

func flushCopy(w http.ResponseWriter, src io.Reader) (int64, error) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 8*1024)
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			wn, wErr := w.Write(buf[:n])
			total += int64(wn)
			if canFlush {
				flusher.Flush()
			}
			if wErr != nil {
				return total, wErr
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				return total, nil
			}
			return total, rErr
		}
	}
}

func (h *Handler) maybeTriggerQuotaAlert(userID, keyID, eventType, detail string) {
	if h.alertStore == nil || userID == "" || userID == "legacy-pro" {
		return
	}
	now := time.Now()
	h.alertMu.Lock()
	if next, ok := h.alertCooldown[userID]; ok && now.Before(next) {
		h.alertMu.Unlock()
		return
	}
	h.alertCooldown[userID] = now.Add(1 * time.Hour)
	h.alertMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		alert, err := h.alertStore.LoadActiveQuotaAlert(ctx, userID)
		if err != nil || alert == nil || !alert.Active || !alert.NotifyRateLimit || alert.WebhookURL == "" {
			return
		}
		if alert.LastTriggeredAt.Valid && time.Since(alert.LastTriggeredAt.Time) < 1*time.Hour {
			return
		}
		if _, _, err := security.ValidateTargetURL(alert.WebhookURL, h.cfg.AllowedPorts, h.blocklist); err != nil {
			return
		}
		payload, _ := json.Marshal(map[string]interface{}{
			"event":     eventType,
			"service":   "cors.lol",
			"user_id":   userID,
			"api_key":   keyID,
			"detail":    detail,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, alert.WebhookURL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", h.cfg.UserAgent)
		resp, err := h.client.Do(req)
		code := 0
		if err == nil && resp != nil {
			code = resp.StatusCode
			_ = resp.Body.Close()
		}
		_ = h.alertStore.MarkQuotaAlertTriggered(ctx, userID, code)
	}()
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
		"region": h.cfg.ProxyRegion,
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
		w.Header().Set("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization, X-API-Key, X-Cors-Api-Key, X-Cors-Headers, X-Cors-Cache, X-Cors-Format, X-Cors-Extract, X-Cors-Callback, X-Cors-Iframe, X-Cors-Stream, X-Cors-Image-Width, X-Cors-Image-Height, X-Cors-Image-Fit, X-Cors-Image-Format, X-Cors-Image-Quality")
	}
	w.Header().Set("Access-Control-Expose-Headers", "X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, X-Cors-Proxy, X-Cors-Cache, X-Cors-Cache-TTL, X-Cors-Set-Cookie, X-Cors-Region, Content-Type, Content-Length, ETag, Last-Modified")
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
