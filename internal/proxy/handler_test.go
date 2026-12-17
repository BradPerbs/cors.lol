package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cors.lol/internal/config"
	"cors.lol/internal/db"
	"cors.lol/internal/ratelimit"
	"cors.lol/internal/security"
)

type fakeResolver struct {
	keys map[string]*db.APIKeyRecord
}

func (f *fakeResolver) Resolve(_ context.Context, rawKey string) (*db.APIKeyRecord, error) {
	return f.keys[rawKey], nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func newTestConfig() *config.Config {
	_, dockerNet, _ := net.ParseCIDR("172.16.0.0/12")
	return &config.Config{
		Port:              "3047",
		TrustedProxyCIDRs: []*net.IPNet{dockerNet},
		UserAgent:         "CorsLol-Proxy/2.0 (+https://cors.lol/terms)",
		AllowedPorts:      map[int]bool{80: true, 443: true},
		MaxRedirects:      3,
		UpstreamTimeout:   5 * time.Second,
		InvalidKeyRPM:     30,
		AllowFreePlan:     true,
		FreeLimits: config.PlanLimits{
			RPM:              2,
			DailyLimit:       10,
			MaxRequestBytes:  1024,
			MaxResponseBytes: 64,
		},
		ProLimits: config.PlanLimits{
			RPM:              100,
			DailyLimit:       0,
			MaxRequestBytes:  4096,
			MaxResponseBytes: 1024,
		},
	}
}

func TestHandlerAuthPreflightSSRFAndHeaders(t *testing.T) {
	cfg := newTestConfig()
	resolver := &fakeResolver{
		keys: map[string]*db.APIKeyRecord{
			"clol_live_free": {
				KeyID:         "k1",
				UserID:        "u1",
				Plan:          "free",
				KeyStatus:     "active",
				UserStatus:    "active",
				EmailVerified: true,
			},
			"clol_live_origin": {
				KeyID:          "k2",
				UserID:         "u2",
				Plan:           "pro",
				KeyStatus:      "active",
				UserStatus:     "active",
				EmailVerified:  true,
				AllowedOrigins: []string{"https://myapp.example"},
			},
			"clol_live_revoked": {
				KeyID:         "k3",
				UserID:        "u3",
				Plan:          "free",
				KeyStatus:     "revoked",
				UserStatus:    "active",
				EmailVerified: true,
			},
		},
	}

	var capturedReq *http.Request
	var capturedBody string
	mockTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		capturedReq = req.Clone(req.Context())
		if req.Body != nil {
			b, _ := io.ReadAll(req.Body)
			capturedBody = string(b)
		}
		if req.URL.Path == "/redirect-loopback" {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"http://127.0.0.1/secret"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    req,
			}, nil
		}
		if req.URL.Path == "/huge" {
			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: 2048,
				Header:        http.Header{"Content-Type": []string{"text/plain"}},
				Body:          io.NopCloser(bytes.NewReader(make([]byte, 2048))),
				Request:       req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":                []string{"application/json"},
				"Set-Cookie":                  []string{"session=secret; HttpOnly"},
				"Access-Control-Allow-Origin": []string{"https://upstream-only.example"},
			},
			Body:    io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request: req,
		}, nil
	})

	h := NewHandler(cfg, resolver, ratelimit.NewMemoryLimiter(), security.NewBlocklist(nil, nil), nil, nil, nil, mockTransport)

	// 1. Preflight OPTIONS must succeed without API key
	optReq := httptest.NewRequest(http.MethodOptions, "https://api.cors.lol/?url=https://example.com", nil)
	optReq.Header.Set("Origin", "https://frontend.example")
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS expected 204, got %d", optRec.Code)
	}
	if optRec.Header().Get("Access-Control-Allow-Origin") != "https://frontend.example" {
		t.Fatalf("unexpected ACAO header: %q", optRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 2. Missing key rejected with 401
	noKeyReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://example.com", nil)
	noKeyRec := httptest.NewRecorder()
	h.ServeHTTP(noKeyRec, noKeyReq)
	if noKeyRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing key expected 401, got %d", noKeyRec.Code)
	}

	// 3. Revoked key rejected with 401
	revReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://example.com", nil)
	revReq.Header.Set("X-API-Key", "clol_live_revoked")
	revRec := httptest.NewRecorder()
	h.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key expected 401, got %d", revRec.Code)
	}

	// 4. Valid POST with x-api-key forwards method, body, honest UA, Via, XFF, strips Set-Cookie, deduplicates CORS
	postReq := httptest.NewRequest(http.MethodPost, "https://api.cors.lol/?url=https://api.example.com/v1/items", strings.NewReader(`{"a":1}`))
	postReq.RemoteAddr = "172.18.0.7:12345"
	postReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	postReq.Header.Set("Origin", "https://myapp.example")
	postReq.Header.Set("X-API-Key", "clol_live_origin")
	postReq.Header.Set("Authorization", "Bearer upstream-token")
	postReq.Header.Set("Content-Type", "application/json")
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("valid POST expected 200, got %d: %s", postRec.Code, postRec.Body.String())
	}
	if capturedReq.Method != http.MethodPost || capturedBody != `{"a":1}` {
		t.Fatalf("expected POST with body, got %s %q", capturedReq.Method, capturedBody)
	}
	if capturedReq.Header.Get("User-Agent") != cfg.UserAgent {
		t.Fatalf("expected honest UA, got %q", capturedReq.Header.Get("User-Agent"))
	}
	if capturedReq.Header.Get("Via") != "1.1 cors.lol" {
		t.Fatalf("expected Via header, got %q", capturedReq.Header.Get("Via"))
	}
	if capturedReq.Header.Get("X-Forwarded-For") != "198.51.100.77" {
		t.Fatalf("expected real client IP in XFF, got %q", capturedReq.Header.Get("X-Forwarded-For"))
	}
	if capturedReq.Header.Get("Authorization") != "Bearer upstream-token" {
		t.Fatalf("expected upstream Authorization preserved, got %q", capturedReq.Header.Get("Authorization"))
	}
	if postRec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("expected Set-Cookie stripped, got %q", postRec.Header().Get("Set-Cookie"))
	}
	if vals := postRec.Header().Values("Access-Control-Allow-Origin"); len(vals) != 1 || vals[0] != "https://myapp.example" {
		t.Fatalf("expected single ACAO header, got %v", vals)
	}

	// 5. Origin allowlist rejection
	badOriginReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/", nil)
	badOriginReq.Header.Set("Origin", "https://untrusted.example")
	badOriginReq.Header.Set("X-API-Key", "clol_live_origin")
	badOriginRec := httptest.NewRecorder()
	h.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("unlisted origin expected 403, got %d", badOriginRec.Code)
	}

	// 6. Redirect to loopback blocked with 403
	redirReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/redirect-loopback", nil)
	redirReq.Header.Set("X-API-Key", "clol_live_free")
	redirRec := httptest.NewRecorder()
	h.ServeHTTP(redirRec, redirReq)
	if redirRec.Code != http.StatusForbidden {
		t.Fatalf("redirect to loopback expected 403, got %d: %s", redirRec.Code, redirRec.Body.String())
	}

	// 7. Response exceeding Free plan limit (64 bytes) rejected with 502
	hugeReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/huge", nil)
	hugeReq.Header.Set("X-API-Key", "clol_live_free")
	hugeRec := httptest.NewRecorder()
	h.ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusBadGateway {
		t.Fatalf("oversized response expected 502, got %d", hugeRec.Code)
	}

	// 8. Third request on Free key (RPM=2) returns 429
	rlReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/ok", nil)
	rlReq.Header.Set("X-API-Key", "clol_live_free")
	rlRec := httptest.NewRecorder()
	h.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd request, got %d", rlRec.Code)
	}
}
