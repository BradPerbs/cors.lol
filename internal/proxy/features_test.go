package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cors.lol/internal/cache"
	"cors.lol/internal/db"
	"cors.lol/internal/ratelimit"
	"cors.lol/internal/secrets"
	"cors.lol/internal/security"
)

type fakeSecretResolver struct {
	byUser map[string]map[string]string
}

func (f *fakeSecretResolver) GetUserSecrets(_ context.Context, userID string) (map[string]string, error) {
	return f.byUser[userID], nil
}

func makeSamplePNG(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 38, G: 177, B: 255, A: 255})
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func TestAdvancedProxyFeatures(t *testing.T) {
	cfg := newTestConfig()
	cfg.ProxyRegion = "eu"
	cfg.ProLimits.MaxResponseBytes = 1024 * 1024
	cfg.ProLimits.MaxCacheTTL = time.Hour
	cfg.ProLimits.MaxCacheBytes = 1024 * 1024
	cfg.ProLimits.MaxStreamDuration = 5 * time.Second

	resolver := &fakeResolver{
		keys: map[string]*db.APIKeyRecord{
			"clol_live_pro": {
				KeyID:         "kp1",
				UserID:        "u-pro",
				Plan:          "pro",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "active",
				EmailVerified: true,
			},
			"clol_live_pinned": {
				KeyID:          "kp2",
				UserID:         "u-pro",
				Plan:           "pro",
				KeyEnv:         "live",
				KeyStatus:      "active",
				UserStatus:     "active",
				EmailVerified:  true,
				AllowedTargets: []string{"api.github.com", "*.example.com"},
			},
		},
	}

	secretRes := &fakeSecretResolver{
		byUser: map[string]map[string]string{
			"u-pro": {
				"UPSTREAM_TOKEN": "s3cr3t-token-xyz",
				"QUERY_KEY":      "qk-999",
				"EVIL_HOST":      "127.0.0.1",
			},
		},
	}

	var hits int32
	samplePNG := makeSamplePNG(200, 100)

	mockTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		atomic.AddInt32(&hits, 1)
		switch req.URL.Path {
		case "/echo":
			body, _ := json.Marshal(map[string]string{
				"url":        req.URL.String(),
				"ua":         req.Header.Get("User-Agent"),
				"referer":    req.Header.Get("Referer"),
				"cookie":     req.Header.Get("Cookie"),
				"custom":     req.Header.Get("X-Custom-Client"),
				"auth":       req.Header.Get("Authorization"),
				"upstream_k": req.Header.Get("X-Upstream-Key"),
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type": []string{"application/json"},
					"Set-Cookie":   []string{"sid=abc123; Path=/; HttpOnly"},
				},
				Body:    io.NopCloser(bytes.NewReader(body)),
				Request: req,
			}, nil
		case "/csv":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/csv"}},
				Body:       io.NopCloser(strings.NewReader("name,score\nAlice,95\nBob,88\n")),
				Request:    req,
			}, nil
		case "/rss":
			rss := `<?xml version="1.0"?><rss version="2.0"><channel><title>Feed</title><item><title>Post 1</title><link>https://example.com/1</link></item></channel></rss>`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/rss+xml"}},
				Body:       io.NopCloser(strings.NewReader(rss)),
				Request:    req,
			}, nil
		case "/page":
			html := `<html><body><h1 class="title">Hello Cors.lol</h1><a href="https://cors.lol">Docs</a></body></html>`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":            []string{"text/html"},
					"X-Frame-Options":         []string{"DENY"},
					"Content-Security-Policy": []string{"default-src 'self'; frame-ancestors 'none'; img-src *"},
				},
				Body:    io.NopCloser(strings.NewReader(html)),
				Request: req,
			}, nil
		case "/img.png":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"image/png"}},
				Body:       io.NopCloser(bytes.NewReader(samplePNG)),
				Request:    req,
			}, nil
		case "/stream":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader("data: one\n\ndata: two\n\n")),
				Request:    req,
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Request:    req,
			}, nil
		}
	})

	h := NewHandler(cfg, resolver, ratelimit.NewMemoryLimiter(), security.NewBlocklist(nil, nil), nil, nil, nil, mockTransport)
	h.SetSecrets(secretRes)
	h.SetCache(cache.NewMemoryStore(100))

	// 1. Path-style URL + custom header forwarding + X-Cors-Headers + secrets expansion + X-Cors-Set-Cookie
	req := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/https://api.example.com/echo?api_key={{QUERY_KEY}}", nil)
	req.Header.Set("X-API-Key", "clol_live_pro")
	req.Header.Set("X-Custom-Client", "hello-custom")
	req.Header.Set("Authorization", "Bearer {{UPSTREAM_TOKEN}}")
	req.Header.Set("X-Cors-Headers", `{"User-Agent":"CustomBot/1.0","Referer":"https://ref.example","Cookie":"theme=dark","X-Upstream-Key":"{{UPSTREAM_TOKEN}}"}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("path-style + secrets expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var echoed map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &echoed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if echoed["ua"] != "CustomBot/1.0" || echoed["referer"] != "https://ref.example" || echoed["cookie"] != "theme=dark" {
		t.Fatalf("override headers mismatch: %+v", echoed)
	}
	if echoed["custom"] != "hello-custom" || echoed["auth"] != "Bearer s3cr3t-token-xyz" || echoed["upstream_k"] != "s3cr3t-token-xyz" {
		t.Fatalf("forwarded/secret headers mismatch: %+v", echoed)
	}
	if !strings.Contains(echoed["url"], "api_key=qk-999") {
		t.Fatalf("query secret not expanded: %q", echoed["url"])
	}
	if rec.Header().Get("Set-Cookie") != "" || !strings.Contains(rec.Header().Get("X-Cors-Set-Cookie"), "sid=abc123") {
		t.Fatalf("expected X-Cors-Set-Cookie mapped and Set-Cookie stripped, got Set-Cookie=%q X-Cors-Set-Cookie=%q",
			rec.Header().Get("Set-Cookie"), rec.Header().Get("X-Cors-Set-Cookie"))
	}
	if rec.Header().Get("X-Cors-Region") != "eu" {
		t.Fatalf("expected X-Cors-Region eu, got %q", rec.Header().Get("X-Cors-Region"))
	}

	// 2. Secret expanding into loopback IP MUST still be blocked by SSRF
	ssrfSecReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=http://{{EVIL_HOST}}/admin", nil)
	ssrfSecReq.Header.Set("X-API-Key", "clol_live_pro")
	ssrfSecRec := httptest.NewRecorder()
	h.ServeHTTP(ssrfSecRec, ssrfSecReq)
	if ssrfSecRec.Code != http.StatusForbidden {
		t.Fatalf("SSRF via secret expected 403, got %d: %s", ssrfSecRec.Code, ssrfSecRec.Body.String())
	}

	// 3. Target host allowlist
	okTarget := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://sub.example.com/ok", nil)
	okTarget.Header.Set("X-API-Key", "clol_live_pinned")
	okTargetRec := httptest.NewRecorder()
	h.ServeHTTP(okTargetRec, okTarget)
	if okTargetRec.Code != http.StatusOK {
		t.Fatalf("allowed target expected 200, got %d", okTargetRec.Code)
	}
	badTarget := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://other.org/ok", nil)
	badTarget.Header.Set("X-API-Key", "clol_live_pinned")
	badTargetRec := httptest.NewRecorder()
	h.ServeHTTP(badTargetRec, badTarget)
	if badTargetRec.Code != http.StatusForbidden {
		t.Fatalf("unlisted target expected 403, got %d", badTargetRec.Code)
	}

	// 4. Response caching MISS -> HIT
	beforeHits := atomic.LoadInt32(&hits)
	for i := 0; i < 2; i++ {
		cReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/cached&cache=60s", nil)
		cReq.Header.Set("X-API-Key", "clol_live_pro")
		cRec := httptest.NewRecorder()
		h.ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusOK {
			t.Fatalf("cache req %d expected 200, got %d", i, cRec.Code)
		}
		want := "MISS"
		if i == 1 {
			want = "HIT"
		}
		if cRec.Header().Get("X-Cors-Cache") != want {
			t.Fatalf("req %d expected X-Cors-Cache=%s, got %q", i, want, cRec.Header().Get("X-Cors-Cache"))
		}
	}
	if atomic.LoadInt32(&hits) != beforeHits+1 {
		t.Fatalf("expected upstream called once on cached request, delta=%d", atomic.LoadInt32(&hits)-beforeHits)
	}

	// 5. CSV -> JSON + JSONP
	csvReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/csv&format=json&callback=onRows", nil)
	csvReq.Header.Set("X-API-Key", "clol_live_pro")
	csvRec := httptest.NewRecorder()
	h.ServeHTTP(csvRec, csvReq)
	if csvRec.Code != http.StatusOK || !strings.Contains(csvRec.Body.String(), `onRows([{"name":"Alice","score":"95"}`) {
		t.Fatalf("csv+jsonp failed: %d %s", csvRec.Code, csvRec.Body.String())
	}

	// 6. RSS -> JSON
	rssReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/rss&format=json", nil)
	rssReq.Header.Set("X-API-Key", "clol_live_pro")
	rssRec := httptest.NewRecorder()
	h.ServeHTTP(rssRec, rssReq)
	if rssRec.Code != http.StatusOK || !strings.Contains(rssRec.Body.String(), `"type":"rss"`) {
		t.Fatalf("rss->json failed: %d %s", rssRec.Code, rssRec.Body.String())
	}

	// 7. HTML CSS selector extraction
	extReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/page&extract=h1.title", nil)
	extReq.Header.Set("X-API-Key", "clol_live_pro")
	extRec := httptest.NewRecorder()
	h.ServeHTTP(extRec, extReq)
	if extRec.Code != http.StatusOK || !strings.Contains(extRec.Body.String(), `"Hello Cors.lol"`) {
		t.Fatalf("html extract failed: %d %s", extRec.Code, extRec.Body.String())
	}

	// 8. iFrame unblocking
	ifReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/page&iframe=1", nil)
	ifReq.Header.Set("X-API-Key", "clol_live_pro")
	ifRec := httptest.NewRecorder()
	h.ServeHTTP(ifRec, ifReq)
	if ifRec.Header().Get("X-Frame-Options") != "" || strings.Contains(ifRec.Header().Get("Content-Security-Policy"), "frame-ancestors") {
		t.Fatalf("iframe headers not stripped: XFO=%q CSP=%q", ifRec.Header().Get("X-Frame-Options"), ifRec.Header().Get("Content-Security-Policy"))
	}

	// 9. Image transform resize & format convert
	imgReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/img.png&img_w=50&img_format=jpeg", nil)
	imgReq.Header.Set("X-API-Key", "clol_live_pro")
	imgRec := httptest.NewRecorder()
	h.ServeHTTP(imgRec, imgReq)
	if imgRec.Code != http.StatusOK || imgRec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("image transform failed: %d CT=%q body=%s", imgRec.Code, imgRec.Header().Get("Content-Type"), imgRec.Body.String())
	}
	imgCfg, _, err := image.DecodeConfig(bytes.NewReader(imgRec.Body.Bytes()))
	if err != nil || imgCfg.Width != 50 || imgCfg.Height != 25 {
		t.Fatalf("resized image expected 50x25, got %dx%d err=%v", imgCfg.Width, imgCfg.Height, err)
	}

	// 10. SSE streaming
	sseReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.example.com/stream", nil)
	sseReq.Header.Set("X-API-Key", "clol_live_pro")
	sseRec := httptest.NewRecorder()
	h.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK || sseRec.Header().Get("X-Accel-Buffering") != "no" || !strings.Contains(sseRec.Body.String(), "data: two") {
		t.Fatalf("sse stream failed: %d headers=%v body=%q", sseRec.Code, sseRec.Header(), sseRec.Body.String())
	}

	// 11. /mock endpoint (CORS allow, CORS block, SSE)
	mockReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/mock?status=201&cors=allow", nil)
	mockReq.Header.Set("Origin", "https://app.test")
	mockRec := httptest.NewRecorder()
	h.ServeHTTP(mockRec, mockReq)
	if mockRec.Code != http.StatusCreated || mockRec.Header().Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Fatalf("mock allow failed: %d ACAO=%q", mockRec.Code, mockRec.Header().Get("Access-Control-Allow-Origin"))
	}

	mockBlkReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/mock?cors=block", nil)
	mockBlkReq.Header.Set("Origin", "https://app.test")
	mockBlkRec := httptest.NewRecorder()
	h.ServeHTTP(mockBlkRec, mockBlkReq)
	if mockBlkRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("mock block should omit ACAO, got %q", mockBlkRec.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestSecretsRoundTrip(t *testing.T) {
	key := secrets.DeriveKey("test-master-key", "")
	enc, err := secrets.Encrypt(key, "sk_live_super_secret_12345")
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	dec, err := secrets.Decrypt(key, enc)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if dec != "sk_live_super_secret_12345" {
		t.Fatalf("expected exact round-trip, got %q", dec)
	}
}

func TestUpgradeRequiredStatus(t *testing.T) {
	cfg := newTestConfig()
	resolver := &fakeResolver{
		keys: map[string]*db.APIKeyRecord{
			"clol_live_free_locked": {
				KeyID:         "k-lock",
				UserID:        "u-lock",
				Plan:          "free",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "upgrade_required",
				EmailVerified: true,
			},
			"clol_live_pro_unlocked": {
				KeyID:         "k-pro",
				UserID:        "u-pro",
				Plan:          "pro",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "upgrade_required",
				EmailVerified: true,
			},
			"clol_live_unverified": {
				KeyID:         "k-unv",
				UserID:        "u-unv",
				Plan:          "free",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "active",
				EmailVerified: false,
			},
		},
	}

	mockTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})

	h := NewHandler(cfg, resolver, ratelimit.NewMemoryLimiter(), security.NewBlocklist(nil, nil), nil, nil, nil, mockTransport)

	req := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.github.com/zen", nil)
	req.Header.Set("X-Cors-Api-Key", "clol_live_free_locked")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), `"upgrade_required"`) {
		t.Fatalf("expected 402 upgrade_required for locked free account, got %d %s", rec.Code, rec.Body.String())
	}

	proReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.github.com/zen", nil)
	proReq.Header.Set("X-Cors-Api-Key", "clol_live_pro_unlocked")
	proRec := httptest.NewRecorder()
	h.ServeHTTP(proRec, proReq)
	if proRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for pro account, got %d %s", proRec.Code, proRec.Body.String())
	}

	unvReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.github.com/zen", nil)
	unvReq.Header.Set("X-Cors-Api-Key", "clol_live_unverified")
	unvRec := httptest.NewRecorder()
	h.ServeHTTP(unvRec, unvReq)
	if unvRec.Code != http.StatusForbidden || !strings.Contains(unvRec.Body.String(), `"email_not_verified"`) {
		t.Fatalf("expected 403 email_not_verified for unverified user, got %d %s", unvRec.Code, unvRec.Body.String())
	}

	// When AllowFreePlan is false (default), even active free accounts are blocked with 402
	cfgNoFree := newTestConfig()
	cfgNoFree.AllowFreePlan = false
	resolverNoFree := &fakeResolver{
		keys: map[string]*db.APIKeyRecord{
			"clol_live_free_active": {
				KeyID:         "k-free-active",
				UserID:        "u-free-active",
				Plan:          "free",
				Role:          "user",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "active",
				EmailVerified: true,
			},
			"clol_live_admin_free": {
				KeyID:         "k-admin",
				UserID:        "u-admin",
				Plan:          "free",
				Role:          "admin",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "active",
				EmailVerified: true,
			},
			"clol_live_pro_active": {
				KeyID:         "k-pro-active",
				UserID:        "u-pro-active",
				Plan:          "pro",
				Role:          "user",
				KeyEnv:        "live",
				KeyStatus:     "active",
				UserStatus:    "active",
				EmailVerified: true,
			},
		},
	}
	hNoFree := NewHandler(cfgNoFree, resolverNoFree, ratelimit.NewMemoryLimiter(), security.NewBlocklist(nil, nil), nil, nil, nil, mockTransport)

	freeBlockedReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.github.com/zen", nil)
	freeBlockedReq.Header.Set("X-Cors-Api-Key", "clol_live_free_active")
	freeBlockedRec := httptest.NewRecorder()
	hNoFree.ServeHTTP(freeBlockedRec, freeBlockedReq)
	if freeBlockedRec.Code != http.StatusPaymentRequired || !strings.Contains(freeBlockedRec.Body.String(), `"upgrade_required"`) {
		t.Fatalf("expected 402 upgrade_required for active free user when AllowFreePlan=false, got %d %s", freeBlockedRec.Code, freeBlockedRec.Body.String())
	}

	adminReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.github.com/zen", nil)
	adminReq.Header.Set("X-Cors-Api-Key", "clol_live_admin_free")
	adminRec := httptest.NewRecorder()
	hNoFree.ServeHTTP(adminRec, adminReq)
	if adminRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin key when AllowFreePlan=false, got %d %s", adminRec.Code, adminRec.Body.String())
	}

	proOkReq := httptest.NewRequest(http.MethodGet, "https://api.cors.lol/?url=https://api.github.com/zen", nil)
	proOkReq.Header.Set("X-Cors-Api-Key", "clol_live_pro_active")
	proOkRec := httptest.NewRecorder()
	hNoFree.ServeHTTP(proOkRec, proOkReq)
	if proOkRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for pro key when AllowFreePlan=false, got %d %s", proOkRec.Code, proOkRec.Body.String())
	}
}
