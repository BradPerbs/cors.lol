package security

import (
	"net"
	"net/http/httptest"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"172.18.0.7",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		if !IsBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected IP %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		if IsBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected IP %s to be allowed", s)
		}
	}
}

func TestValidateTargetURL(t *testing.T) {
	bl := NewBlocklist([]string{"evil.example"}, []string{"/secret-admin"})
	ports := map[int]bool{80: true, 443: true}

	cases := []struct {
		raw       string
		wantError bool
	}{
		{"https://api.github.com/repos/golang/go", false},
		{"http://example.com/data.json", false},
		{"example.com/no-scheme", false},
		{"http://127.0.0.1/admin", true},
		{"http://169.254.169.254/latest/meta-data/", true},
		{"http://172.18.0.7:8080/", true},
		{"http://localhost/test", true},
		{"http://foo.internal/api", true},
		{"https://example.com:8443/api", true},
		{"file:///etc/passwd", true},
		{"gopher://127.0.0.1:6379/", true},
		{"https://user:pass@example.com/api", true},
		{"https://iptv.example.com/player_api.php?username=a&password=b", true},
		{"https://site.example.com/wp-login.php", true},
		{"https://evil.example/data", true},
		{"https://good.example/secret-admin/panel", true},
	}

	for _, tc := range cases {
		_, _, err := ValidateTargetURL(tc.raw, ports, bl)
		if tc.wantError && err == nil {
			t.Errorf("ValidateTargetURL(%q) expected error, got nil", tc.raw)
		}
		if !tc.wantError && err != nil {
			t.Errorf("ValidateTargetURL(%q) unexpected error: %v", tc.raw, err)
		}
	}
}

func TestExtractClientIP(t *testing.T) {
	_, dockerNet, _ := net.ParseCIDR("172.16.0.0/12")
	trusted := []*net.IPNet{dockerNet}

	// Behind Traefik (172.18.0.7), real client is rightmost untrusted IP in XFF
	req := httptest.NewRequest("GET", "https://api.cors.lol/", nil)
	req.RemoteAddr = "172.18.0.7:54321"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.55")
	if got := ExtractClientIP(req, trusted); got != "203.0.113.55" {
		t.Fatalf("expected 203.0.113.55, got %s", got)
	}

	// Direct untrusted client cannot spoof X-Forwarded-For
	req2 := httptest.NewRequest("GET", "https://api.cors.lol/", nil)
	req2.RemoteAddr = "198.51.100.10:44444"
	req2.Header.Set("X-Forwarded-For", "1.1.1.1")
	if got := ExtractClientIP(req2, trusted); got != "198.51.100.10" {
		t.Fatalf("expected 198.51.100.10, got %s", got)
	}
}

func TestMatchesAllowedOrigin(t *testing.T) {
	if !MatchesAllowedOrigin("https://anything.com", nil) {
		t.Fatal("empty allowlist should allow any origin")
	}
	allow := []string{"https://app.example.com", "*.trusted.dev", "http://localhost:3000"}
	if !MatchesAllowedOrigin("https://app.example.com", allow) {
		t.Fatal("exact origin should match")
	}
	if !MatchesAllowedOrigin("https://sub.trusted.dev", allow) {
		t.Fatal("wildcard subdomain should match")
	}
	if MatchesAllowedOrigin("https://trusted.dev", allow) {
		t.Fatal("bare domain should not match *.trusted.dev")
	}
	if MatchesAllowedOrigin("https://evil.com", allow) {
		t.Fatal("unlisted origin should not match")
	}
	if MatchesAllowedOrigin("", allow) {
		t.Fatal("missing origin should not match non-empty allowlist")
	}
}
