package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrBlockedDestination = errors.New("destination is blocked by security policy")
	ErrInvalidTargetURL   = errors.New("invalid target URL")
)

var blockedCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",          // RFC 1122 "this" network
		"10.0.0.0/8",         // RFC 1918 private
		"100.64.0.0/10",      // RFC 6598 CGNAT
		"127.0.0.0/8",        // Loopback
		"169.254.0.0/16",     // Link-local & cloud metadata (169.254.169.254)
		"172.16.0.0/12",      // RFC 1918 private (Docker / Coolify internal network)
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // TEST-NET-1
		"192.168.0.0/16",     // RFC 1918 private
		"198.18.0.0/15",      // Benchmarking
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // Multicast
		"240.0.0.0/4",        // Reserved / broadcast
		"::/128",             // Unspecified IPv6
		"::1/128",            // Loopback IPv6
		"100::/64",           // Discard-only IPv6
		"2001:db8::/32",      // Documentation IPv6
		"fc00::/7",           // Unique local IPv6
		"fe80::/10",          // Link-local IPv6
		"ff00::/8",           // Multicast IPv6
	}
	for _, c := range cidrs {
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil {
			blockedCIDRs = append(blockedCIDRs, ipNet)
		}
	}
}

// IsBlockedIP returns true if ip is private, loopback, link-local, metadata, multicast, or reserved.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range blockedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

type Blocklist struct {
	mu             sync.RWMutex
	hosts          map[string]string
	hostSuffixes   map[string]string
	pathSubstrings map[string]string
	ipCIDRs        []cidrRule
}

type cidrRule struct {
	net    *net.IPNet
	reason string
}

func NewBlocklist(extraHosts, extraPathSubstrings []string) *Blocklist {
	b := &Blocklist{
		hosts:          make(map[string]string),
		hostSuffixes:   make(map[string]string),
		pathSubstrings: make(map[string]string),
	}
	b.seedDefaults(extraHosts, extraPathSubstrings)
	return b
}

func (b *Blocklist) seedDefaults(extraHosts, extraPathSubstrings []string) {
	b.hosts["localhost"] = "loopback hostname"
	b.hosts["metadata.google.internal"] = "cloud metadata"
	b.hosts["metadata.goog"] = "cloud metadata"
	b.hostSuffixes[".localhost"] = "loopback hostname"
	b.hostSuffixes[".local"] = "local hostname"
	b.hostSuffixes[".internal"] = "internal hostname"
	b.hostSuffixes[".lan"] = "local hostname"
	b.hostSuffixes[".home.arpa"] = "local hostname"

	b.pathSubstrings["player_api.php"] = "abuse path blocked"
	b.pathSubstrings["/wp-login.php"] = "abuse path blocked"
	b.pathSubstrings["/xmlrpc.php"] = "abuse path blocked"

	for _, h := range extraHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			b.hosts[h] = "configured blocklist"
		}
	}
	for _, p := range extraPathSubstrings {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			b.pathSubstrings[p] = "configured path blocklist"
		}
	}
}

type RuleInput struct {
	Kind    string
	Pattern string
	Reason  string
}

func (b *Blocklist) ReplaceDynamic(rules []RuleInput, extraHosts, extraPathSubstrings []string) {
	next := NewBlocklist(extraHosts, extraPathSubstrings)
	for _, r := range rules {
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		if pat == "" {
			continue
		}
		reason := r.Reason
		if reason == "" {
			reason = "blocked by policy"
		}
		switch r.Kind {
		case "host":
			next.hosts[pat] = reason
		case "host_suffix":
			if !strings.HasPrefix(pat, ".") {
				pat = "." + pat
			}
			next.hostSuffixes[pat] = reason
		case "path_substring":
			next.pathSubstrings[pat] = reason
		case "ip_cidr":
			if !strings.Contains(pat, "/") {
				if ip := net.ParseIP(pat); ip != nil {
					if ip.To4() != nil {
						pat += "/32"
					} else {
						pat += "/128"
					}
				}
			}
			if _, ipNet, err := net.ParseCIDR(pat); err == nil {
				next.ipCIDRs = append(next.ipCIDRs, cidrRule{net: ipNet, reason: reason})
			}
		}
	}

	b.mu.Lock()
	b.hosts = next.hosts
	b.hostSuffixes = next.hostSuffixes
	b.pathSubstrings = next.pathSubstrings
	b.ipCIDRs = next.ipCIDRs
	b.mu.Unlock()
}

func (b *Blocklist) CheckHostAndPath(host, rawPathAndQuery string) (bool, string) {
	if b == nil {
		return false, ""
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	pq := strings.ToLower(rawPathAndQuery)

	b.mu.RLock()
	defer b.mu.RUnlock()

	if reason, ok := b.hosts[h]; ok {
		return true, reason
	}
	for suffix, reason := range b.hostSuffixes {
		if strings.HasSuffix(h, suffix) {
			return true, reason
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		if IsBlockedIP(ip) {
			return true, "private or reserved IP blocked"
		}
		for _, rule := range b.ipCIDRs {
			if rule.net.Contains(ip) {
				return true, rule.reason
			}
		}
	}
	for substr, reason := range b.pathSubstrings {
		if strings.Contains(pq, substr) {
			return true, reason
		}
	}
	return false, ""
}

func (b *Blocklist) CheckIP(ip net.IP) (bool, string) {
	if IsBlockedIP(ip) {
		return true, "private or reserved IP blocked"
	}
	if b == nil {
		return false, ""
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, rule := range b.ipCIDRs {
		if rule.net.Contains(ip) {
			return true, rule.reason
		}
	}
	return false, ""
}

// ValidateTargetURL parses, normalizes, and validates a target URL against scheme, port, SSRF, and abuse rules.
func ValidateTargetURL(rawURL string, allowedPorts map[int]bool, blocklist *Blocklist) (*url.URL, string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, "missing url", fmt.Errorf("%w: empty URL", ErrInvalidTargetURL)
	}
	if len(rawURL) > 4096 {
		return nil, "url too long", fmt.Errorf("%w: URL exceeds 4096 bytes", ErrInvalidTargetURL)
	}

	if strings.HasPrefix(rawURL, "//") {
		rawURL = "https:" + rawURL
	} else if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, "malformed url", fmt.Errorf("%w: %v", ErrInvalidTargetURL, err)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "blocked scheme", fmt.Errorf("%w: only http and https schemes are allowed", ErrBlockedDestination)
	}
	parsed.Scheme = scheme

	if parsed.User != nil {
		return nil, "userinfo blocked", fmt.Errorf("%w: embedded credentials are not allowed", ErrBlockedDestination)
	}

	hostname := parsed.Hostname()
	if hostname == "" {
		return nil, "missing host", fmt.Errorf("%w: missing host", ErrInvalidTargetURL)
	}

	port := 80
	if scheme == "https" {
		port = 443
	}
	if portStr := parsed.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, "invalid port", fmt.Errorf("%w: invalid port", ErrInvalidTargetURL)
		}
		port = p
	}
	if len(allowedPorts) > 0 && !allowedPorts[port] {
		return nil, "blocked port", fmt.Errorf("%w: port %d is not allowed", ErrBlockedDestination, port)
	}

	if ip := net.ParseIP(hostname); ip != nil {
		if blocked, reason := blocklist.CheckIP(ip); blocked {
			return nil, reason, fmt.Errorf("%w: %s", ErrBlockedDestination, reason)
		}
	}

	pathAndQuery := parsed.EscapedPath()
	if parsed.RawQuery != "" {
		pathAndQuery += "?" + parsed.RawQuery
	}
	if blocked, reason := blocklist.CheckHostAndPath(hostname, pathAndQuery); blocked {
		return nil, reason, fmt.Errorf("%w: %s", ErrBlockedDestination, reason)
	}

	return parsed, "", nil
}

// SafeDialContext resolves DNS, ensures every resolved IP is public/allowed, and dials the validated IP directly.
func SafeDialContext(blocklist *Blocklist, resolver *net.Resolver, dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address", ErrBlockedDestination)
		}

		// Direct IP literal
		if ip := net.ParseIP(host); ip != nil {
			if blocked, reason := blocklist.CheckIP(ip); blocked {
				return nil, fmt.Errorf("%w: %s", ErrBlockedDestination, reason)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		// Resolve DNS and validate ALL returned IPs before dialing to prevent DNS rebinding / dual-record bypasses
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %s", host)
		}

		for _, ipAddr := range ips {
			if blocked, reason := blocklist.CheckIP(ipAddr.IP); blocked {
				return nil, fmt.Errorf("%w: %s resolved to blocked IP (%s)", ErrBlockedDestination, host, reason)
			}
		}

		var lastErr error
		for _, ipAddr := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// ExtractClientIP determines the real client IP, trusting X-Forwarded-For only from trusted reverse proxy CIDRs.
func ExtractClientIP(r *http.Request, trustedNets []*net.IPNet) string {
	remoteIPStr := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteIPStr = host
	}
	remoteIP := net.ParseIP(strings.TrimSpace(remoteIPStr))
	if remoteIP == nil {
		return remoteIPStr
	}

	if !isTrusted(remoteIP, trustedNets) {
		return remoteIP.String()
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk right-to-left to find the first untrusted hop (prevents client XFF spoofing).
		for i := len(parts) - 1; i >= 0; i-- {
			cand := net.ParseIP(strings.TrimSpace(parts[i]))
			if cand == nil {
				continue
			}
			if !isTrusted(cand, trustedNets) {
				return cand.String()
			}
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil && !isTrusted(ip, trustedNets) {
			return ip.String()
		}
	}

	return remoteIP.String()
}

func isTrusted(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// MatchesAllowedOrigin verifies an Origin header against optional per-key allowlist rules.
func MatchesAllowedOrigin(origin string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Hostname() == "" {
		return false
	}
	originNorm := strings.ToLower(strings.TrimRight(origin, "/"))
	originHost := strings.ToLower(parsedOrigin.Hostname())

	for _, rule := range allowed {
		rule = strings.ToLower(strings.TrimSpace(strings.TrimRight(rule, "/")))
		if rule == "" {
			continue
		}
		if rule == "*" || rule == originNorm {
			return true
		}
		// Rule with scheme and wildcard host: e.g., https://*.example.com
		if strings.Contains(rule, "://") {
			rURL, err := url.Parse(rule)
			if err != nil {
				continue
			}
			if !strings.EqualFold(rURL.Scheme, parsedOrigin.Scheme) {
				continue
			}
			if rURL.Port() != "" && rURL.Port() != parsedOrigin.Port() {
				continue
			}
			if matchHostPattern(originHost, strings.ToLower(rURL.Hostname())) {
				return true
			}
			continue
		}
		// Bare host or wildcard host: e.g., example.com or *.example.com
		if matchHostPattern(originHost, rule) {
			return true
		}
	}
	return false
}

func matchHostPattern(host, pattern string) bool {
	if host == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}

// MatchesAllowedTarget verifies an upstream target hostname against optional per-key target allowlist rules.
func MatchesAllowedTarget(targetHost string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetHost), "."))
	if host == "" {
		return false
	}
	for _, rule := range allowed {
		rule = strings.ToLower(strings.TrimSpace(strings.TrimRight(rule, "/")))
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		if strings.Contains(rule, "://") {
			if u, err := url.Parse(rule); err == nil && u.Hostname() != "" {
				rule = strings.ToLower(u.Hostname())
			}
		}
		if matchHostPattern(host, rule) {
			return true
		}
	}
	return false
}
