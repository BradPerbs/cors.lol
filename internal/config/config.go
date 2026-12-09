package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type PlanLimits struct {
	RPM               int
	DailyLimit        int
	MaxRequestBytes   int64
	MaxResponseBytes  int64
	MaxCacheTTL       time.Duration
	MaxCacheBytes     int64
	MaxStreamDuration time.Duration
}

type Config struct {
	Port                  string
	DatabaseURL           string
	RedisURL              string
	SecretsEncryptionKey  string
	ProxyRegion           string
	PublicStaticIP        string
	TrustedProxyCIDRs     []*net.IPNet
	LegacyProKey          string
	UserAgent             string
	AllowedPorts          map[int]bool
	MaxRedirects          int
	UpstreamTimeout       time.Duration
	UsageFlushInterval    time.Duration
	KeyCacheTTL           time.Duration
	BlocklistRefresh      time.Duration
	InvalidKeyRPM         int
	ExtraBlockedHosts     []string
	ExtraBlockedPathParts []string
	AbuseLogEnabled       bool
	FreeLimits            PlanLimits
	ProLimits             PlanLimits
}

func Load() (*Config, error) {
	cfg := &Config{
		Port:                 getEnv("PORT", "3047"),
		DatabaseURL:          strings.TrimSpace(os.Getenv("DATABASE_URL")),
		RedisURL:             strings.TrimSpace(os.Getenv("REDIS_URL")),
		SecretsEncryptionKey: strings.TrimSpace(os.Getenv("SECRETS_ENCRYPTION_KEY")),
		ProxyRegion:          getEnv("PROXY_REGION", "eu"),
		PublicStaticIP:       strings.TrimSpace(os.Getenv("PUBLIC_STATIC_IP")),
		LegacyProKey:         strings.TrimSpace(os.Getenv("LEGACY_PRO_KEY")),
		UserAgent:            getEnv("USER_AGENT", "CorsLol-Proxy/2.1 (+https://cors.lol/terms)"),
		MaxRedirects:         getEnvInt("MAX_REDIRECTS", 5),
		UpstreamTimeout:      time.Duration(getEnvInt("UPSTREAM_TIMEOUT_SECONDS", 30)) * time.Second,
		UsageFlushInterval:   time.Duration(getEnvInt("USAGE_FLUSH_INTERVAL_SECONDS", 5)) * time.Second,
		KeyCacheTTL:          time.Duration(getEnvInt("KEY_CACHE_TTL_SECONDS", 60)) * time.Second,
		BlocklistRefresh:     time.Duration(getEnvInt("BLOCKLIST_REFRESH_SECONDS", 60)) * time.Second,
		InvalidKeyRPM:        getEnvInt("INVALID_KEY_RPM", 30),
		AbuseLogEnabled:      getEnvBool("ABUSE_LOG_ENABLED", true),
		FreeLimits: PlanLimits{
			RPM:               getEnvInt("FREE_RPM", 60),
			DailyLimit:        getEnvInt("FREE_DAILY_LIMIT", 1000),
			MaxRequestBytes:   int64(getEnvInt("FREE_MAX_REQUEST_MB", 2)) << 20,
			MaxResponseBytes:  int64(getEnvInt("FREE_MAX_RESPONSE_MB", 10)) << 20,
			MaxCacheTTL:       time.Duration(getEnvInt("FREE_MAX_CACHE_TTL_SECONDS", 900)) * time.Second,
			MaxCacheBytes:     int64(getEnvInt("FREE_MAX_CACHE_KB", 1024)) << 10,
			MaxStreamDuration: time.Duration(getEnvInt("FREE_MAX_STREAM_SECONDS", 60)) * time.Second,
		},
		ProLimits: PlanLimits{
			RPM:               getEnvInt("PRO_RPM", 600),
			DailyLimit:        getEnvInt("PRO_DAILY_LIMIT", 0), // 0 = unlimited
			MaxRequestBytes:   int64(getEnvInt("PRO_MAX_REQUEST_MB", 25)) << 20,
			MaxResponseBytes:  int64(getEnvInt("PRO_MAX_RESPONSE_MB", 100)) << 20,
			MaxCacheTTL:       time.Duration(getEnvInt("PRO_MAX_CACHE_TTL_SECONDS", 86400)) * time.Second,
			MaxCacheBytes:     int64(getEnvInt("PRO_MAX_CACHE_KB", 5120)) << 10,
			MaxStreamDuration: time.Duration(getEnvInt("PRO_MAX_STREAM_SECONDS", 300)) * time.Second,
		},
	}

	cidrsRaw := getEnv("TRUSTED_PROXY_CIDRS", "127.0.0.1/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
	for _, entry := range splitCSV(cidrsRaw) {
		if !strings.Contains(entry, "/") {
			if ip := net.ParseIP(entry); ip != nil {
				if ip.To4() != nil {
					entry += "/32"
				} else {
					entry += "/128"
				}
			}
		}
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid TRUSTED_PROXY_CIDRS entry %q: %w", entry, err)
		}
		cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, ipNet)
	}

	cfg.AllowedPorts = make(map[int]bool)
	for _, p := range splitCSV(getEnv("ALLOWED_PORTS", "80,443")) {
		portNum, err := strconv.Atoi(p)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("invalid ALLOWED_PORTS entry %q", p)
		}
		cfg.AllowedPorts[portNum] = true
	}

	cfg.ExtraBlockedHosts = splitCSV(os.Getenv("BLOCKED_HOSTS"))
	cfg.ExtraBlockedPathParts = splitCSV(os.Getenv("BLOCKED_PATH_SUBSTRINGS"))

	return cfg, nil
}

func (c *Config) LimitsForPlan(plan string) PlanLimits {
	if strings.EqualFold(plan, "pro") {
		return c.ProLimits
	}
	return c.FreeLimits
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes"
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
