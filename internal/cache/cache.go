package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Entry struct {
	StatusCode int                 `json:"status"`
	Headers    map[string][]string `json:"headers"`
	Body       []byte              `json:"body"`
	CachedAt   int64               `json:"cached_at"`
	TTLSeconds int                 `json:"ttl_seconds"`
}

type Store interface {
	Get(ctx context.Context, key string) (*Entry, bool)
	Set(ctx context.Context, key string, entry *Entry, ttl time.Duration)
}

// ParseTTL parses duration strings like "60", "60s", "15m", "1h" clamped to maxTTL.
func ParseTTL(raw string, maxTTL time.Duration) (time.Duration, bool) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" || raw == "0" || raw == "false" || raw == "off" || raw == "no" {
		return 0, false
	}
	var d time.Duration
	if secs, err := strconv.Atoi(raw); err == nil {
		d = time.Duration(secs) * time.Second
	} else if parsed, err := time.ParseDuration(raw); err == nil {
		d = parsed
	} else {
		return 0, false
	}
	if d < 5*time.Second {
		d = 5 * time.Second
	}
	if maxTTL > 0 && d > maxTTL {
		d = maxTTL
	}
	return d, true
}

// BuildKey creates a strictly user-scoped cache key so private responses never leak across users.
func BuildKey(userID, method, targetURL string, headers http.Header, transformSig string) string {
	h := sha256.New()
	h.Write([]byte("v1\n"))
	h.Write([]byte(userID + "\n"))
	h.Write([]byte(method + "\n"))
	h.Write([]byte(targetURL + "\n"))
	h.Write([]byte(transformSig + "\n"))

	keys := make([]string, 0, len(headers))
	for k := range headers {
		lk := strings.ToLower(k)
		// Include headers that affect upstream response representation or auth.
		if lk == "accept" || lk == "accept-language" || lk == "authorization" || lk == "cookie" || lk == "range" || strings.HasPrefix(lk, "x-") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte(strings.ToLower(k) + ":" + strings.Join(headers.Values(k), ",") + "\n"))
	}
	return "clol:resp:" + hex.EncodeToString(h.Sum(nil))
}

type RedisStore struct {
	client *redis.Client
}

func NewRedisStore(client *redis.Client) *RedisStore {
	return &RedisStore{client: client}
}

func (s *RedisStore) Get(ctx context.Context, key string) (*Entry, bool) {
	if s == nil || s.client == nil {
		return nil, false
	}
	raw, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		return nil, false
	}
	var entry Entry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, false
	}
	return &entry, true
}

func (s *RedisStore) Set(ctx context.Context, key string, entry *Entry, ttl time.Duration) {
	if s == nil || s.client == nil || entry == nil || ttl <= 0 {
		return
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = s.client.Set(ctx, key, raw, ttl).Err()
}

type memItem struct {
	entry     *Entry
	expiresAt time.Time
}

type MemoryStore struct {
	mu      sync.RWMutex
	items   map[string]memItem
	maxSize int
}

func NewMemoryStore(maxItems int) *MemoryStore {
	if maxItems <= 0 {
		maxItems = 500
	}
	return &MemoryStore{
		items:   make(map[string]memItem),
		maxSize: maxItems,
	}
}

func (m *MemoryStore) Get(_ context.Context, key string) (*Entry, bool) {
	m.mu.RLock()
	it, ok := m.items[key]
	m.mu.RUnlock()
	if !ok || time.Now().After(it.expiresAt) {
		return nil, false
	}
	return it.entry, true
}

func (m *MemoryStore) Set(_ context.Context, key string, entry *Entry, ttl time.Duration) {
	if entry == nil || ttl <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.items) >= m.maxSize {
		now := time.Now()
		for k, v := range m.items {
			if now.After(v.expiresAt) {
				delete(m.items, k)
			}
		}
		if len(m.items) >= m.maxSize {
			m.items = make(map[string]memItem)
		}
	}
	m.items[key] = memItem{
		entry:     entry,
		expiresAt: time.Now().Add(ttl),
	}
}
