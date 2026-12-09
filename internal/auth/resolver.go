package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"cors.lol/internal/db"
	"github.com/redis/go-redis/v9"
)

var ErrStoreNotConfigured = errors.New("DATABASE_URL is not configured")

const InvalidateChannel = "clol:cache:invalidate"

type Store interface {
	LookupKeyByHash(ctx context.Context, keyHash string) (*db.APIKeyRecord, error)
}

type cacheEntry struct {
	rec       *db.APIKeyRecord
	found     bool
	expiresAt time.Time
}

type Resolver struct {
	store        Store
	redis        *redis.Client
	legacyProKey string
	ttl          time.Duration

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

func NewResolver(store Store, redisClient *redis.Client, legacyProKey string, ttl time.Duration) *Resolver {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	r := &Resolver{
		store:        store,
		redis:        redisClient,
		legacyProKey: strings.TrimSpace(legacyProKey),
		ttl:          ttl,
		cache:        make(map[string]cacheEntry),
	}
	if redisClient != nil {
		go r.listenInvalidations()
	}
	return r
}

func (r *Resolver) listenInvalidations() {
	for {
		ctx := context.Background()
		sub := r.redis.Subscribe(ctx, InvalidateChannel)
		ch := sub.Channel()
		for msg := range ch {
			payload := strings.TrimSpace(msg.Payload)
			if payload == "" || payload == "*" {
				r.mu.Lock()
				r.cache = make(map[string]cacheEntry)
				r.mu.Unlock()
				continue
			}
			// Payload can be "hash:<sha256>" or "user:<uuid>"
			if strings.HasPrefix(payload, "hash:") {
				h := strings.TrimPrefix(payload, "hash:")
				r.mu.Lock()
				delete(r.cache, h)
				r.mu.Unlock()
			} else if strings.HasPrefix(payload, "user:") {
				uid := strings.TrimPrefix(payload, "user:")
				r.mu.Lock()
				for k, v := range r.cache {
					if v.rec != nil && v.rec.UserID == uid {
						delete(r.cache, k)
					}
				}
				r.mu.Unlock()
			}
		}
		_ = sub.Close()
		time.Sleep(2 * time.Second)
	}
}

// ExtractAPIKey reads the proxy API key from headers or query parameters.
// It only consumes Authorization: Bearer when the token starts with "clol_"
// so callers can still pass upstream Bearer tokens cleanly.
func ExtractAPIKey(r *http.Request) (key string, consumedAuthHeader bool) {
	if k := strings.TrimSpace(r.Header.Get("X-API-Key")); k != "" {
		return k, false
	}
	if k := strings.TrimSpace(r.Header.Get("X-Cors-Api-Key")); k != "" {
		return k, false
	}
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		tok := strings.TrimSpace(authz[7:])
		if strings.HasPrefix(tok, "clol_") {
			return tok, true
		}
	}
	q := r.URL.Query()
	if k := strings.TrimSpace(q.Get("key")); k != "" {
		return k, false
	}
	if k := strings.TrimSpace(q.Get("token")); k != "" {
		return k, false
	}
	return "", false
}

func HashKey(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}

func (r *Resolver) Resolve(ctx context.Context, rawKey string) (*db.APIKeyRecord, error) {
	rawKey = strings.TrimSpace(rawKey)
	if rawKey == "" {
		return nil, nil
	}

	// Optional migration grace period for legacy pro.cors.lol static key
	if r.legacyProKey != "" && subtle.ConstantTimeCompare([]byte(rawKey), []byte(r.legacyProKey)) == 1 {
		return &db.APIKeyRecord{
			KeyID:      "legacy-pro",
			UserID:     "legacy-pro",
			Plan:       "pro",
			KeyStatus:     "active",
			UserStatus:    "active",
			EmailVerified: true,
			IsLegacy:      true,
		}, nil
	}

	if r.store == nil {
		return nil, ErrStoreNotConfigured
	}

	hash := HashKey(rawKey)
	now := time.Now()

	// 1. In-memory TTL cache
	r.mu.RLock()
	if entry, ok := r.cache[hash]; ok && now.Before(entry.expiresAt) {
		r.mu.RUnlock()
		if !entry.found {
			return nil, nil
		}
		cp := *entry.rec
		return &cp, nil
	}
	r.mu.RUnlock()

	// 2. Redis cache
	redisKey := "clol:key:" + hash
	if r.redis != nil {
		if raw, err := r.redis.Get(ctx, redisKey).Result(); err == nil {
			if raw == "NULL" {
				r.setLocal(hash, nil, false, 15*time.Second)
				return nil, nil
			}
			var rec db.APIKeyRecord
			if err := json.Unmarshal([]byte(raw), &rec); err == nil {
				r.setLocal(hash, &rec, true, r.ttl)
				return &rec, nil
			}
		}
	}

	// 3. PostgreSQL lookup
	rec, err := r.store.LookupKeyByHash(ctx, hash)
	if err != nil {
		return nil, err
	}

	if rec == nil {
		r.setLocal(hash, nil, false, 15*time.Second)
		if r.redis != nil {
			_ = r.redis.Set(ctx, redisKey, "NULL", 15*time.Second).Err()
		}
		return nil, nil
	}

	r.setLocal(hash, rec, true, r.ttl)
	if r.redis != nil {
		if encoded, err := json.Marshal(rec); err == nil {
			_ = r.redis.Set(ctx, redisKey, encoded, r.ttl).Err()
		}
	}

	cp := *rec
	return &cp, nil
}

func (r *Resolver) setLocal(hash string, rec *db.APIKeyRecord, found bool, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) > 50000 {
		r.cache = make(map[string]cacheEntry)
	}
	var cp *db.APIKeyRecord
	if rec != nil {
		v := *rec
		cp = &v
	}
	r.cache[hash] = cacheEntry{
		rec:       cp,
		found:     found,
		expiresAt: time.Now().Add(ttl),
	}
}
