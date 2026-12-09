package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"cors.lol/internal/db"
	"github.com/redis/go-redis/v9"
)

const InvalidateChannel = "clol:cache:invalidate"

var (
	placeholderRe = regexp.MustCompile(`(?:\{\{|%[7][Bb]%[7][Bb])([A-Z][A-Z0-9_]{0,63})(?:\}\}|%[7][Dd]%[7][Dd])`)
	validNameRe   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

type Store interface {
	LoadUserSecrets(ctx context.Context, userID string) ([]db.UserSecretRow, error)
}

type cacheEntry struct {
	values    map[string]string
	expiresAt time.Time
}

type Resolver struct {
	store Store
	redis *redis.Client
	key   [32]byte
	ttl   time.Duration

	mu    sync.RWMutex
	cache map[string]cacheEntry
}

// DeriveKey creates a deterministic 32-byte AES-256 key shared identically between Go and Node.
func DeriveKey(secretKey, databaseURL string) [32]byte {
	raw := strings.TrimSpace(secretKey)
	if raw == "" {
		raw = "corslol-secrets-v1:" + strings.TrimSpace(databaseURL)
	}
	return sha256.Sum256([]byte(raw))
}

func IsValidName(name string) bool {
	return validNameRe.MatchString(name)
}

func HasPlaceholder(s string) bool {
	return (strings.Contains(s, "{{") || strings.Contains(strings.ToLower(s), "%7b%7b")) && placeholderRe.MatchString(s)
}

func Encrypt(key [32]byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func Decrypt(key [32]byte, encoded string) (string, error) {
	if !strings.HasPrefix(encoded, "v1:") {
		return "", errors.New("unsupported secret ciphertext version")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "v1:"))
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize+gcm.Overhead() {
		return "", errors.New("secret ciphertext truncated")
	}
	plain, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

func NewResolver(store Store, redisClient *redis.Client, secretKey, databaseURL string, ttl time.Duration) *Resolver {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	r := &Resolver{
		store: store,
		redis: redisClient,
		key:   DeriveKey(secretKey, databaseURL),
		ttl:   ttl,
		cache: make(map[string]cacheEntry),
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
			if strings.HasPrefix(payload, "secret:") {
				uid := strings.TrimPrefix(payload, "secret:")
				r.mu.Lock()
				delete(r.cache, uid)
				r.mu.Unlock()
			} else if strings.HasPrefix(payload, "user:") {
				uid := strings.TrimPrefix(payload, "user:")
				r.mu.Lock()
				delete(r.cache, uid)
				r.mu.Unlock()
			}
		}
		_ = sub.Close()
		time.Sleep(2 * time.Second)
	}
}

func (r *Resolver) GetUserSecrets(ctx context.Context, userID string) (map[string]string, error) {
	if r == nil || r.store == nil || userID == "" {
		return nil, nil
	}
	now := time.Now()
	r.mu.RLock()
	if entry, ok := r.cache[userID]; ok && now.Before(entry.expiresAt) {
		r.mu.RUnlock()
		return entry.values, nil
	}
	r.mu.RUnlock()

	rows, err := r.store.LoadUserSecrets(ctx, userID)
	if err != nil {
		return nil, err
	}

	values := make(map[string]string, len(rows))
	for _, row := range rows {
		dec, err := Decrypt(r.key, row.EncryptedValue)
		if err != nil {
			continue
		}
		values[row.Name] = dec
	}

	r.mu.Lock()
	if len(r.cache) > 10000 {
		r.cache = make(map[string]cacheEntry)
	}
	r.cache[userID] = cacheEntry{
		values:    values,
		expiresAt: now.Add(r.ttl),
	}
	r.mu.Unlock()

	return values, nil
}

// Expand replaces {{SECRET_NAME}} (and URL-encoded %7B%7BSECRET_NAME%7D%7D) tokens using the provided secret map.
// Returns the expanded string, whether any secret was replaced, and any missing secret names.
func Expand(input string, userSecrets map[string]string) (expanded string, used bool, missing []string) {
	if !HasPlaceholder(input) {
		return input, false, nil
	}
	missingSet := make(map[string]bool)
	out := placeholderRe.ReplaceAllStringFunc(input, func(match string) string {
		sub := placeholderRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		name := sub[1]
		if val, ok := userSecrets[name]; ok {
			used = true
			return val
		}
		missingSet[name] = true
		return match
	})
	for name := range missingSet {
		missing = append(missing, name)
	}
	return out, used, missing
}
