package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Result struct {
	Allowed    bool
	Limit      int
	Remaining  int
	ResetAt    time.Time
	RetryAfter time.Duration
	Reason     string
}

type Limiter interface {
	Allow(ctx context.Context, subject string, rpm int, dailyLimit int) Result
	AllowInvalidIP(ctx context.Context, ip string, rpm int) Result
}

// MemoryLimiter provides thread-safe per-minute and per-day fixed-window rate limiting with cleanup.
type MemoryLimiter struct {
	mu      sync.Mutex
	entries map[string]*counterEntry
	nowFunc func() time.Time
}

type counterEntry struct {
	count     int
	expiresAt time.Time
}

func NewMemoryLimiter() *MemoryLimiter {
	m := &MemoryLimiter{
		entries: make(map[string]*counterEntry),
		nowFunc: time.Now,
	}
	go m.gcLoop()
	return m
}

func (m *MemoryLimiter) gcLoop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := m.nowFunc()
		m.mu.Lock()
		for k, v := range m.entries {
			if now.After(v.expiresAt) {
				delete(m.entries, k)
			}
		}
		m.mu.Unlock()
	}
}

func (m *MemoryLimiter) Allow(_ context.Context, subject string, rpm int, dailyLimit int) Result {
	now := m.nowFunc().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	minWindow := now.Truncate(time.Minute)
	minReset := minWindow.Add(time.Minute)
	minKey := fmt.Sprintf("m:%s:%d", subject, minWindow.Unix())

	dayWindow := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	dayReset := dayWindow.Add(24 * time.Hour)
	dayKey := fmt.Sprintf("d:%s:%s", subject, dayWindow.Format("20060102"))

	// Check limits before incrementing both counters so rejected requests don't consume daily quota.
	if rpm > 0 {
		if e, ok := m.entries[minKey]; ok && now.Before(e.expiresAt) && e.count >= rpm {
			return Result{
				Allowed:    false,
				Limit:      rpm,
				Remaining:  0,
				ResetAt:    minReset,
				RetryAfter: time.Until(minReset),
				Reason:     "per-minute rate limit exceeded",
			}
		}
	}
	if dailyLimit > 0 {
		if e, ok := m.entries[dayKey]; ok && now.Before(e.expiresAt) && e.count >= dailyLimit {
			return Result{
				Allowed:    false,
				Limit:      dailyLimit,
				Remaining:  0,
				ResetAt:    dayReset,
				RetryAfter: time.Until(dayReset),
				Reason:     "daily request quota exceeded",
			}
		}
	}

	minCount := m.incrLocked(minKey, minReset.Add(5*time.Second))
	if dailyLimit > 0 {
		m.incrLocked(dayKey, dayReset.Add(time.Minute))
	}

	rem := 0
	if rpm > 0 {
		rem = rpm - minCount
		if rem < 0 {
			rem = 0
		}
	}
	return Result{
		Allowed:   true,
		Limit:     rpm,
		Remaining: rem,
		ResetAt:   minReset,
	}
}

func (m *MemoryLimiter) AllowInvalidIP(ctx context.Context, ip string, rpm int) Result {
	return m.Allow(ctx, "invalid-ip:"+ip, rpm, 0)
}

func (m *MemoryLimiter) incrLocked(key string, expiresAt time.Time) int {
	now := m.nowFunc().UTC()
	e, ok := m.entries[key]
	if !ok || now.After(e.expiresAt) {
		e = &counterEntry{count: 0, expiresAt: expiresAt}
		m.entries[key] = e
	}
	e.count++
	return e.count
}

// RedisLimiter enforces distributed per-minute + daily limits in Redis with MemoryLimiter fallback.
type RedisLimiter struct {
	client   *redis.Client
	fallback *MemoryLimiter
}

var allowScript = redis.NewScript(`
local minKey = KEYS[1]
local dayKey = KEYS[2]
local rpm = tonumber(ARGV[1])
local daily = tonumber(ARGV[2])
local minTTL = tonumber(ARGV[3])
local dayTTL = tonumber(ARGV[4])

local curMin = tonumber(redis.call("GET", minKey) or "0")
if rpm > 0 and curMin >= rpm then
  return {0, curMin, 1}
end

if daily > 0 then
  local curDay = tonumber(redis.call("GET", dayKey) or "0")
  if curDay >= daily then
    return {0, curDay, 2}
  end
end

local newMin = redis.call("INCR", minKey)
if newMin == 1 then
  redis.call("EXPIRE", minKey, minTTL)
end

if daily > 0 then
  local newDay = redis.call("INCR", dayKey)
  if newDay == 1 then
    redis.call("EXPIRE", dayKey, dayTTL)
  end
end

return {1, newMin, 0}
`)

func NewRedisLimiter(client *redis.Client) *RedisLimiter {
	return &RedisLimiter{
		client:   client,
		fallback: NewMemoryLimiter(),
	}
}

func (r *RedisLimiter) Allow(ctx context.Context, subject string, rpm int, dailyLimit int) Result {
	if r.client == nil {
		return r.fallback.Allow(ctx, subject, rpm, dailyLimit)
	}
	now := time.Now().UTC()
	minWindow := now.Truncate(time.Minute)
	minReset := minWindow.Add(time.Minute)
	minKey := fmt.Sprintf("clol:rl:m:%s:%d", subject, minWindow.Unix())

	dayWindow := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	dayReset := dayWindow.Add(24 * time.Hour)
	dayKey := fmt.Sprintf("clol:rl:d:%s:%s", subject, dayWindow.Format("20060102"))

	minTTL := int(time.Until(minReset).Seconds()) + 5
	if minTTL < 5 {
		minTTL = 5
	}
	dayTTL := int(time.Until(dayReset).Seconds()) + 60
	if dayTTL < 60 {
		dayTTL = 60
	}

	res, err := allowScript.Run(ctx, r.client, []string{minKey, dayKey}, rpm, dailyLimit, minTTL, dayTTL).Int64Slice()
	if err != nil || len(res) < 3 {
		return r.fallback.Allow(ctx, subject, rpm, dailyLimit)
	}

	allowed := res[0] == 1
	count := int(res[1])
	code := res[2]

	if !allowed {
		if code == 2 {
			return Result{
				Allowed:    false,
				Limit:      dailyLimit,
				Remaining:  0,
				ResetAt:    dayReset,
				RetryAfter: time.Until(dayReset),
				Reason:     "daily request quota exceeded",
			}
		}
		return Result{
			Allowed:    false,
			Limit:      rpm,
			Remaining:  0,
			ResetAt:    minReset,
			RetryAfter: time.Until(minReset),
			Reason:     "per-minute rate limit exceeded",
		}
	}

	rem := 0
	if rpm > 0 {
		rem = rpm - count
		if rem < 0 {
			rem = 0
		}
	}
	return Result{
		Allowed:   true,
		Limit:     rpm,
		Remaining: rem,
		ResetAt:   minReset,
	}
}

func (r *RedisLimiter) AllowInvalidIP(ctx context.Context, ip string, rpm int) Result {
	return r.Allow(ctx, "invalid-ip:"+ip, rpm, 0)
}
