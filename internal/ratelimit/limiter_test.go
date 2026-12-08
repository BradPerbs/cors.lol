package ratelimit

import (
	"context"
	"testing"
)

func TestMemoryLimiter(t *testing.T) {
	lim := NewMemoryLimiter()
	ctx := context.Background()

	// RPM = 2, Daily = 3
	if r := lim.Allow(ctx, "key-1", 2, 3); !r.Allowed || r.Remaining != 1 {
		t.Fatalf("first request expected allowed remaining=1, got %+v", r)
	}
	if r := lim.Allow(ctx, "key-1", 2, 3); !r.Allowed || r.Remaining != 0 {
		t.Fatalf("second request expected allowed remaining=0, got %+v", r)
	}
	if r := lim.Allow(ctx, "key-1", 2, 3); r.Allowed {
		t.Fatalf("third request expected rate-limited, got %+v", r)
	}

	// Daily limit check on fresh key
	if r := lim.Allow(ctx, "key-2", 100, 1); !r.Allowed {
		t.Fatalf("expected first daily request allowed, got %+v", r)
	}
	if r := lim.Allow(ctx, "key-2", 100, 1); r.Allowed || r.Reason != "daily request quota exceeded" {
		t.Fatalf("expected daily limit exceeded, got %+v", r)
	}
}
