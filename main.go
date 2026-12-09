package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"cors.lol/internal/auth"
	"cors.lol/internal/cache"
	"cors.lol/internal/config"
	"cors.lol/internal/db"
	"cors.lol/internal/proxy"
	"cors.lol/internal/ratelimit"
	"cors.lol/internal/secrets"
	"cors.lol/internal/security"
	"cors.lol/internal/usage"
	"github.com/redis/go-redis/v9"
)

func main() {
	log.SetFlags(0)

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf(`{"level":"fatal","msg":"config load failed","err":%q}`, err.Error())
	}

	ctx := context.Background()

	var store *db.Store
	if cfg.DatabaseURL != "" {
		store, err = db.Open(ctx, cfg.DatabaseURL)
		if err != nil {
			log.Fatalf(`{"level":"fatal","msg":"database connect failed","err":%q}`, err.Error())
		}
		defer store.Close()

		if err := store.EnsureSchema(ctx); err != nil {
			log.Fatalf(`{"level":"fatal","msg":"schema init failed","err":%q}`, err.Error())
		}
		log.Println(`{"level":"info","msg":"postgresql connected and schema ready"}`)
	} else {
		log.Println(`{"level":"warn","msg":"DATABASE_URL is not set; proxy will reject API key lookups with 503 until PostgreSQL is configured"}`)
	}

	var redisClient *redis.Client
	var redisPing func(context.Context) error
	if cfg.RedisURL != "" {
		opts, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			log.Fatalf(`{"level":"fatal","msg":"invalid REDIS_URL","err":%q}`, err.Error())
		}
		redisClient = redis.NewClient(opts)
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := redisClient.Ping(pingCtx).Err(); err != nil {
			log.Printf(`{"level":"warn","msg":"redis unavailable on startup, falling back to memory limiter","err":%q}`, err.Error())
		} else {
			log.Println(`{"level":"info","msg":"redis connected"}`)
		}
		cancel()
		defer redisClient.Close()
		redisPing = func(c context.Context) error { return redisClient.Ping(c).Err() }
	}

	blocklist := security.NewBlocklist(cfg.ExtraBlockedHosts, cfg.ExtraBlockedPathParts)
	if store != nil {
		refreshBlocklist(ctx, store, blocklist, cfg)
		go func() {
			ticker := time.NewTicker(cfg.BlocklistRefresh)
			defer ticker.Stop()
			for range ticker.C {
				refreshBlocklist(context.Background(), store, blocklist, cfg)
			}
		}()
	}

	var limiter ratelimit.Limiter
	if redisClient != nil {
		limiter = ratelimit.NewRedisLimiter(redisClient)
	} else {
		limiter = ratelimit.NewMemoryLimiter()
	}

	var authStore auth.Store
	var secretStore secrets.Store
	var alertStore proxy.AlertStore
	var dbHealth proxy.HealthChecker
	var usageFlusher usage.Flusher
	if store != nil {
		authStore = store
		secretStore = store
		alertStore = store
		dbHealth = store
		usageFlusher = store
	}

	keyResolver := auth.NewResolver(authStore, redisClient, cfg.LegacyProKey, cfg.KeyCacheTTL)
	secretResolver := secrets.NewResolver(secretStore, redisClient, cfg.SecretsEncryptionKey, cfg.DatabaseURL, cfg.KeyCacheTTL)
	var respCache cache.Store
	if redisClient != nil {
		respCache = cache.NewRedisStore(redisClient)
	} else {
		respCache = cache.NewMemoryStore(500)
	}
	tracker := usage.NewTracker(usageFlusher, cfg.UsageFlushInterval, cfg.AbuseLogEnabled)
	defer tracker.Close()

	h := proxy.NewHandler(cfg, keyResolver, limiter, blocklist, tracker, dbHealth, redisPing, nil)
	h.SetSecrets(secretResolver)
	h.SetCache(respCache)
	h.SetAlertStore(alertStore)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	go func() {
		log.Printf(`{"level":"info","msg":"cors.lol proxy listening","port":%q}`, cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf(`{"level":"fatal","msg":"http server failed","err":%q}`, err.Error())
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println(`{"level":"info","msg":"shutting down gracefully"}`)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	tracker.FlushNow(context.Background())
}

func refreshBlocklist(ctx context.Context, store *db.Store, blocklist *security.Blocklist, cfg *config.Config) {
	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rules, err := store.LoadActiveBlocklist(qCtx)
	if err != nil {
		log.Printf(`{"level":"warn","msg":"blocklist refresh failed","err":%q}`, err.Error())
		return
	}
	inputs := make([]security.RuleInput, 0, len(rules))
	for _, r := range rules {
		inputs = append(inputs, security.RuleInput{
			Kind:    r.Kind,
			Pattern: r.Pattern,
			Reason:  r.Reason,
		})
	}
	blocklist.ReplaceDynamic(inputs, cfg.ExtraBlockedHosts, cfg.ExtraBlockedPathParts)
}
