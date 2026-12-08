package db

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"time"

	"github.com/lib/pq"
)

//go:embed schema.sql
var schemaSQL string

type APIKeyRecord struct {
	KeyID          string   `json:"key_id"`
	UserID         string   `json:"user_id"`
	Plan           string   `json:"plan"`
	KeyStatus      string   `json:"key_status"`
	UserStatus     string   `json:"user_status"`
	AllowedOrigins []string `json:"allowed_origins"`
	IsLegacy       bool     `json:"is_legacy,omitempty"`
}

type BlocklistRule struct {
	Kind    string
	Pattern string
	Reason  string
}

type HourlyUsageRow struct {
	BucketStart     time.Time
	UserID          string
	APIKeyID        string
	RequestsTotal   int64
	Status2xx       int64
	Status3xx       int64
	Status4xx       int64
	Status5xx       int64
	RateLimited     int64
	BlockedRequests int64
	BytesIn         int64
	BytesOut        int64
	LatencyMSSum    int64
}

type DimensionUsageRow struct {
	Day            time.Time
	UserID         string
	DimensionType  string
	DimensionValue string
	RequestsTotal  int64
	BytesOut       int64
	ErrorsTotal    int64
}

type AbuseEventRow struct {
	UserID     string
	APIKeyID   string
	ClientIP   string
	Origin     string
	TargetHost string
	TargetPath string
	Reason     string
}

type Store struct {
	db *sql.DB
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	conn, err := sql.Open("postgres", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("sql open: %w", err)
	}
	conn.SetMaxOpenConns(25)
	conn.SetMaxIdleConns(10)
	conn.SetConnMaxLifetime(15 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := conn.PingContext(pingCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("postgres ping: %w", err)
	}

	return &Store{db: conn}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.PingContext(ctx)
}

func (s *Store) EnsureSchema(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin schema tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(72839104)`); err != nil {
		return fmt.Errorf("acquire schema lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	return tx.Commit()
}

func (s *Store) LookupKeyByHash(ctx context.Context, keyHash string) (*APIKeyRecord, error) {
	const q = `
		SELECT k.id, k.user_id, u.plan, k.status, u.status, k.allowed_origins
		FROM api_keys k
		JOIN users u ON u.id = k.user_id
		WHERE k.key_hash = $1
		LIMIT 1
	`
	var rec APIKeyRecord
	var origins pq.StringArray
	err := s.db.QueryRowContext(ctx, q, keyHash).Scan(
		&rec.KeyID,
		&rec.UserID,
		&rec.Plan,
		&rec.KeyStatus,
		&rec.UserStatus,
		&origins,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.AllowedOrigins = []string(origins)
	return &rec, nil
}

func (s *Store) LoadActiveBlocklist(ctx context.Context) ([]BlocklistRule, error) {
	const q = `SELECT kind, pattern, reason FROM abuse_blocklist WHERE active = TRUE`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BlocklistRule
	for rows.Next() {
		var r BlocklistRule
		if err := rows.Scan(&r.Kind, &r.Pattern, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) FlushUsage(
	ctx context.Context,
	hourly []HourlyUsageRow,
	dims []DimensionUsageRow,
	keyLastUsed map[string]time.Time,
	abuse []AbuseEventRow,
) error {
	if len(hourly) == 0 && len(dims) == 0 && len(keyLastUsed) == 0 && len(abuse) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if len(hourly) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO usage_hourly (
				bucket_start, user_id, api_key_id,
				requests_total, status_2xx, status_3xx, status_4xx, status_5xx,
				rate_limited, blocked_requests, bytes_in, bytes_out, latency_ms_sum
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (bucket_start, user_id, api_key_id) DO UPDATE SET
				requests_total   = usage_hourly.requests_total   + EXCLUDED.requests_total,
				status_2xx       = usage_hourly.status_2xx       + EXCLUDED.status_2xx,
				status_3xx       = usage_hourly.status_3xx       + EXCLUDED.status_3xx,
				status_4xx       = usage_hourly.status_4xx       + EXCLUDED.status_4xx,
				status_5xx       = usage_hourly.status_5xx       + EXCLUDED.status_5xx,
				rate_limited     = usage_hourly.rate_limited     + EXCLUDED.rate_limited,
				blocked_requests = usage_hourly.blocked_requests + EXCLUDED.blocked_requests,
				bytes_in         = usage_hourly.bytes_in         + EXCLUDED.bytes_in,
				bytes_out        = usage_hourly.bytes_out        + EXCLUDED.bytes_out,
				latency_ms_sum   = usage_hourly.latency_ms_sum   + EXCLUDED.latency_ms_sum
		`)
		if err != nil {
			return err
		}
		for _, row := range hourly {
			if _, err := stmt.ExecContext(ctx,
				row.BucketStart, row.UserID, row.APIKeyID,
				row.RequestsTotal, row.Status2xx, row.Status3xx, row.Status4xx, row.Status5xx,
				row.RateLimited, row.BlockedRequests, row.BytesIn, row.BytesOut, row.LatencyMSSum,
			); err != nil {
				stmt.Close()
				return err
			}
		}
		stmt.Close()
	}

	if len(dims) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO usage_dimensions_daily (
				day, user_id, dimension_type, dimension_value,
				requests_total, bytes_out, errors_total
			) VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (day, user_id, dimension_type, dimension_value) DO UPDATE SET
				requests_total = usage_dimensions_daily.requests_total + EXCLUDED.requests_total,
				bytes_out      = usage_dimensions_daily.bytes_out      + EXCLUDED.bytes_out,
				errors_total   = usage_dimensions_daily.errors_total   + EXCLUDED.errors_total
		`)
		if err != nil {
			return err
		}
		for _, row := range dims {
			if _, err := stmt.ExecContext(ctx,
				row.Day.Format("2006-01-02"), row.UserID, row.DimensionType, row.DimensionValue,
				row.RequestsTotal, row.BytesOut, row.ErrorsTotal,
			); err != nil {
				stmt.Close()
				return err
			}
		}
		stmt.Close()
	}

	if len(keyLastUsed) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			UPDATE api_keys SET last_used_at = GREATEST(COALESCE(last_used_at, $2), $2)
			WHERE id = $1
		`)
		if err != nil {
			return err
		}
		for keyID, ts := range keyLastUsed {
			if _, err := stmt.ExecContext(ctx, keyID, ts); err != nil {
				stmt.Close()
				return err
			}
		}
		stmt.Close()
	}

	if len(abuse) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO abuse_events (user_id, api_key_id, client_ip, origin, target_host, target_path, reason)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
		`)
		if err != nil {
			return err
		}
		for _, ev := range abuse {
			var uid, kid interface{}
			if ev.UserID != "" {
				uid = ev.UserID
			}
			if ev.APIKeyID != "" {
				kid = ev.APIKeyID
			}
			if _, err := stmt.ExecContext(ctx, uid, kid, ev.ClientIP, ev.Origin, ev.TargetHost, ev.TargetPath, ev.Reason); err != nil {
				stmt.Close()
				return err
			}
		}
		stmt.Close()
	}

	return tx.Commit()
}
