package usage

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"cors.lol/internal/db"
)

type Event struct {
	Timestamp   time.Time
	UserID      string
	APIKeyID    string
	IsLegacy    bool
	StatusCode  int
	RateLimited bool
	Blocked     bool
	BytesIn     int64
	BytesOut    int64
	LatencyMS   int64
	TargetHost  string
	Origin      string
	ClientIP    string
	TargetPath  string
	AbuseReason string
}

type Flusher interface {
	FlushUsage(ctx context.Context, hourly []db.HourlyUsageRow, dims []db.DimensionUsageRow, keyLastUsed map[string]time.Time, abuse []db.AbuseEventRow) error
}

type hourlyKey struct {
	bucket   time.Time
	userID   string
	apiKeyID string
}

type dimKey struct {
	day       string
	userID    string
	dimType   string
	dimValue  string
}

type Tracker struct {
	flusher         Flusher
	abuseLogEnabled bool
	mu              sync.Mutex
	hourly          map[hourlyKey]*db.HourlyUsageRow
	dims            map[dimKey]*db.DimensionUsageRow
	keyLastUsed     map[string]time.Time
	abuse           []db.AbuseEventRow
	stopCh          chan struct{}
	doneCh          chan struct{}
}

func NewTracker(flusher Flusher, flushInterval time.Duration, abuseLogEnabled bool) *Tracker {
	t := &Tracker{
		flusher:         flusher,
		abuseLogEnabled: abuseLogEnabled,
		hourly:          make(map[hourlyKey]*db.HourlyUsageRow),
		dims:            make(map[dimKey]*db.DimensionUsageRow),
		keyLastUsed:     make(map[string]time.Time),
		stopCh:          make(chan struct{}),
		doneCh:          make(chan struct{}),
	}
	if flushInterval <= 0 {
		flushInterval = 5 * time.Second
	}
	go t.run(flushInterval)
	return t
}

func (t *Tracker) Record(ev Event) {
	if t == nil {
		return
	}
	ts := ev.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.abuseLogEnabled && ev.AbuseReason != "" && len(t.abuse) < 500 {
		t.abuse = append(t.abuse, db.AbuseEventRow{
			UserID:     ev.UserID,
			APIKeyID:   ev.APIKeyID,
			ClientIP:   truncate(ev.ClientIP, 64),
			Origin:     truncate(ev.Origin, 255),
			TargetHost: truncate(ev.TargetHost, 255),
			TargetPath: truncate(ev.TargetPath, 512),
			Reason:     truncate(ev.AbuseReason, 255),
		})
	}

	if ev.UserID == "" || ev.APIKeyID == "" || ev.IsLegacy {
		return
	}

	bucket := ts.Truncate(time.Hour)
	hk := hourlyKey{bucket: bucket, userID: ev.UserID, apiKeyID: ev.APIKeyID}
	row, ok := t.hourly[hk]
	if !ok {
		row = &db.HourlyUsageRow{
			BucketStart: bucket,
			UserID:      ev.UserID,
			APIKeyID:    ev.APIKeyID,
		}
		t.hourly[hk] = row
	}

	row.RequestsTotal++
	row.BytesIn += ev.BytesIn
	row.BytesOut += ev.BytesOut
	row.LatencyMSSum += ev.LatencyMS

	switch {
	case ev.StatusCode >= 200 && ev.StatusCode < 300:
		row.Status2xx++
	case ev.StatusCode >= 300 && ev.StatusCode < 400:
		row.Status3xx++
	case ev.StatusCode >= 400 && ev.StatusCode < 500:
		row.Status4xx++
	case ev.StatusCode >= 500:
		row.Status5xx++
	}
	if ev.RateLimited {
		row.RateLimited++
	}
	if ev.Blocked {
		row.BlockedRequests++
	}

	t.keyLastUsed[ev.APIKeyID] = ts

	day := time.Date(ts.Year(), ts.Month(), ts.Day(), 0, 0, 0, 0, time.UTC)
	dayStr := day.Format("2006-01-02")
	isErr := ev.StatusCode >= 400 || ev.RateLimited || ev.Blocked

	if host := strings.ToLower(strings.TrimSpace(ev.TargetHost)); host != "" {
		t.recordDimLocked(day, dayStr, ev.UserID, "target_host", truncate(host, 200), ev.BytesOut, isErr)
	}
	if origin := strings.ToLower(strings.TrimSpace(ev.Origin)); origin != "" {
		t.recordDimLocked(day, dayStr, ev.UserID, "origin", truncate(origin, 200), ev.BytesOut, isErr)
	}
}

func (t *Tracker) recordDimLocked(day time.Time, dayStr, userID, dimType, dimVal string, bytesOut int64, isErr bool) {
	// Cap in-memory dimension cardinality per flush window to guard against cardinality spikes.
	if len(t.dims) > 5000 {
		return
	}
	dk := dimKey{day: dayStr, userID: userID, dimType: dimType, dimValue: dimVal}
	row, ok := t.dims[dk]
	if !ok {
		row = &db.DimensionUsageRow{
			Day:            day,
			UserID:         userID,
			DimensionType:  dimType,
			DimensionValue: dimVal,
		}
		t.dims[dk] = row
	}
	row.RequestsTotal++
	row.BytesOut += bytesOut
	if isErr {
		row.ErrorsTotal++
	}
}

func (t *Tracker) run(interval time.Duration) {
	defer close(t.doneCh)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			t.FlushNow(context.Background())
		case <-t.stopCh:
			t.FlushNow(context.Background())
			return
		}
	}
}

func (t *Tracker) FlushNow(ctx context.Context) {
	if t == nil || t.flusher == nil {
		return
	}

	t.mu.Lock()
	hourlyMap := t.hourly
	dimsMap := t.dims
	lastUsed := t.keyLastUsed
	abuse := t.abuse

	t.hourly = make(map[hourlyKey]*db.HourlyUsageRow)
	t.dims = make(map[dimKey]*db.DimensionUsageRow)
	t.keyLastUsed = make(map[string]time.Time)
	t.abuse = nil
	t.mu.Unlock()

	if len(hourlyMap) == 0 && len(dimsMap) == 0 && len(lastUsed) == 0 && len(abuse) == 0 {
		return
	}

	hourly := make([]db.HourlyUsageRow, 0, len(hourlyMap))
	for _, v := range hourlyMap {
		hourly = append(hourly, *v)
	}
	dims := make([]db.DimensionUsageRow, 0, len(dimsMap))
	for _, v := range dimsMap {
		dims = append(dims, *v)
	}

	flushCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := t.flusher.FlushUsage(flushCtx, hourly, dims, lastUsed, abuse); err != nil {
		log.Printf(`{"level":"error","msg":"usage flush failed","err":%q}`, err.Error())
	}
}

func (t *Tracker) Close() {
	if t == nil {
		return
	}
	close(t.stopCh)
	<-t.doneCh
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
