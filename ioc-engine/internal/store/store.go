// Package store owns the SQLite WAL database: IoC dedup/TTL, webhook retry
// queue and OCSF dedup windows. A single connection serializes writers.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type IOC struct {
	IP           string    `json:"ip"`
	ActorKey     string    `json:"actor_key,omitempty"`
	Tier         string    `json:"tier"`
	PreviousTier string    `json:"previous_tier,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	Active       bool      `json:"active"`
	Seed         string    `json:"seed,omitempty"`
	SessionID    string    `json:"session_id,omitempty"`
	Signals      string    `json:"signals,omitempty"`
	URI          string    `json:"uri,omitempty"`
	Confidence   int       `json:"confidence"`
	RotationHint bool      `json:"rotation_hint"`
}

type WebhookJob struct {
	ID           int64
	IP           string
	Tier         string
	PreviousTier string
	Target       string
	Payload      string
	Attempts     int
	NextAttempt  time.Time
	Status       string
	LastError    string
	CreatedAt    time.Time
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS iocs(
  ip TEXT PRIMARY KEY,
  actor_key TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL,
  previous_tier TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 0,
  seed TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  signals TEXT NOT NULL DEFAULT '',
  uri TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 0,
  rotation_hint INTEGER NOT NULL DEFAULT 0
)`,
		"CREATE INDEX IF NOT EXISTS idx_iocs_last_seen ON iocs(last_seen)",
		`CREATE TABLE IF NOT EXISTS webhook_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  tier TEXT NOT NULL,
  sent_at INTEGER NOT NULL
)`,
		"CREATE INDEX IF NOT EXISTS idx_webhook_ip ON webhook_events(ip)",
		`CREATE TABLE IF NOT EXISTS webhook_queue(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  tier TEXT NOT NULL,
  previous_tier TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL,
  payload TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
)`,
		"CREATE INDEX IF NOT EXISTS idx_queue_due ON webhook_queue(status,next_attempt_at)",
		`CREATE TABLE IF NOT EXISTS ocsf_dedup(
  dedupe_key TEXT PRIMARY KEY,
  emitted_at INTEGER NOT NULL
)`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) UpsertIOC(ctx context.Context, i IOC) error {
	if i.FirstSeen.IsZero() {
		i.FirstSeen = time.Now().UTC()
	}
	if i.LastSeen.IsZero() {
		i.LastSeen = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO iocs(ip,actor_key,tier,previous_tier,first_seen,last_seen,active,seed,session_id,signals,uri,confidence,rotation_hint)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(ip) DO UPDATE SET
  actor_key=excluded.actor_key,
  tier=excluded.tier,
  previous_tier=excluded.previous_tier,
  last_seen=excluded.last_seen,
  active=excluded.active,
  seed=excluded.seed,
  session_id=excluded.session_id,
  signals=excluded.signals,
  uri=excluded.uri,
  confidence=excluded.confidence,
  rotation_hint=excluded.rotation_hint
`, i.IP, i.ActorKey, i.Tier, i.PreviousTier, i.FirstSeen.Unix(), i.LastSeen.Unix(),
		boolToInt(i.Active), i.Seed, i.SessionID, i.Signals, i.URI, i.Confidence, boolToInt(i.RotationHint))
	return err
}

func scanIOC(scan func(dest ...any) error) (IOC, error) {
	var i IOC
	var first, last int64
	var active, rotation int
	err := scan(&i.IP, &i.ActorKey, &i.Tier, &i.PreviousTier, &first, &last,
		&active, &i.Seed, &i.SessionID, &i.Signals, &i.URI, &i.Confidence, &rotation)
	if err != nil {
		return i, err
	}
	i.FirstSeen = time.Unix(first, 0).UTC()
	i.LastSeen = time.Unix(last, 0).UTC()
	i.Active = active == 1
	i.RotationHint = rotation == 1
	return i, nil
}

const iocColumns = "ip,actor_key,tier,previous_tier,first_seen,last_seen,active,seed,session_id,signals,uri,confidence,rotation_hint"

func (s *Store) GetIOC(ctx context.Context, ip string) (IOC, bool, error) {
	row := s.db.QueryRowContext(ctx, "SELECT "+iocColumns+" FROM iocs WHERE ip=?", ip)
	i, err := scanIOC(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return IOC{}, false, nil
	}
	if err != nil {
		return IOC{}, false, err
	}
	return i, true, nil
}

func (s *Store) ListIOCs(ctx context.Context, minTier string, since time.Time, activeOnly bool, limit int) ([]IOC, error) {
	if since.IsZero() {
		since = time.Now().Add(-24 * time.Hour)
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	query := "SELECT " + iocColumns + " FROM iocs WHERE last_seen >= ?"
	args := []any{since.Unix()}
	if minTier != "" {
		rank := TierRank(minTier)
		allowed := make([]string, 0, len(Tiers()))
		for _, candidate := range Tiers() {
			if TierRank(candidate) >= rank {
				allowed = append(allowed, candidate)
			}
		}
		query += " AND tier IN (" + strings.TrimSuffix(strings.Repeat("?,", len(allowed)), ",") + ")"
		for _, tier := range allowed {
			args = append(args, tier)
		}
	}
	if activeOnly {
		query += " AND active=1"
	}
	query += " ORDER BY last_seen DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IOC, 0)
	for rows.Next() {
		i, err := scanIOC(rows.Scan)
		if err != nil {
			return nil, err
		}
		if minTier != "" && TierRank(i.Tier) < TierRank(minTier) {
			continue
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) ActiveIPs(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 10000
	}
	rows, err := s.db.QueryContext(ctx, "SELECT ip FROM iocs WHERE active=1 ORDER BY last_seen DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

func (s *Store) Expire(ctx context.Context, ttl time.Duration) error {
	cutoff := time.Now().Add(-ttl).Unix()
	if _, err := s.db.ExecContext(ctx, "UPDATE iocs SET active=0 WHERE active=1 AND last_seen < ?", cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM webhook_events WHERE sent_at < ?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM ocsf_dedup WHERE emitted_at < ?", time.Now().Add(-48*time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM webhook_queue WHERE status='dead' AND updated_at < ?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	return nil
}

func (s *Store) RecordWebhook(ctx context.Context, ip, tier string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO webhook_events(ip,tier,sent_at) VALUES(?,?,?)", ip, tier, at.Unix())
	return err
}

func (s *Store) LastWebhookAt(ctx context.Context, ip, tier string) (time.Time, bool, error) {
	var sent int64
	err := s.db.QueryRowContext(ctx, "SELECT sent_at FROM webhook_events WHERE ip=? AND tier=? ORDER BY id DESC LIMIT 1", ip, tier).Scan(&sent)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.Unix(sent, 0).UTC(), true, nil
}

func (s *Store) EnqueueWebhook(ctx context.Context, job WebhookJob) error {
	now := time.Now().UTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	if job.NextAttempt.IsZero() {
		job.NextAttempt = now
	}
	if job.Status == "" {
		job.Status = "pending"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO webhook_queue(ip,tier,previous_tier,target,payload,attempts,next_attempt_at,status,last_error,created_at,updated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?)
`, job.IP, job.Tier, job.PreviousTier, job.Target, job.Payload, job.Attempts,
		job.NextAttempt.Unix(), job.Status, job.LastError, job.CreatedAt.Unix(), now.Unix())
	return err
}

func (s *Store) ClaimDueWebhooks(ctx context.Context, now time.Time, limit int) ([]WebhookJob, error) {
	if limit <= 0 {
		limit = 10
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Reclaim jobs stuck in "sending" after a crash.
	if _, err := tx.ExecContext(ctx, "UPDATE webhook_queue SET status='pending', updated_at=? WHERE status='sending' AND updated_at < ?",
		now.Unix(), now.Add(-10*time.Minute).Unix()); err != nil {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx, `
SELECT id,ip,tier,previous_tier,target,payload,attempts,next_attempt_at,status,last_error,created_at
FROM webhook_queue WHERE status='pending' AND next_attempt_at <= ? ORDER BY id LIMIT ?
`, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	jobs := make([]WebhookJob, 0, limit)
	for rows.Next() {
		var job WebhookJob
		var next, created int64
		if err := rows.Scan(&job.ID, &job.IP, &job.Tier, &job.PreviousTier, &job.Target, &job.Payload,
			&job.Attempts, &next, &job.Status, &job.LastError, &created); err != nil {
			rows.Close()
			return nil, err
		}
		job.NextAttempt = time.Unix(next, 0).UTC()
		job.CreatedAt = time.Unix(created, 0).UTC()
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range jobs {
		if _, err := tx.ExecContext(ctx, "UPDATE webhook_queue SET status='sending', updated_at=? WHERE id=?", now.Unix(), jobs[i].ID); err != nil {
			return nil, err
		}
		jobs[i].Status = "sending"
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return jobs, nil
}

func (s *Store) MarkWebhookSent(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE webhook_queue SET status='sent', updated_at=?, last_error='' WHERE id=?", time.Now().Unix(), id)
	return err
}

func (s *Store) MarkWebhookRetry(ctx context.Context, id int64, attempts int, next time.Time, lastErr string) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE webhook_queue SET status='pending', attempts=?, next_attempt_at=?, last_error=?, updated_at=? WHERE id=?
`, attempts, next.Unix(), truncate(lastErr, 512), time.Now().Unix(), id)
	return err
}

func (s *Store) MarkWebhookDead(ctx context.Context, id int64, attempts int, lastErr string) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE webhook_queue SET status='dead', attempts=?, last_error=?, updated_at=? WHERE id=?
`, attempts, truncate(lastErr, 512), time.Now().Unix(), id)
	return err
}

func (s *Store) QueueDepth(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT status, COUNT(*) FROM webhook_queue GROUP BY status")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		out[status] = count
	}
	return out, rows.Err()
}

// MarkFinding reports whether this (ip,tier) finding should be emitted now.
// Dedup windows are persisted across restarts.
func (s *Store) MarkFinding(ctx context.Context, key string, window time.Duration, now time.Time) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var emitted int64
	err = tx.QueryRowContext(ctx, "SELECT emitted_at FROM ocsf_dedup WHERE dedupe_key=?", key).Scan(&emitted)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, "INSERT INTO ocsf_dedup(dedupe_key,emitted_at) VALUES(?,?)", key, now.Unix()); err != nil {
			return false, err
		}
		return true, tx.Commit()
	case err != nil:
		return false, err
	}
	if now.Sub(time.Unix(emitted, 0)) < window {
		return false, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, "UPDATE ocsf_dedup SET emitted_at=? WHERE dedupe_key=?", now.Unix(), key); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func Tiers() []string { return []string{"T0", "T1", "T2", "T3", "T4"} }

func TierRank(tier string) int {
	switch strings.ToUpper(tier) {
	case "T0":
		return 0
	case "T1":
		return 1
	case "T2":
		return 2
	case "T3":
		return 3
	case "T4":
		return 4
	default:
		return -1
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
