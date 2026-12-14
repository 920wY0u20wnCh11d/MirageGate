// Package store owns the SQLite WAL database: IoC dedup/TTL, webhook retry
// queue and OCSF dedup windows. A single connection serializes writers.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"miragegate/ioc-engine/internal/confidence"

	_ "modernc.org/sqlite"
)

// Escalation captures the request that raised an actor's tier. It is the
// durable "why" record; the top-level IOC fields remain the latest state.
type Escalation struct {
	From        string    `json:"from,omitempty"`
	To          string    `json:"to"`
	At          time.Time `json:"at"`
	RequestID   string    `json:"request_id,omitempty"`
	Host        string    `json:"host,omitempty"`
	URI         string    `json:"uri,omitempty"`
	Method      string    `json:"method,omitempty"`
	UA          string    `json:"ua,omitempty"`
	Signals     []string  `json:"signals,omitempty"`
	Score       int       `json:"score"`
	Independent int       `json:"independent"`
	Turns       int       `json:"turns,omitempty"`
}

type IOC struct {
	IP             string         `json:"ip"`
	ActorKey       string         `json:"actor_key,omitempty"`
	Tier           string         `json:"tier"`
	PreviousTier   string         `json:"previous_tier,omitempty"`
	FirstSeen      time.Time      `json:"first_seen"`
	LastSeen       time.Time      `json:"last_seen"`
	Active         bool           `json:"active"`
	Seed           string         `json:"seed,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	Signals        string         `json:"signals,omitempty"`
	Host           string         `json:"host,omitempty"`
	URI            string         `json:"uri,omitempty"`
	Confidence     int            `json:"confidence"`
	RotationHint   bool           `json:"rotation_hint"`
	FirstTier      string         `json:"first_tier,omitempty"`
	TierSince      *time.Time     `json:"tier_since,omitempty"`
	SignalCounts   map[string]int `json:"signal_counts,omitempty"`
	LastEscalation *Escalation    `json:"last_escalation,omitempty"`

	// Stored evidence (summarized in Evidence rather than exposed raw).
	EventCount      int `json:"-"`
	MaxScore        int `json:"-"`
	MaxIndependent  int `json:"-"`
	OwnTier         int `json:"-"`
	LastScore       int `json:"-"`
	LastIndependent int `json:"-"`

	// Derived at read time for API/STIX consumers.
	ConfidenceFactors map[string]int       `json:"confidence_factors,omitempty"`
	ConfidenceBand    string               `json:"confidence_band,omitempty"`
	ConfidenceMethod  string               `json:"confidence_method,omitempty"`
	RequestConfidence int                  `json:"request_confidence"`
	ClientClass       string               `json:"client_class,omitempty"`
	ClassConfidence   int                  `json:"class_confidence"`
	ClassFactors      map[string]int       `json:"class_factors,omitempty"`
	ClassMethod       string               `json:"class_method,omitempty"`
	Evidence          *confidence.Evidence `json:"evidence,omitempty"`
}

// IOCEvent is an append-only evidence record for one observed request.
type IOCEvent struct {
	ID           int64     `json:"id"`
	IP           string    `json:"ip"`
	RequestID    string    `json:"request_id,omitempty"`
	Time         time.Time `json:"time"`
	Tier         string    `json:"tier"`
	PreviousTier string    `json:"previous_tier,omitempty"`
	Score        int       `json:"score"`
	Independent  int       `json:"independent"`
	Turns        int       `json:"turns,omitempty"`
	Signals      []string  `json:"signals,omitempty"`
	Host         string    `json:"host,omitempty"`
	URI          string    `json:"uri,omitempty"`
	Method       string    `json:"method,omitempty"`
	UA           string    `json:"ua,omitempty"`
	ActorKey     string    `json:"actor_key,omitempty"`
	SessionID    string    `json:"session_id,omitempty"`
	Seed         string    `json:"seed,omitempty"`
	Status       int       `json:"status,omitempty"`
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
  host TEXT NOT NULL DEFAULT '',
  uri TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 0,
  rotation_hint INTEGER NOT NULL DEFAULT 0,
  first_tier TEXT NOT NULL DEFAULT '',
  tier_since INTEGER NOT NULL DEFAULT 0,
  signal_counts TEXT NOT NULL DEFAULT '{}',
  last_escalation TEXT NOT NULL DEFAULT '',
  event_count INTEGER NOT NULL DEFAULT 0,
  max_score INTEGER NOT NULL DEFAULT 0,
  max_independent INTEGER NOT NULL DEFAULT 0,
  own_tier INTEGER NOT NULL DEFAULT 0,
  last_score INTEGER NOT NULL DEFAULT 0,
  last_independent INTEGER NOT NULL DEFAULT 0,
  client_class TEXT NOT NULL DEFAULT '',
  class_confidence INTEGER NOT NULL DEFAULT 0,
  class_factors TEXT NOT NULL DEFAULT '{}',
  class_method TEXT NOT NULL DEFAULT ''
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
		`CREATE TABLE IF NOT EXISTS ioc_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  request_id TEXT NOT NULL DEFAULT '',
  ts INTEGER NOT NULL,
  tier TEXT NOT NULL,
  previous_tier TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0,
  independent INTEGER NOT NULL DEFAULT 0,
  turns INTEGER NOT NULL DEFAULT 0,
  signals TEXT NOT NULL DEFAULT '[]',
  host TEXT NOT NULL DEFAULT '',
  uri TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  actor_key TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  seed TEXT NOT NULL DEFAULT '',
  status INTEGER NOT NULL DEFAULT 0
)`,
		"CREATE INDEX IF NOT EXISTS idx_ioc_events_ip_ts ON ioc_events(ip, ts DESC)",
		"CREATE INDEX IF NOT EXISTS idx_ioc_events_ts ON ioc_events(ts)",
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}

	// Existing databases predate the evidence columns. SQLite cannot add
	// multiple columns in one statement, so apply each missing column.
	columns := []struct {
		name string
		ddl  string
	}{
		{"first_tier", "ALTER TABLE iocs ADD COLUMN first_tier TEXT NOT NULL DEFAULT ''"},
		{"tier_since", "ALTER TABLE iocs ADD COLUMN tier_since INTEGER NOT NULL DEFAULT 0"},
		{"signal_counts", "ALTER TABLE iocs ADD COLUMN signal_counts TEXT NOT NULL DEFAULT '{}'"},
		{"last_escalation", "ALTER TABLE iocs ADD COLUMN last_escalation TEXT NOT NULL DEFAULT ''"},
		{"event_count", "ALTER TABLE iocs ADD COLUMN event_count INTEGER NOT NULL DEFAULT 0"},
		{"max_score", "ALTER TABLE iocs ADD COLUMN max_score INTEGER NOT NULL DEFAULT 0"},
		{"max_independent", "ALTER TABLE iocs ADD COLUMN max_independent INTEGER NOT NULL DEFAULT 0"},
		{"own_tier", "ALTER TABLE iocs ADD COLUMN own_tier INTEGER NOT NULL DEFAULT 0"},
		{"last_score", "ALTER TABLE iocs ADD COLUMN last_score INTEGER NOT NULL DEFAULT 0"},
		{"last_independent", "ALTER TABLE iocs ADD COLUMN last_independent INTEGER NOT NULL DEFAULT 0"},
		{"client_class", "ALTER TABLE iocs ADD COLUMN client_class TEXT NOT NULL DEFAULT ''"},
		{"class_confidence", "ALTER TABLE iocs ADD COLUMN class_confidence INTEGER NOT NULL DEFAULT 0"},
		{"class_factors", "ALTER TABLE iocs ADD COLUMN class_factors TEXT NOT NULL DEFAULT '{}'"},
		{"class_method", "ALTER TABLE iocs ADD COLUMN class_method TEXT NOT NULL DEFAULT ''"},
		{"host", "ALTER TABLE iocs ADD COLUMN host TEXT NOT NULL DEFAULT ''"},
	}
	for _, column := range columns {
		if err := s.ensureColumn("iocs", column.name, column.ddl); err != nil {
			return err
		}
	}
	if err := s.ensureColumn("ioc_events", "host", "ALTER TABLE ioc_events ADD COLUMN host TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// Backfill the new fields from the columns that already existed.
	if _, err := s.db.Exec("UPDATE iocs SET first_tier=tier WHERE first_tier=''"); err != nil {
		return fmt.Errorf("backfill first_tier: %w", err)
	}
	if _, err := s.db.Exec("UPDATE iocs SET tier_since=first_seen WHERE tier_since=0"); err != nil {
		return fmt.Errorf("backfill tier_since: %w", err)
	}
	return nil
}

func (s *Store) ensureColumn(table, column, ddl string) error {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return fmt.Errorf("inspect %s: %w", table, err)
	}
	found := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("inspect %s column: %w", table, err)
		}
		if name == column {
			found = true
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if found {
		return nil
	}
	if _, err := s.db.Exec(ddl); err != nil {
		return fmt.Errorf("add %s.%s: %w", table, column, err)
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
	if i.FirstTier == "" {
		i.FirstTier = i.Tier
	}
	var tierSince int64
	if i.TierSince != nil {
		tierSince = i.TierSince.Unix()
	}
	signalCounts := "{}"
	if len(i.SignalCounts) > 0 {
		encoded, err := json.Marshal(i.SignalCounts)
		if err != nil {
			return fmt.Errorf("encode signal counts: %w", err)
		}
		signalCounts = string(encoded)
	}
	classFactors := "{}"
	if len(i.ClassFactors) > 0 {
		encoded, err := json.Marshal(i.ClassFactors)
		if err != nil {
			return fmt.Errorf("encode class factors: %w", err)
		}
		classFactors = string(encoded)
	}
	lastEscalation := ""
	if i.LastEscalation != nil {
		encoded, err := json.Marshal(i.LastEscalation)
		if err != nil {
			return fmt.Errorf("encode escalation: %w", err)
		}
		lastEscalation = string(encoded)
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO iocs(ip,actor_key,tier,previous_tier,first_seen,last_seen,active,seed,session_id,signals,host,uri,confidence,rotation_hint,first_tier,tier_since,signal_counts,last_escalation,event_count,max_score,max_independent,own_tier,last_score,last_independent,client_class,class_confidence,class_factors,class_method)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(ip) DO UPDATE SET
  actor_key=excluded.actor_key,
  tier=excluded.tier,
  previous_tier=excluded.previous_tier,
  last_seen=excluded.last_seen,
  active=excluded.active,
  seed=excluded.seed,
  session_id=excluded.session_id,
  signals=excluded.signals,
  host=CASE WHEN excluded.host != '' THEN excluded.host ELSE iocs.host END,
  uri=excluded.uri,
  confidence=excluded.confidence,
  rotation_hint=excluded.rotation_hint,
  first_tier=CASE WHEN iocs.first_tier='' THEN excluded.first_tier ELSE iocs.first_tier END,
  tier_since=CASE WHEN excluded.tier_since > 0 THEN excluded.tier_since ELSE iocs.tier_since END,
  signal_counts=CASE WHEN excluded.signal_counts != '{}' THEN excluded.signal_counts ELSE iocs.signal_counts END,
  last_escalation=CASE WHEN excluded.last_escalation != '' THEN excluded.last_escalation ELSE iocs.last_escalation END,
  event_count=MAX(iocs.event_count, excluded.event_count),
  max_score=MAX(iocs.max_score, excluded.max_score),
  max_independent=MAX(iocs.max_independent, excluded.max_independent),
  own_tier=MAX(iocs.own_tier, excluded.own_tier),
  last_score=excluded.last_score,
  last_independent=excluded.last_independent,
  client_class=excluded.client_class,
  class_confidence=excluded.class_confidence,
  class_factors=excluded.class_factors,
  class_method=excluded.class_method
`, i.IP, i.ActorKey, i.Tier, i.PreviousTier, i.FirstSeen.Unix(), i.LastSeen.Unix(),
		boolToInt(i.Active), i.Seed, i.SessionID, i.Signals, i.Host, i.URI, i.Confidence, boolToInt(i.RotationHint),
		i.FirstTier, tierSince, signalCounts, lastEscalation,
		i.EventCount, i.MaxScore, i.MaxIndependent, i.OwnTier, i.LastScore, i.LastIndependent,
		i.ClientClass, i.ClassConfidence, classFactors, i.ClassMethod)
	return err
}

func scanIOC(scan func(dest ...any) error) (IOC, error) {
	var i IOC
	var first, last, tierSince int64
	var active, rotation int
	var signalCounts, lastEscalation, classFactors string
	err := scan(&i.IP, &i.ActorKey, &i.Tier, &i.PreviousTier, &first, &last,
		&active, &i.Seed, &i.SessionID, &i.Signals, &i.Host, &i.URI, &i.Confidence, &rotation,
		&i.FirstTier, &tierSince, &signalCounts, &lastEscalation,
		&i.EventCount, &i.MaxScore, &i.MaxIndependent, &i.OwnTier,
		&i.LastScore, &i.LastIndependent,
		&i.ClientClass, &i.ClassConfidence, &classFactors, &i.ClassMethod)
	if err != nil {
		return i, err
	}
	i.FirstSeen = time.Unix(first, 0).UTC()
	i.LastSeen = time.Unix(last, 0).UTC()
	i.Active = active == 1
	i.RotationHint = rotation == 1
	if tierSince > 0 {
		t := time.Unix(tierSince, 0).UTC()
		i.TierSince = &t
	}
	if signalCounts != "" {
		if err := json.Unmarshal([]byte(signalCounts), &i.SignalCounts); err != nil {
			return i, fmt.Errorf("decode signal counts: %w", err)
		}
	}
	if lastEscalation != "" {
		var escalation Escalation
		if err := json.Unmarshal([]byte(lastEscalation), &escalation); err != nil {
			return i, fmt.Errorf("decode escalation: %w", err)
		}
		i.LastEscalation = &escalation
	}
	if classFactors != "" {
		if err := json.Unmarshal([]byte(classFactors), &i.ClassFactors); err != nil {
			return i, fmt.Errorf("decode class factors: %w", err)
		}
	}
	return i, nil
}

const iocColumns = "ip,actor_key,tier,previous_tier,first_seen,last_seen,active,seed,session_id,signals,host,uri,confidence,rotation_hint,first_tier,tier_since,signal_counts,last_escalation,event_count,max_score,max_independent,own_tier,last_score,last_independent,client_class,class_confidence,class_factors,class_method"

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

// EventRetention bounds the append-only evidence table by age; MaxEventRows
// bounds it by volume so sustained scan floods cannot grow SQLite without
// limit inside the retention window.
const (
	EventRetention = 30 * 24 * time.Hour
	MaxEventRows   = 1_000_000
)

func (s *Store) AppendEvent(ctx context.Context, ev IOCEvent) (int64, error) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if ev.Signals == nil {
		ev.Signals = []string{}
	}
	signals, err := json.Marshal(ev.Signals)
	if err != nil {
		return 0, fmt.Errorf("encode event signals: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO ioc_events(ip,request_id,ts,tier,previous_tier,score,independent,turns,signals,host,uri,method,ua,actor_key,session_id,seed,status)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
`, ev.IP, ev.RequestID, ev.Time.Unix(), ev.Tier, ev.PreviousTier, ev.Score, ev.Independent,
		ev.Turns, string(signals), ev.Host, ev.URI, ev.Method, ev.UA, ev.ActorKey, ev.SessionID, ev.Seed, ev.Status)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) IOCEvents(ctx context.Context, ip string, limit int) ([]IOCEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id,ip,request_id,ts,tier,previous_tier,score,independent,turns,signals,host,uri,method,ua,actor_key,session_id,seed,status
FROM ioc_events WHERE ip=? ORDER BY ts DESC, id DESC LIMIT ?
`, ip, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IOCEvent, 0)
	for rows.Next() {
		var ev IOCEvent
		var ts int64
		var signals string
		if err := rows.Scan(&ev.ID, &ev.IP, &ev.RequestID, &ts, &ev.Tier, &ev.PreviousTier,
			&ev.Score, &ev.Independent, &ev.Turns, &signals, &ev.Host, &ev.URI, &ev.Method, &ev.UA,
			&ev.ActorKey, &ev.SessionID, &ev.Seed, &ev.Status); err != nil {
			return nil, err
		}
		ev.Time = time.Unix(ts, 0).UTC()
		if signals != "" {
			if err := json.Unmarshal([]byte(signals), &ev.Signals); err != nil {
				return nil, fmt.Errorf("decode event signals: %w", err)
			}
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) CountIOCEvents(ctx context.Context, ip string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ioc_events WHERE ip=?", ip).Scan(&count)
	return count, err
}

func (s *Store) PruneEvents(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM ioc_events WHERE ts < ?", before.Unix())
	return err
}

func (s *Store) ListIOCs(ctx context.Context, minTier string, since time.Time, activeOnly bool, limit int) ([]IOC, error) {
	return s.ListIOCsByHost(ctx, minTier, "", since, activeOnly, limit)
}

func (s *Store) ListIOCsByHost(ctx context.Context, minTier, host string, since time.Time, activeOnly bool, limit int) ([]IOC, error) {
	if since.IsZero() {
		since = time.Now().Add(-24 * time.Hour)
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	query := "SELECT " + iocColumns + " FROM iocs WHERE last_seen >= ?"
	args := []any{since.Unix()}
	if host != "" {
		query += " AND host = ?"
		args = append(args, host)
	}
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
	return s.ExpireWithOptions(ctx, ttl, EventRetention, MaxEventRows)
}

func (s *Store) ExpireWithOptions(ctx context.Context, ttl, eventRetention time.Duration, maxEventRows int) error {
	if eventRetention <= 0 {
		eventRetention = EventRetention
	}
	if maxEventRows <= 0 {
		maxEventRows = MaxEventRows
	}
	cutoff := time.Now().Add(-ttl).Unix()
	// Delete, not just deactivate: the documented IOC retention is "ttl after
	// last seen", and one row per unique source IP must not accumulate forever
	// on an internet-facing decoy.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM iocs WHERE last_seen < ?", cutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM webhook_events WHERE sent_at < ?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM ocsf_dedup WHERE emitted_at < ?", time.Now().Add(-48*time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM ioc_events WHERE ts < ?", time.Now().Add(-eventRetention).Unix()); err != nil {
		return err
	}
	var rows int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ioc_events").Scan(&rows); err != nil {
		return err
	}
	if rows > maxEventRows {
		if _, err := s.db.ExecContext(ctx,
			"DELETE FROM ioc_events WHERE id IN (SELECT id FROM ioc_events ORDER BY id LIMIT ?)",
			rows-maxEventRows); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM webhook_queue WHERE status='dead' AND updated_at < ?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM webhook_queue WHERE status='sent' AND updated_at < ?", time.Now().Add(-7*24*time.Hour).Unix()); err != nil {
		return err
	}
	return nil
}

// DeleteIOC removes an IP's IoC row, evidence history, webhook cooldowns and
// OCSF dedup entries (operator false-positive reset / unban). Returns the
// stored actor_key (if any) so callers can also clear Valkey session keys.
func (s *Store) DeleteIOC(ctx context.Context, ip string) (string, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()

	var actorKey string
	found := true
	err = tx.QueryRowContext(ctx, "SELECT actor_key FROM iocs WHERE ip=?", ip).Scan(&actorKey)
	if errors.Is(err, sql.ErrNoRows) {
		found = false
	} else if err != nil {
		return "", false, err
	}

	if _, err := tx.ExecContext(ctx, "DELETE FROM iocs WHERE ip=?", ip); err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM ioc_events WHERE ip=?", ip); err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM webhook_events WHERE ip=?", ip); err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM ocsf_dedup WHERE dedupe_key LIKE ?", ip+"|%"); err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return actorKey, found, nil
}

type StoreStats struct {
	IOCsByTier    map[string]int
	ActiveByTier  map[string]int
	IOCsByClass   map[string]int
	EventCount    int
	WebhookStatus map[string]int
}

// Stats returns aggregate counts for Prometheus /metrics and operator status.
func (s *Store) Stats(ctx context.Context) (StoreStats, error) {
	st := StoreStats{
		IOCsByTier:    map[string]int{"T0": 0, "T1": 0, "T2": 0, "T3": 0, "T4": 0},
		ActiveByTier:  map[string]int{"T0": 0, "T1": 0, "T2": 0, "T3": 0, "T4": 0},
		IOCsByClass:   map[string]int{"agent_like": 0, "scanner_like": 0, "unknown": 0},
		WebhookStatus: map[string]int{"pending": 0, "sending": 0, "sent": 0, "dead": 0},
	}
	rows, err := s.db.QueryContext(ctx, "SELECT tier, active, client_class, COUNT(*) FROM iocs GROUP BY tier, active, client_class")
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var tier, class string
		var active, count int
		if err := rows.Scan(&tier, &active, &class, &count); err != nil {
			rows.Close()
			return st, err
		}
		st.IOCsByTier[tier] += count
		if active == 1 {
			st.ActiveByTier[tier] += count
		}
		if class == "" {
			class = "unknown"
		}
		st.IOCsByClass[class] += count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return st, err
	}
	rows.Close()

	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ioc_events").Scan(&st.EventCount); err != nil {
		return st, err
	}
	q, err := s.QueueDepth(ctx)
	if err != nil {
		return st, err
	}
	for k, v := range q {
		st.WebhookStatus[k] = v
	}
	return st, nil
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
