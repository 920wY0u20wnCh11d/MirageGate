package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

type IOC struct {
	IP        string    `json:"ip"`
	Tier      string    `json:"tier"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Active    bool      `json:"active"`
	Seed      string    `json:"seed"`
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS iocs(
  ip TEXT PRIMARY KEY,
  tier TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  active INTEGER NOT NULL,
  seed TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  tier TEXT NOT NULL,
  sent_at TEXT NOT NULL
);`)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) UpsertIOC(ctx context.Context, i IOC) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO iocs(ip,tier,first_seen,last_seen,active,seed)
VALUES(?,?,?,?,?,?)
ON CONFLICT(ip) DO UPDATE SET
  tier=excluded.tier,
  last_seen=excluded.last_seen,
  active=excluded.active,
  seed=excluded.seed
`, i.IP, i.Tier, i.FirstSeen.Format(time.RFC3339), i.LastSeen.Format(time.RFC3339), boolToInt(i.Active), i.Seed)
	return err
}

func (s *Store) ListIOCs(ctx context.Context, minTier string, since time.Time, activeOnly bool) ([]IOC, error) {
	q := `SELECT ip,tier,first_seen,last_seen,active,seed FROM iocs WHERE last_seen >= ?`
	args := []any{since.Format(time.RFC3339)}
	if activeOnly {
		q += ` AND active=1`
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IOC
	for rows.Next() {
		var i IOC
		var fs, ls string
		var active int
		if err := rows.Scan(&i.IP, &i.Tier, &fs, &ls, &active, &i.Seed); err != nil {
			return nil, err
		}
		i.FirstSeen, _ = time.Parse(time.RFC3339, fs)
		i.LastSeen, _ = time.Parse(time.RFC3339, ls)
		i.Active = active == 1
		if minTier != "" && tierRank(i.Tier) < tierRank(minTier) {
			continue
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) ActiveIPs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ip FROM iocs WHERE active=1 ORDER BY ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

func (s *Store) RecordWebhook(ctx context.Context, ip, tier string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO webhook_events(ip,tier,sent_at) VALUES(?,?,?)`, ip, tier, at.Format(time.RFC3339))
	return err
}

func (s *Store) LastWebhookAt(ctx context.Context, ip string) (time.Time, bool, error) {
	var sent string
	err := s.db.QueryRowContext(ctx, `SELECT sent_at FROM webhook_events WHERE ip=? ORDER BY id DESC LIMIT 1`, ip).Scan(&sent)
	if err == sql.ErrNoRows {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	t, err := time.Parse(time.RFC3339, sent)
	return t, err == nil, err
}

func (s *Store) Expire(ctx context.Context, ttl time.Duration) error {
	cutoff := time.Now().Add(-ttl).Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `UPDATE iocs SET active=0 WHERE last_seen < ?`, cutoff)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func tierRank(t string) int {
	switch t {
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
