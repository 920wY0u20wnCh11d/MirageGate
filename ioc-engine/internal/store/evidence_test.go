package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestIOCEvidenceRoundTripAndEvents(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	tierSince := now.Add(-time.Minute)
	escalation := &Escalation{
		From:        "T1",
		To:          "T3",
		At:          now,
		RequestID:   "req-1",
		URI:         "/api/v2/debug/config",
		Method:      "OPTIONS",
		UA:          "curl/7.88.1",
		Signals:     []string{"canary", "cadence", "trap_probe"},
		Score:       7,
		Independent: 3,
		Turns:       12,
	}
	ioc := IOC{
		IP:             "203.0.113.7",
		Tier:           "T3",
		FirstSeen:      now.Add(-2 * time.Hour),
		LastSeen:       now,
		Active:         true,
		FirstTier:      "T1",
		TierSince:      &tierSince,
		SignalCounts:   map[string]int{"canary": 3, "cadence": 2, "tooling": 4},
		LastEscalation: escalation,
	}
	if err := s.UpsertIOC(ctx, ioc); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.GetIOC(ctx, ioc.IP)
	if err != nil || !ok {
		t.Fatalf("get: %v %v", ok, err)
	}
	if got.FirstTier != "T1" || got.TierSince == nil || !got.TierSince.Equal(tierSince) {
		t.Fatalf("tier metadata: %#v", got)
	}
	if got.SignalCounts["canary"] != 3 || got.SignalCounts["tooling"] != 4 {
		t.Fatalf("signal counts: %#v", got.SignalCounts)
	}
	if got.LastEscalation == nil || got.LastEscalation.From != "T1" || got.LastEscalation.To != "T3" {
		t.Fatalf("escalation: %#v", got.LastEscalation)
	}
	if len(got.LastEscalation.Signals) != 3 {
		t.Fatalf("escalation signals: %#v", got.LastEscalation.Signals)
	}

	id, err := s.AppendEvent(ctx, IOCEvent{
		IP:           ioc.IP,
		RequestID:    "req-1",
		Time:         now,
		Tier:         "T3",
		PreviousTier: "T1",
		Score:        7,
		Independent:  3,
		Turns:        12,
		Signals:      []string{"canary", "cadence", "trap_probe"},
		URI:          "/api/v2/debug/config",
		Method:       "OPTIONS",
		UA:           "curl/7.88.1",
		Status:       403,
	})
	if err != nil || id <= 0 {
		t.Fatalf("append: %d %v", id, err)
	}
	events, err := s.IOCEvents(ctx, ioc.IP, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("events: %#v %v", events, err)
	}
	if !events[0].Time.Equal(now) || len(events[0].Signals) != 3 || events[0].Turns != 12 {
		t.Fatalf("event: %#v", events[0])
	}
	count, err := s.CountIOCEvents(ctx, ioc.IP)
	if err != nil || count != 1 {
		t.Fatalf("count: %d %v", count, err)
	}
	if err := s.PruneEvents(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	events, err = s.IOCEvents(ctx, ioc.IP, 10)
	if err != nil || len(events) != 0 {
		t.Fatalf("prune: %#v %v", events, err)
	}
}

func TestMigrationAddsEvidenceColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE iocs(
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
)`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := db.Exec("INSERT INTO iocs(ip,tier,first_seen,last_seen,active,signals) VALUES(?,?,?,?,?,?)",
		"198.51.100.9", "T2", now.Unix(), now.Unix(), 0, "canary"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, ok, err := s.GetIOC(context.Background(), "198.51.100.9")
	if err != nil || !ok {
		t.Fatalf("get migrated: %v %v", ok, err)
	}
	if got.FirstTier != "T2" || got.TierSince == nil || !got.TierSince.Equal(now) {
		t.Fatalf("migrated metadata: %#v", got)
	}
}
