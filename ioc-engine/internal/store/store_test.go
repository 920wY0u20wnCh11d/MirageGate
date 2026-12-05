package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreUpsertAndList(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now().UTC()
	err = s.UpsertIOC(context.Background(), IOC{
		IP: "1.2.3.4", Tier: "T3", FirstSeen: now, LastSeen: now, Active: true, Seed: "seed_01",
	})
	if err != nil {
		t.Fatal(err)
	}
	iocs, err := s.ListIOCs(context.Background(), "T2", now.Add(-time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(iocs) != 1 {
		t.Fatalf("expected 1 ioc got %d", len(iocs))
	}

	_ = s.UpsertIOC(context.Background(), IOC{
		IP: "2.3.4.5", Tier: "T1", FirstSeen: now, LastSeen: now, Active: false, Seed: "seed_02",
	})
	t3Only, err := s.ListIOCs(context.Background(), "T3", now.Add(-time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(t3Only) != 1 || t3Only[0].IP != "1.2.3.4" {
		t.Fatalf("expected tier filtering to keep only T3+, got: %#v", t3Only)
	}
}
