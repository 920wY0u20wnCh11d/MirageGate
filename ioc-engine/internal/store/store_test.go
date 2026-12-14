package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUpsertPreservesFirstSeenAndFiltersTiers(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	first := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	s.UpsertIOC(ctx, IOC{IP: "1.2.3.4", Tier: "T1", FirstSeen: first, LastSeen: first, Active: false, Seed: "seed_01"})

	later := time.Now().UTC().Truncate(time.Second)
	s.UpsertIOC(ctx, IOC{IP: "1.2.3.4", Tier: "T3", FirstSeen: later, LastSeen: later, Active: true, Seed: "seed_01", Signals: "canary,cadence", Confidence: 75})

	got, ok, err := s.GetIOC(ctx, "1.2.3.4")
	if err != nil || !ok {
		t.Fatalf("get: %v %v", ok, err)
	}
	if !got.FirstSeen.Equal(first) {
		t.Fatalf("first_seen was overwritten: %v != %v", got.FirstSeen, first)
	}
	if got.Tier != "T3" || !got.Active || got.Confidence != 75 {
		t.Fatalf("unexpected updated ioc: %#v", got)
	}

	s.UpsertIOC(ctx, IOC{IP: "2.3.4.5", Tier: "T1", FirstSeen: later, LastSeen: later, Active: false})
	t3, err := s.ListIOCs(ctx, "T3", later.Add(-time.Minute), false, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(t3) != 1 || t3[0].IP != "1.2.3.4" {
		t.Fatalf("tier filter failed: %#v", t3)
	}
	active, err := s.ListIOCs(ctx, "", later.Add(-time.Minute), true, 100)
	if err != nil || len(active) != 1 || active[0].IP != "1.2.3.4" {
		t.Fatalf("active filter failed: %#v %v", active, err)
	}
}

func TestExpireDeletesStaleIOCs(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	stale := time.Now().Add(-48 * time.Hour).UTC()
	s.UpsertIOC(ctx, IOC{IP: "9.9.9.9", Tier: "T3", FirstSeen: stale, LastSeen: stale, Active: true})
	fresh := time.Now().UTC()
	s.UpsertIOC(ctx, IOC{IP: "8.8.8.8", Tier: "T1", FirstSeen: fresh, LastSeen: fresh, Active: false})
	if err := s.Expire(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetIOC(ctx, "9.9.9.9"); err != nil || ok {
		t.Fatalf("expected stale IOC row deleted, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.GetIOC(ctx, "8.8.8.8"); err != nil || !ok {
		t.Fatalf("fresh IOC must survive expiry: ok=%v err=%v", ok, err)
	}
	ips, err := s.ActiveIPs(ctx, 10)
	if err != nil || len(ips) != 0 {
		t.Fatalf("expected no active IPs, got %#v %v", ips, err)
	}
}

func TestExpireZeroTTLNeverDeletesIOCs(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	ancient := time.Now().Add(-30 * 24 * time.Hour).UTC()
	if err := s.UpsertIOC(ctx, IOC{IP: "203.0.113.55", Tier: "T4", FirstSeen: ancient, LastSeen: ancient, Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Expire(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetIOC(ctx, "203.0.113.55"); err != nil || !ok {
		t.Fatalf("expected IOC to survive ttl=0 never-expire, got ok=%v err=%v", ok, err)
	}
	listed, err := s.ListIOCs(ctx, "T3", time.Time{}, true, 100)
	if err != nil || len(listed) != 1 || listed[0].IP != "203.0.113.55" {
		t.Fatalf("expected zero-since ListIOCs to return ancient IOC, got %#v %v", listed, err)
	}
}

func TestExpirePrunesSentWebhooks(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.EnqueueWebhook(ctx, WebhookJob{
		IP: "1.2.3.4", Tier: "T3", Target: "https://example.com/hook",
		Payload: `{}`, NextAttempt: now.Add(-time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.ClaimDueWebhooks(ctx, now, 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %#v %v", jobs, err)
	}
	if err := s.MarkWebhookSent(ctx, jobs[0].ID); err != nil {
		t.Fatal(err)
	}
	// Age the sent row past the 7-day queue retention.
	if _, err := s.db.ExecContext(ctx, "UPDATE webhook_queue SET updated_at=?",
		now.Add(-8*24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := s.Expire(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	depth, err := s.QueueDepth(ctx)
	if err != nil || depth["sent"] != 0 {
		t.Fatalf("expected sent row pruned, got %#v %v", depth, err)
	}
}

func TestMarkFindingDedupWindow(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	now := time.Now().UTC()
	first, err := s.MarkFinding(ctx, "1.2.3.4|T3", time.Hour, now)
	if err != nil || !first {
		t.Fatalf("first finding: %v %v", first, err)
	}
	second, err := s.MarkFinding(ctx, "1.2.3.4|T3", time.Hour, now.Add(10*time.Minute))
	if err != nil || second {
		t.Fatalf("duplicate finding should be suppressed: %v %v", second, err)
	}
	third, err := s.MarkFinding(ctx, "1.2.3.4|T3", time.Hour, now.Add(2*time.Hour))
	if err != nil || !third {
		t.Fatalf("finding after window should emit: %v %v", third, err)
	}
}

func TestWebhookQueueLifecycle(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	now := time.Now().UTC()
	err := s.EnqueueWebhook(ctx, WebhookJob{
		IP: "1.2.3.4", Tier: "T3", PreviousTier: "T1", Target: "https://example.com/hook",
		Payload: `{"ip":"1.2.3.4"}`, NextAttempt: now.Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := s.ClaimDueWebhooks(ctx, now, 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim: %#v %v", jobs, err)
	}
	if jobs[0].Status != "sending" {
		t.Fatalf("expected sending status, got %q", jobs[0].Status)
	}
	if err := s.MarkWebhookRetry(ctx, jobs[0].ID, 1, now.Add(-time.Second), "boom"); err != nil {
		t.Fatal(err)
	}
	jobs, err = s.ClaimDueWebhooks(ctx, now, 10)
	if err != nil || len(jobs) != 1 || jobs[0].Attempts != 1 {
		t.Fatalf("reclaim retry: %#v %v", jobs, err)
	}
	if err := s.MarkWebhookDead(ctx, jobs[0].ID, 2, "still failing"); err != nil {
		t.Fatal(err)
	}
	depth, err := s.QueueDepth(ctx)
	if err != nil || depth["dead"] != 1 {
		t.Fatalf("unexpected queue depth: %#v %v", depth, err)
	}
}

func TestWebhookCooldownAndSent(t *testing.T) {
	s := openTemp(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if _, ok, _ := s.LastWebhookAt(ctx, "1.2.3.4", "T3"); ok {
		t.Fatal("expected no prior webhook")
	}
	if err := s.RecordWebhook(ctx, "1.2.3.4", "T3", now); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.LastWebhookAt(ctx, "1.2.3.4", "T3")
	if err != nil || !ok || !got.Equal(now) {
		t.Fatalf("cooldown lookup: %v %v %v", got, ok, err)
	}
}

func TestTierRank(t *testing.T) {
	if TierRank("T4") != 4 || TierRank("t1") != 1 || TierRank("T9") != -1 {
		t.Fatal("unexpected tier ranking")
	}
}
