package consumer

import (
	"bytes"
	"context"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miragegate/ioc-engine/internal/confidence"
	"miragegate/ioc-engine/internal/store"
)

func TestHandleAccumulatesEvidence(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 6, 14, 45, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	svc := &Service{
		Store:   st,
		Now:     func() time.Time { return now },
		Logger:  log.New(&logBuf, "", 0),
		Verbose: true,
	}

	if err := svc.Handle(context.Background(), Event{
		IP: "203.0.113.7", Host: "Alpha.Example.COM:8443", Tier: "T1", Score: 2, Independent: 2, OwnTier: 1,
		Signals: "tooling,canary", Turns: 1, URI: "/robots.txt",
		Method: "GET", UA: "curl/7.88.1", RequestID: "req-1", TS: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := svc.Handle(context.Background(), Event{
		IP: "203.0.113.7", Host: "beta.example.com.", Tier: "T3", Score: 7, Independent: 3, OwnTier: 3,
		Signals: "tooling,cadence,trap_probe", Turns: 12, URI: "/api/v2/debug/config",
		Method: "OPTIONS", UA: "curl/7.88.1", RequestID: "req-2", TS: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	got, ok, err := st.GetIOC(context.Background(), "203.0.113.7")
	if err != nil || !ok {
		t.Fatalf("get: %v %v", ok, err)
	}
	if got.Host != "beta.example.com" {
		t.Fatalf("expected normalized host beta.example.com, got %q", got.Host)
	}
	if got.FirstTier != "T1" || got.TierSince == nil {
		t.Fatalf("tier metadata: %#v", got)
	}
	if got.SignalCounts["tooling"] != 2 || got.SignalCounts["canary"] != 1 || got.SignalCounts["trap_probe"] != 1 {
		t.Fatalf("signal counts: %#v", got.SignalCounts)
	}
	if got.LastEscalation == nil || got.LastEscalation.From != "T1" || got.LastEscalation.To != "T3" {
		t.Fatalf("escalation: %#v", got.LastEscalation)
	}
	if got.LastEscalation.RequestID != "req-2" || got.LastEscalation.Turns != 12 || got.LastEscalation.Host != "beta.example.com" {
		t.Fatalf("escalation evidence: %#v", got.LastEscalation)
	}
	if got.EventCount != 2 || got.MaxScore != 7 || got.MaxIndependent != 3 {
		t.Fatalf("accumulated evidence: %#v", got)
	}
	if got.LastScore != 7 || got.LastIndependent != 3 {
		t.Fatalf("latest request evidence: %#v", got)
	}
	if got.Confidence <= 0 || got.Confidence > 99 {
		t.Fatalf("confidence out of range: %d", got.Confidence)
	}
	if confidence.TierRank(got.Tier) > got.OwnTier {
		t.Fatalf("own_tier %d should cover earned tier %q", got.OwnTier, got.Tier)
	}
	events, err := st.IOCEvents(context.Background(), "203.0.113.7", 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("events: %#v %v", events, err)
	}
	if events[0].RequestID != "req-2" || events[0].Turns != 12 || events[0].Host != "beta.example.com" {
		t.Fatalf("latest event: %#v", events[0])
	}
	if events[1].Host != "alpha.example.com" {
		t.Fatalf("first event host: %#v", events[1])
	}
	if !strings.Contains(logBuf.String(), "[verbose] event ip=203.0.113.7 host=beta.example.com") {
		t.Fatalf("expected verbose log with host, got: %s", logBuf.String())
	}
}
