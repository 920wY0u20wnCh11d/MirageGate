package consumer

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"miragegate/ioc-engine/internal/hunt"
	"miragegate/ioc-engine/internal/ocsf"
	"miragegate/ioc-engine/internal/store"
)

func TestHostGuardFindingsStayOutOfTierState(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	path := filepath.Join(dir, "findings.ndjson")
	writer, err := ocsf.New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	service := &Service{Store: st, Writer: writer, Hunt: &hunt.Tracker{}}
	const source = "192.0.2.20"
	for i := 0; i < 2; i++ {
		event := Event{Kind: hunt.HostGuardRejection, Host: "unlisted.example.test", IP: source,
			TS: 1800, RequestID: fmt.Sprint(i), Hunt: &hunt.Observation{Probe: true, Sensitive: true},
			Tier: "T4", URI: "/this-field-must-not-be-copied"}
		if err := service.Handle(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := st.GetIOC(ctx, source); err != nil || ok {
		t.Fatalf("guard event entered the IOC table: %v, %v", ok, err)
	}
	if guard, alerts := service.HuntMetrics(); guard != 2 || alerts != 1 {
		t.Fatalf("unexpected metrics: %d guard events, %d alerts", guard, alerts)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		ClassID  int `json:"class_uid"`
		Unmapped struct {
			Kind string     `json:"event_kind"`
			Hunt hunt.Alert `json:"hunt"`
		} `json:"unmapped"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.ClassID != 2004 || record.Unmapped.Kind != "hunt_alert" || record.Unmapped.Hunt.Rule != "repeated_probe" {
		t.Fatalf("unexpected finding: %s", data)
	}
}

func TestGuardReviewDoesNotEnforce(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	path := filepath.Join(dir, "out.ndjson")
	writer, err := ocsf.New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	service := &Service{Store: st, Writer: writer, Hunt: &hunt.Tracker{}, Targets: []string{"https://example.invalid"}}
	event := Event{IP: "192.0.2.1", Host: "other.invalid", RequestID: "guard", TS: 1800,
		Kind: hunt.HostGuardRejection, Hunt: &hunt.Observation{ReviewTier: 4, ReviewRule: "metadata_cross_host"}}
	if err := service.Handle(ctx, event); err != nil {
		t.Fatal(err)
	}
	stats, err := st.Stats(ctx)
	if err != nil || stats.EventCount != 0 || stats.WebhookStatus["pending"] != 0 {
		t.Fatalf("guard review changed tier state: %+v, %v", stats, err)
	}
	if _, ok, err := st.GetIOC(ctx, event.IP); err != nil || ok {
		t.Fatalf("unexpected IOC: %v %v", ok, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var finding struct {
		Severity string `json:"severity"`
		Unmapped struct {
			Tier string     `json:"tier"`
			Hunt hunt.Alert `json:"hunt"`
		} `json:"unmapped"`
	}
	if err := json.Unmarshal(data, &finding); err != nil || finding.Severity != "High" ||
		finding.Unmapped.Tier != "" || finding.Unmapped.Hunt.ReviewTier != "T4" {
		t.Fatalf("bad review: %s %v", data, err)
	}
}
