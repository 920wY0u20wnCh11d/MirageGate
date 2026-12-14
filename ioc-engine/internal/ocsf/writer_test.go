package ocsf

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readFindings(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("invalid ndjson: %v", err)
		}
		out = append(out, rec)
	}
	return out
}

func TestEmitOCSFFieldsAndDedupe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocsf.ndjson")
	wr, err := NewWithOptions(path, Options{Now: func() time.Time { return time.Unix(1700000000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := wr.Emit(Finding{
		IP: "1.2.3.4", Tier: "T3", PreviousTier: "T1",
		Host: "decoy.example.com",
		URI: "/api/v2/debug/config", Score: 7, Independent: 2,
		Turns: 12, RequestID: "req-1", Signals: "canary,trap_probe",
		SignalCounts: map[string]int{"canary": 3, "tooling": 5},
	})
	if err != nil || !ok {
		t.Fatalf("emit: %v %v", ok, err)
	}
	ok, err = wr.Emit(Finding{IP: "1.2.3.4", Tier: "T3", URI: "/api/v2/debug/config"})
	if err != nil || ok {
		t.Fatalf("expected dedupe: %v %v", ok, err)
	}
	wr.Close()

	records := readFindings(t, path)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	rec := records[0]
	if rec["class_uid"].(float64) != 2004 {
		t.Fatalf("class_uid: %v", rec["class_uid"])
	}
	if rec["type_uid"].(float64) != 200401 {
		t.Fatalf("type_uid: %v", rec["type_uid"])
	}
	if rec["severity_id"].(float64) != 3 {
		t.Fatalf("severity_id: %v", rec["severity_id"])
	}
	metadata := rec["metadata"].(map[string]any)
	if metadata["version"] != "1.10.0" {
		t.Fatalf("metadata.version: %v", metadata["version"])
	}
	info := rec["finding_info"].(map[string]any)
	if uid, _ := info["uid"].(string); len(uid) < 10 {
		t.Fatalf("finding_info.uid missing: %v", info["uid"])
	}
	if info["confidence_id"].(float64) != 3 {
		t.Fatalf("T3 confidence_id should be High(3): %v", info["confidence_id"])
	}
	observables := rec["observables"].([]any)
	obs0 := observables[0].(map[string]any)
	if obs0["type_id"].(float64) != 2 {
		t.Fatalf("IP observable type_id must be 2: %v", obs0)
	}
	obs1 := observables[1].(map[string]any)
	if obs1["type_id"].(float64) != 6 {
		t.Fatalf("URL observable type_id must be 6: %v", obs1)
	}
	if len(observables) < 3 {
		t.Fatalf("expected hostname observable, got %v", observables)
	}
	obs2 := observables[2].(map[string]any)
	if obs2["type_id"].(float64) != 1 || obs2["value"] != "decoy.example.com" {
		t.Fatalf("Hostname observable unexpected: %v", obs2)
	}
	src := rec["src_endpoint"].(map[string]any)
	if src["ip"] != "1.2.3.4" {
		t.Fatalf("src_endpoint.ip: %v", src["ip"])
	}
	unmapped := rec["unmapped"].(map[string]any)
	if unmapped["host"] != "decoy.example.com" {
		t.Fatalf("unmapped host: %#v", unmapped["host"])
	}
	if unmapped["previous_tier"] != "T1" || unmapped["request_id"] != "req-1" {
		t.Fatalf("unmapped evidence: %#v", unmapped)
	}
	if unmapped["turns"].(float64) != 12 || unmapped["independent"].(float64) != 2 {
		t.Fatalf("unmapped counters: %#v", unmapped)
	}
	if unmapped["signals"] != "canary,trap_probe" {
		t.Fatalf("unmapped signals: %#v", unmapped["signals"])
	}
	counts := unmapped["signal_counts"].(map[string]any)
	if counts["tooling"].(float64) != 5 || counts["canary"].(float64) != 3 {
		t.Fatalf("unmapped signal counts: %#v", counts)
	}
	if rec["time"].(float64) <= 0 {
		t.Fatalf("time missing")
	}
}

func TestSeverityMapping(t *testing.T) {
	cases := map[string]int{"T1": 1, "T2": 2, "T3": 3, "T4": 4}
	for tier, want := range cases {
		got, _ := severity(tier)
		if got != want {
			t.Fatalf("severity(%s) = %d want %d", tier, got, want)
		}
	}
}

func TestFindingUIDStableAndConfidencePerTier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocsf.ndjson")
	now := time.Unix(1700000000, 0)
	wr, err := NewWithOptions(path, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wr.Emit(Finding{IP: "1.2.3.4", Tier: "T1"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Minute) // past the 10-min in-process window
	if _, err := wr.Emit(Finding{IP: "1.2.3.4", Tier: "T1"}); err != nil {
		t.Fatal(err)
	}
	wr.Close()
	records := readFindings(t, path)
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
	uid0 := records[0]["finding_info"].(map[string]any)["uid"]
	uid1 := records[1]["finding_info"].(map[string]any)["uid"]
	if uid0 != uid1 {
		t.Fatalf("finding UID must be stable for the same IP/tier: %v vs %v", uid0, uid1)
	}
	if records[0]["finding_info"].(map[string]any)["confidence_id"].(float64) != 1 {
		t.Fatal("T1 confidence_id should be Low(1)")
	}
}

func TestClientClassIncludedInOCSFUnmapped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocsf.ndjson")
	wr, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = wr.Emit(Finding{
		IP: "203.0.113.7", Tier: "T3", URI: "/api/v2/debug/config",
		ClientClass:     "agent_like",
		ClassConfidence: 74,
		ClassFactors:    map[string]int{"revisit": 30, "think": 32, "write": 12},
		ClassMethod:     "heuristic_v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	wr.Close()
	records := readFindings(t, path)
	unmapped := records[0]["unmapped"].(map[string]any)
	if unmapped["client_class"] != "agent_like" {
		t.Fatalf("expected client_class=agent_like, got %#v", unmapped["client_class"])
	}
	if unmapped["class_confidence"].(float64) != 74 {
		t.Fatalf("expected class_confidence=74, got %#v", unmapped["class_confidence"])
	}
	if unmapped["class_method"] != "heuristic_v1" {
		t.Fatalf("expected class_method=heuristic_v1, got %#v", unmapped["class_method"])
	}
}

func TestSeenMapIsPruned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocsf.ndjson")
	now := time.Unix(1700000000, 0)
	wr, err := NewWithOptions(path, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i/65536)%256, (i/256)%256, i%256)
		if _, err := wr.Emit(Finding{IP: ip, Tier: "T2"}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(11 * time.Minute)
	if _, err := wr.Emit(Finding{IP: "203.0.113.1", Tier: "T2"}); err != nil {
		t.Fatal(err)
	}
	if len(wr.seen) > 4096 {
		t.Fatalf("expired dedup entries must be pruned, still %d", len(wr.seen))
	}
	wr.Close()
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ocsf.ndjson")
	wr, err := NewWithOptions(path, Options{MaxBytes: 400, MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		ip := "10.0.0." + string(rune('1'+i))
		if _, err := wr.Emit(Finding{IP: ip, Tier: "T4", URI: "/internal-staging/deploy-status"}); err != nil {
			t.Fatal(err)
		}
	}
	wr.Close()
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated file: %v", err)
	}
}

func TestConfidenceBandDrivesOCSFConfidenceID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocsf.ndjson")
	wr, err := NewWithOptions(path, Options{Now: func() time.Time { return time.Unix(1700000000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip    string
		tier  string
		band  string
		want  float64
		value int
	}{
		{"10.0.0.1", "T4", "low", 1, 20},
		{"10.0.0.2", "T2", "high", 3, 90},
		{"10.0.0.3", "T1", "medium", 2, 55},
	}
	for _, tc := range cases {
		if _, err := wr.Emit(Finding{
			IP: tc.ip, Tier: tc.tier, ConfidenceBand: tc.band,
			Confidence: tc.value, ConfidenceMethod: "heuristic_v1",
			RequestConfidence: 61,
			ConfidenceFactors: map[string]int{"tier_base": 50},
		}); err != nil {
			t.Fatal(err)
		}
	}
	wr.Close()
	records := readFindings(t, path)
	if len(records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(records))
	}
	for idx, rec := range records {
		info := rec["finding_info"].(map[string]any)
		if got := info["confidence_id"].(float64); got != cases[idx].want {
			t.Fatalf("%s band %q: confidence_id=%v want %v",
				cases[idx].tier, cases[idx].band, got, cases[idx].want)
		}
		unmapped := rec["unmapped"].(map[string]any)
		if unmapped["confidence"].(float64) != float64(cases[idx].value) {
			t.Fatalf("unmapped.confidence missing: %#v", unmapped)
		}
		if unmapped["confidence_band"] != cases[idx].band {
			t.Fatalf("unmapped.confidence_band: %#v", unmapped)
		}
		if unmapped["request_confidence"].(float64) != 61 {
			t.Fatalf("unmapped.request_confidence: %#v", unmapped)
		}
		if unmapped["confidence_method"] != "heuristic_v1" {
			t.Fatalf("unmapped.confidence_method: %#v", unmapped)
		}
	}
}
