package ocsf

import (
	"bufio"
	"encoding/json"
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
	src := rec["src_endpoint"].(map[string]any)
	if src["ip"] != "1.2.3.4" {
		t.Fatalf("src_endpoint.ip: %v", src["ip"])
	}
	unmapped := rec["unmapped"].(map[string]any)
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
