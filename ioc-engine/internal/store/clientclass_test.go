package store

import (
	"context"
	"path/filepath"
	"testing"

	"miragegate/ioc-engine/internal/clientclass"
)

func TestClientClassRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	want := IOC{
		IP:              "203.0.113.9",
		Tier:            "T2",
		ClientClass:     clientclass.ClassAgent,
		ClassConfidence: 67,
		ClassFactors:    map[string]int{"revisit": 24, "think": 30, "write": 20, "archive": -7},
		ClassMethod:     clientclass.Method,
	}
	if err := st.UpsertIOC(ctx, want); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	got, ok, err := st.GetIOC(ctx, want.IP)
	if err != nil || !ok {
		t.Fatalf("get ioc: ok=%v err=%v", ok, err)
	}
	if got.ClientClass != want.ClientClass || got.ClassConfidence != want.ClassConfidence ||
		got.ClassMethod != want.ClassMethod {
		t.Fatalf("class fields = (%q,%d,%q), want (%q,%d,%q)",
			got.ClientClass, got.ClassConfidence, got.ClassMethod,
			want.ClientClass, want.ClassConfidence, want.ClassMethod)
	}
	if len(got.ClassFactors) != len(want.ClassFactors) {
		t.Fatalf("class factors = %v, want %v", got.ClassFactors, want.ClassFactors)
	}
	for name, value := range want.ClassFactors {
		if got.ClassFactors[name] != value {
			t.Fatalf("class factor %q = %d, want %d", name, got.ClassFactors[name], value)
		}
	}
}

// TestMigrationIsIdempotent guards the ALTER-based column additions: opening an
// already-migrated database must not fail, and the new columns must survive.
func TestMigrationIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iocs.db")
	first, err := Open(path)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	ctx := context.Background()
	if err := first.UpsertIOC(ctx, IOC{
		IP: "203.0.113.10", Tier: "T0", ClientClass: clientclass.ClassScanner,
		ClassConfidence: 0, ClassMethod: clientclass.Method,
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	first.Close()

	second, err := Open(path)
	if err != nil {
		t.Fatalf("reopen (migration must be idempotent): %v", err)
	}
	defer second.Close()
	got, ok, err := second.GetIOC(ctx, "203.0.113.10")
	if err != nil || !ok {
		t.Fatalf("get after reopen: ok=%v err=%v", ok, err)
	}
	if got.ClientClass != clientclass.ClassScanner {
		t.Fatalf("class after reopen = %q, want %q", got.ClientClass, clientclass.ClassScanner)
	}
}
