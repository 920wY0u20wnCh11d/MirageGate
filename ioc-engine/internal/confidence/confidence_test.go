package confidence

import (
	"testing"
	"time"
)

func sumFactors(factors map[string]int) int {
	total := 0
	for _, v := range factors {
		total += v
	}
	return total
}

func TestBandThresholds(t *testing.T) {
	cases := map[int]string{0: "low", 34: "low", 35: "medium", 69: "medium", 70: "high", 99: "high"}
	for value, want := range cases {
		if got := Band(value); got != want {
			t.Fatalf("Band(%d)=%q want %q", value, got, want)
		}
	}
}

func TestTierRank(t *testing.T) {
	cases := map[string]int{"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4, "": 0, "bogus": 0}
	for tier, want := range cases {
		if got := TierRank(tier); got != want {
			t.Fatalf("TierRank(%q)=%d want %d", tier, got, want)
		}
	}
}

// The reference record: a T4 actor with exploit history, 5 signal classes,
// score 8 and long persistence must land at the top of the scale.
func TestActorRichEvidenceSaturates(t *testing.T) {
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	result := Actor(Input{
		Tier: "T4",
		SignalCounts: map[string]int{
			"canary": 103, "tooling": 259, "path_depth": 94,
			"cadence": 108, "trap_probe": 1, "exploit_attempt": 1,
		},
		MaxScore: 8, MaxIndependent: 5, EventCount: 412, OwnTier: 4,
		LastSeen: now.Add(-5 * time.Minute), Now: now,
	})
	if result.Value != 99 || result.Band != "high" {
		t.Fatalf("rich evidence: value=%d band=%q want 99/high", result.Value, result.Band)
	}
	if got := sumFactors(result.Factors); got != result.Value {
		t.Fatalf("factors sum %d != value %d (%v)", got, result.Value, result.Factors)
	}
	if result.Factors["clamp"] != -25 {
		t.Fatalf("expected clamp factor -25, got %v", result.Factors)
	}
}

func TestActorWeakEvidenceIsLow(t *testing.T) {
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	result := Actor(Input{
		Tier: "T1", SignalCounts: map[string]int{"canary": 1},
		MaxScore: 1, MaxIndependent: 1, EventCount: 1, OwnTier: 1,
		LastSeen: now, Now: now,
	})
	if result.Value >= 35 || result.Band != "low" {
		t.Fatalf("weak evidence should stay low: %#v", result)
	}
	if got := sumFactors(result.Factors); got != result.Value {
		t.Fatalf("factors sum %d != value %d", got, result.Value)
	}
}

// A NAT peer inheriting the IP floor must not look like a confirmed attacker.
func TestActorIPFloorPenalty(t *testing.T) {
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	floored := Actor(Input{
		Tier: "T4", SignalCounts: map[string]int{"canary": 1},
		MaxScore: 2, MaxIndependent: 1, EventCount: 1, OwnTier: 1,
		LastSeen: now, Now: now,
	})
	earned := Actor(Input{
		Tier: "T4", SignalCounts: map[string]int{"canary": 1},
		MaxScore: 2, MaxIndependent: 1, EventCount: 1, OwnTier: 4,
		LastSeen: now, Now: now,
	})
	if floored.Factors["penalty"] != -25 {
		t.Fatalf("expected IP-floor penalty, got %#v", floored.Factors)
	}
	if floored.Value >= earned.Value {
		t.Fatalf("floor-only actor should score lower: %d vs %d", floored.Value, earned.Value)
	}
	if floored.Value > 60 {
		t.Fatalf("floor-only actor should stay capped low, got %d", floored.Value)
	}
}

// Legacy rows (no evidence columns) must not be downgraded on a guess: there
// is no provenance to prove the tier was inherited from the IP floor.
func TestActorLegacyRowWithoutProvenance(t *testing.T) {
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	result := Actor(Input{
		Tier: "T4", SignalCounts: map[string]int{"canary": 50, "tooling": 40, "exploit_attempt": 1},
		MaxScore: 0, MaxIndependent: 0, EventCount: 0, OwnTier: 0,
		LastSeen: now, Now: now,
	})
	if result.Factors["penalty"] != 0 {
		t.Fatalf("legacy row should not be penalized: %#v", result.Factors)
	}
	if result.Band != "high" {
		t.Fatalf("legacy T4 with rich signal counts should stay high: %#v", result)
	}
}

func TestActorStalenessDecay(t *testing.T) {
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	fresh := Actor(Input{
		Tier: "T3", SignalCounts: map[string]int{"canary": 50, "tooling": 40},
		MaxScore: 6, MaxIndependent: 3, EventCount: 120, OwnTier: 3,
		LastSeen: now, Now: now,
	})
	stale := Actor(Input{
		Tier: "T3", SignalCounts: map[string]int{"canary": 50, "tooling": 40},
		MaxScore: 6, MaxIndependent: 3, EventCount: 120, OwnTier: 3,
		LastSeen: now.Add(-10 * time.Hour), Now: now,
	})
	if stale.Factors["penalty"] != -10 {
		t.Fatalf("expected -10 staleness penalty, got %#v", stale.Factors)
	}
	if stale.Value != fresh.Value-10 {
		t.Fatalf("staleness should decay by 10: fresh=%d stale=%d", fresh.Value, stale.Value)
	}
}

func TestActorEmptyIsZero(t *testing.T) {
	result := Actor(Input{Tier: "T0"})
	if result.Value != 0 || result.Band != "low" {
		t.Fatalf("empty evidence: %#v", result)
	}
}

func TestRequestConfidence(t *testing.T) {
	cases := []struct {
		score, independent int
		signals            string
		want               int
	}{
		{0, 0, "", 0},
		{1, 1, "canary", 5}, // single weak signal
		{8, 5, "canary,path_depth,cadence,tooling,exploit_attempt", 61}, // 25+6+30
		{4, 1, "exploit_attempt", 41},                                   // 5+6+30
		{3, 1, "trap_probe", 24},                                        // 5+4+15
		{16, 8, "exploit_attempt,pivot_attempt", 99},                    // clamped
	}
	for _, tc := range cases {
		if got := Request(tc.score, tc.independent, tc.signals); got != tc.want {
			t.Fatalf("Request(%d,%d,%q)=%d want %d", tc.score, tc.independent, tc.signals, got, tc.want)
		}
	}
}

func TestBuildEvidence(t *testing.T) {
	now := time.Now().UTC()
	ev := BuildEvidence("T4", map[string]int{"canary": 2, "tooling": 1},
		8, 2, 12, 2, now.Add(-30*time.Minute), now)
	if ev.EventCount != 12 || ev.MaxScore != 8 || ev.MaxIndependent != 2 {
		t.Fatalf("evidence: %#v", ev)
	}
	if ev.DistinctSignalClasses != 2 || !ev.IPFloorOnly {
		t.Fatalf("evidence derivations: %#v", ev)
	}
	if ev.LastEventAgeSeconds != 1800 {
		t.Fatalf("age: %d", ev.LastEventAgeSeconds)
	}
	legacy := BuildEvidence("T4", map[string]int{"canary": 3}, 0, 0, 0, 0,
		now.Add(-time.Minute), now)
	if legacy.IPFloorOnly {
		t.Fatalf("legacy row without provenance must not claim ip_floor_only")
	}
}
