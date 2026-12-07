// Package confidence derives explainable certainty scores from evidence.
//
// Two numbers are produced:
//
//   - Request confidence: how sure one request is malicious, from that
//     request's independent signal count, weight sum and decisive signals.
//   - Actor confidence: accumulated certainty for the actor, combining tier,
//     evidence breadth, best single-request depth, persistence, decisive
//     signals, an IP-floor penalty and staleness decay.
//
// The model is heuristic, not a calibrated probability; Method names it so
// consumers can tell. Factors sum to the final value (with a "clamp" factor
// when saturation applies), which makes every score explainable.
package confidence

import (
	"math"
	"strings"
	"time"
)

// Method identifies the heuristic version exposed in API/OCSF payloads.
const Method = "heuristic_v1"

// Input is the accumulated evidence for one actor (IoC row).
type Input struct {
	Tier           string
	SignalCounts   map[string]int
	MaxScore       int
	MaxIndependent int
	EventCount     int
	OwnTier        int // highest tier reached from this actor's own signals
	LastSeen       time.Time
	Now            time.Time
}

// Result is an explainable actor confidence score.
type Result struct {
	Value   int
	Band    string
	Factors map[string]int
}

// Evidence is the raw evidence summary exposed alongside confidence.
type Evidence struct {
	EventCount            int   `json:"event_count"`
	MaxScore              int   `json:"max_score"`
	MaxIndependent        int   `json:"max_independent"`
	DistinctSignalClasses int   `json:"distinct_signal_classes"`
	IPFloorOnly           bool  `json:"ip_floor_only"`
	LastEventAgeSeconds   int64 `json:"last_event_age_s"`
}

// Band maps a numeric confidence to a coarse band used by OCSF/SIEM rules.
func Band(value int) string {
	switch {
	case value < 35:
		return "low"
	case value < 70:
		return "medium"
	default:
		return "high"
	}
}

// TierRank returns 0 for T0 … 4 for T4 (0 for unknown).
func TierRank(tier string) int {
	switch tier {
	case "T4":
		return 4
	case "T3":
		return 3
	case "T2":
		return 2
	case "T1":
		return 1
	default:
		return 0
	}
}

func tierBase(tier string) int {
	switch tier {
	case "T4":
		return 50
	case "T3":
		return 40
	case "T2":
		return 25
	case "T1":
		return 15
	default:
		return 0
	}
}

// Distinct returns the number of signal classes with a positive count.
func Distinct(counts map[string]int) int {
	n := 0
	for _, count := range counts {
		if count > 0 {
			n++
		}
	}
	return n
}

// BuildEvidence summarizes the stored evidence for display and tests.
func BuildEvidence(tier string, counts map[string]int, maxScore, maxIndependent,
	eventCount, ownTier int, lastSeen, now time.Time) Evidence {
	age := int64(0)
	if !lastSeen.IsZero() && !now.IsZero() {
		if seconds := int64(now.Sub(lastSeen).Seconds()); seconds > 0 {
			age = seconds
		}
	}
	return Evidence{
		EventCount:            eventCount,
		MaxScore:              maxScore,
		MaxIndependent:        maxIndependent,
		DistinctSignalClasses: Distinct(counts),
		// Matches Actor's penalty rule: without observed events there is no
		// provenance, so the flag stays false (unknown, not floor-only).
		IPFloorOnly:         eventCount > 0 && TierRank(tier) > ownTier,
		LastEventAgeSeconds: age,
	}
}

// Actor computes accumulated confidence for an actor.
func Actor(in Input) Result {
	factors := map[string]int{}

	base := tierBase(in.Tier)
	factors["tier_base"] = base

	distinct := Distinct(in.SignalCounts)
	breadth := 0
	if distinct > 1 {
		breadth = 4 * (distinct - 1)
		if breadth > 20 {
			breadth = 20
		}
	}
	factors["breadth"] = breadth

	depth := 2 * in.MaxScore
	if depth > 24 {
		depth = 24
	}
	factors["max_score"] = depth

	persistence := 0
	if in.EventCount > 0 {
		persistence = int(3 * math.Log2(float64(1+in.EventCount)))
		if persistence > 18 {
			persistence = 18
		}
	}
	factors["persistence"] = persistence

	decisive := 0
	if in.SignalCounts["exploit_attempt"] > 0 {
		decisive += 15
	}
	if in.SignalCounts["pivot_attempt"] > 0 {
		decisive += 20
	}
	if decisive > 20 {
		decisive = 20
	}
	factors["decisive"] = decisive

	repetition := 0
	if in.SignalCounts["canary"] > 10 {
		repetition += 5
	}
	factors["repetition"] = repetition

	penalty := 0
	// The floor penalty needs provenance: an actor whose tier outruns its own
	// signals is suspicious only when we actually observed events. Rows that
	// predate the evidence columns (EventCount == 0) have unknown provenance,
	// so they are left unpenalized rather than downgraded on a guess; they
	// still miss the persistence/decisive bonuses until new events refresh
	// them.
	if in.EventCount > 0 && TierRank(in.Tier) > in.OwnTier {
		// The tier was inherited from the shared IP floor (e.g. a NAT peer or
		// an earlier scan from the same address), not earned by this actor.
		penalty -= 25
	}
	if !in.LastSeen.IsZero() && !in.Now.IsZero() {
		hours := in.Now.Sub(in.LastSeen).Hours()
		if hours > 0 {
			idle := int(math.Min(20, hours))
			penalty -= idle
		}
	}
	factors["penalty"] = penalty

	sum := base + breadth + depth + persistence + decisive + repetition + penalty
	value := sum
	if value < 0 {
		value = 0
	}
	if value > 99 {
		value = 99
	}
	if value != sum {
		factors["clamp"] = value - sum
	}
	return Result{Value: value, Band: Band(value), Factors: factors}
}

// Request estimates confidence for a single request from its own evidence.
func Request(score, independent int, signals string) int {
	if score <= 0 && independent <= 0 {
		return 0
	}
	value := 0
	if independent > 0 {
		breadth := 5 * independent
		if breadth > 25 {
			breadth = 25
		}
		value += breadth
	}
	if depth := score - independent; depth > 0 {
		value += 2 * depth
		if value > 99 {
			value = 99
		}
	}
	list := "," + signals + ","
	if strings.Contains(list, ",exploit_attempt,") {
		value += 30
	}
	if strings.Contains(list, ",pivot_attempt,") {
		value += 35
	}
	if strings.Contains(list, ",trap_probe,") {
		value += 15
	}
	if value > 99 {
		value = 99
	}
	if value < 0 {
		value = 0
	}
	return value
}
