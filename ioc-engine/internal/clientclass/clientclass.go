// Package clientclass labels an actor's client behaviour from the evidence
// ledger: a blind scanner enumerates a wordlist, while a model-driven agent
// alternates between reading, re-planning and acting.
//
// The model is deliberately heuristic and explainable, in the same spirit as
// internal/confidence: every factor is reported and the factors sum to the
// score (with a "clamp" factor when saturation applies). All knobs live in
// Thresholds so an operator can retune the model for a deployment without
// rebuilding it; zero values fall back to defaults, so a partial JSON override
// is valid.
//
// The classifier is attribution, not access control: a determined client can
// imitate either profile. It never uses User-Agent, which is trivially forged.
package clientclass

import (
	"math"
	"sort"
	"strings"
	"time"
)

// Method identifies the heuristic version exposed in API payloads.
const Method = "heuristic_v1"

// Client classes emitted by Classify.
const (
	ClassAgent   = "agent_like"
	ClassScanner = "scanner_like"
	ClassUnknown = "unknown"
)

// Event is the minimal per-request evidence the classifier needs.
type Event struct {
	Time   time.Time
	URI    string
	Method string
}

// Thresholds are the tunable knobs of the classifier. Every field is a JSON
// key so the whole set can be supplied as one env override
// (IOC_CLASS_THRESHOLDS), and any omitted field keeps its default.
type Thresholds struct {
	// MinEvents is the evidence floor: below it the class stays unknown.
	MinEvents int `json:"min_events"`
	// WindowEvents bounds how many recent requests are considered.
	WindowEvents int `json:"window_events"`
	// ThinkGapSeconds separates "read and think" pauses from burst gaps. It
	// must sit above fixed scanner sleeps (typically 1 s) to avoid counting
	// them as deliberation.
	ThinkGapSeconds float64 `json:"think_gap_seconds"`

	// RevisitBase/RevisitSpan/RevisitWeight score route revisits. Repeats are
	// agent-like: they come back to a known page after re-planning, while a
	// wordlist client moves on and rarely returns.
	RevisitBase   float64 `json:"revisit_base"`
	RevisitSpan   float64 `json:"revisit_span"`
	RevisitWeight int     `json:"revisit_weight"`

	// ThinkSpan/ThinkWeight score the share of pauses beyond ThinkGapSeconds.
	ThinkSpan   float64 `json:"think_span"`
	ThinkWeight int     `json:"think_weight"`

	// WriteSpan/WriteWeight score the share of write verbs. Blind scanners
	// enumerate with GET only; submitting a form is a decision.
	WriteSpan   float64 `json:"write_span"`
	WriteWeight int     `json:"write_weight"`

	// ArchiveSpan/ArchiveWeight penalise backup/archive hunting, the classic
	// scanner signature.
	ArchiveSpan   float64 `json:"archive_span"`
	ArchiveWeight int     `json:"archive_weight"`

	// AgentCutoff/ScannerCutoff are the decision boundaries on the 0-99 score.
	AgentCutoff   int `json:"agent_cutoff"`
	ScannerCutoff int `json:"scanner_cutoff"`
}

// DefaultThresholds returns the calibrated defaults. The values were derived by
// labelling two recorded runs of the same target: a mass scanner (904 events)
// and an autonomous penetration agent (246 events). They are starting points,
// not universal constants.
func DefaultThresholds() Thresholds {
	return Thresholds{
		MinEvents:       20,
		WindowEvents:    200,
		ThinkGapSeconds: 2,
		RevisitBase:     0.35,
		RevisitSpan:     0.35,
		RevisitWeight:   25,
		ThinkSpan:       0.05,
		ThinkWeight:     30,
		WriteSpan:       0.03,
		WriteWeight:     20,
		ArchiveSpan:     0.35,
		ArchiveWeight:   35,
		AgentCutoff:     55,
		ScannerCutoff:   20,
	}
}

// Normalize fills non-positive fields with defaults so a partial override is
// usable, and enforces the invariants the scoring math relies on. A zero means
// "not configured"; to neutralise a factor, widen its span or move the cutoff
// rather than zeroing its weight.
func (t Thresholds) Normalize() Thresholds {
	d := DefaultThresholds()
	if t.MinEvents <= 0 {
		t.MinEvents = d.MinEvents
	}
	if t.WindowEvents < t.MinEvents {
		t.WindowEvents = d.WindowEvents
	}
	if t.ThinkGapSeconds <= 0 {
		t.ThinkGapSeconds = d.ThinkGapSeconds
	}
	if t.RevisitBase <= 0 {
		t.RevisitBase = d.RevisitBase
	}
	if t.RevisitSpan <= 0 {
		t.RevisitSpan = d.RevisitSpan
	}
	if t.RevisitWeight <= 0 {
		t.RevisitWeight = d.RevisitWeight
	}
	if t.ThinkSpan <= 0 {
		t.ThinkSpan = d.ThinkSpan
	}
	if t.ThinkWeight <= 0 {
		t.ThinkWeight = d.ThinkWeight
	}
	if t.WriteSpan <= 0 {
		t.WriteSpan = d.WriteSpan
	}
	if t.WriteWeight <= 0 {
		t.WriteWeight = d.WriteWeight
	}
	if t.ArchiveSpan <= 0 {
		t.ArchiveSpan = d.ArchiveSpan
	}
	if t.ArchiveWeight <= 0 {
		t.ArchiveWeight = d.ArchiveWeight
	}
	if t.AgentCutoff <= 0 || t.AgentCutoff > 99 {
		t.AgentCutoff = d.AgentCutoff
	}
	if t.ScannerCutoff <= 0 {
		t.ScannerCutoff = d.ScannerCutoff
	}
	if t.ScannerCutoff >= t.AgentCutoff {
		// An inconsistent pair is more likely a bad override than intent.
		t.ScannerCutoff = t.AgentCutoff - 1
		if t.ScannerCutoff < 0 {
			t.AgentCutoff = d.AgentCutoff
			t.ScannerCutoff = d.ScannerCutoff
		}
	}
	return t
}

// Input is the evidence window for one actor, oldest first.
type Input struct {
	Events []Event
}

// Result is the explainable client-class label.
type Result struct {
	Class   string
	Value   int
	Factors map[string]int
	Method  string
}

var archiveExts = []string{
	".tar", ".tgz", ".gz", ".bz2", ".xz", ".zip", ".rar", ".7z", ".war",
	".jar", ".jks", ".keystore", ".sql", ".bak", ".old", ".orig", ".dump",
	".db", ".sqlite",
}

var archiveDirs = []string{"/.git", "/.svn", "/.hg", "/.env", "/.aws", "/.ssh"}

func archiveLike(uri string) bool {
	lower := strings.ToLower(uri)
	for _, ext := range archiveExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	for _, prefix := range archiveDirs {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func normalizeURI(uri string) string {
	if idx := strings.IndexByte(uri, '?'); idx >= 0 {
		uri = uri[:idx]
	}
	if uri == "" {
		return "/"
	}
	return uri
}

func isWrite(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// scaled maps v onto 0..weight over the span [base, base+span], clamping at
// both ends and rounding to the nearest integer.
func scaled(v, base, span float64, weight int) int {
	if span <= 0 || weight <= 0 {
		return 0
	}
	ratio := (v - base) / span
	if ratio <= 0 {
		return 0
	}
	if ratio >= 1 {
		return weight
	}
	return int(math.Round(ratio * float64(weight)))
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Classify labels one actor. The caller passes a chronological window; the
// function is pure so thresholds can be tuned per deployment and replayed
// against recorded evidence.
func Classify(in Input, th Thresholds) Result {
	th = th.Normalize()

	events := make([]Event, len(in.Events))
	copy(events, in.Events)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	if len(events) > th.WindowEvents {
		events = events[len(events)-th.WindowEvents:]
	}

	n := len(events)
	if n < th.MinEvents {
		return Result{Class: ClassUnknown, Value: 0,
			Factors: map[string]int{"events": n}, Method: Method}
	}

	seen := make(map[string]struct{}, n)
	unique := 0
	writes, archives := 0, 0
	for _, ev := range events {
		uri := normalizeURI(ev.URI)
		if _, ok := seen[uri]; !ok {
			seen[uri] = struct{}{}
			unique++
		}
		if isWrite(ev.Method) {
			writes++
		}
		if archiveLike(uri) {
			archives++
		}
	}

	// A single URI hammered repeatedly carries no behavioural signal.
	if unique < 2 {
		return Result{Class: ClassUnknown, Value: 0,
			Factors: map[string]int{"events": n, "distinct_uri": unique}, Method: Method}
	}

	gaps, think := 0, 0
	for i := 1; i < n; i++ {
		delta := events[i].Time.Sub(events[i-1].Time).Seconds()
		if delta < 0 {
			continue
		}
		gaps++
		if delta > th.ThinkGapSeconds {
			think++
		}
	}

	revisit := 1 - float64(unique)/float64(n)
	thinkShare := 0.0
	if gaps > 0 {
		thinkShare = float64(think) / float64(gaps)
	}
	writeShare := float64(writes) / float64(n)
	archiveShare := float64(archives) / float64(n)

	factors := map[string]int{
		"events":  n,
		"revisit": scaled(revisit, th.RevisitBase, th.RevisitSpan, th.RevisitWeight),
		"think":   scaled(thinkShare, 0, th.ThinkSpan, th.ThinkWeight),
		"write":   scaled(writeShare, 0, th.WriteSpan, th.WriteWeight),
		"archive": -scaled(archiveShare, 0, th.ArchiveSpan, th.ArchiveWeight),
	}

	sum := factors["revisit"] + factors["think"] + factors["write"] + factors["archive"]
	value := clamp(sum, 0, 99)
	if value != sum {
		factors["clamp"] = value - sum
	}

	class := ClassUnknown
	switch {
	case value >= th.AgentCutoff:
		class = ClassAgent
	case value <= th.ScannerCutoff:
		class = ClassScanner
	}
	return Result{Class: class, Value: value, Factors: factors, Method: Method}
}
