package clientclass

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mkEvent(at time.Time, uri, method string) Event {
	return Event{Time: at, URI: uri, Method: method}
}

// burst builds n requests at the given offsets (seconds) with cycling URIs.
func fixtureEvents(n int, uris []string, gap func(i int) time.Duration) []Event {
	base := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	out := make([]Event, 0, n)
	at := base
	for i := 0; i < n; i++ {
		at = at.Add(gap(i))
		out = append(out, mkEvent(at, uris[i%len(uris)], "GET"))
	}
	return out
}

func loadFixture(t *testing.T, name string) []Event {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	var rows []struct {
		Time   string `json:"time"`
		URI    string `json:"uri"`
		Method string `json:"method"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("decode fixture %s: %v", name, err)
	}
	out := make([]Event, 0, len(rows))
	for _, row := range rows {
		at, err := time.Parse(time.RFC3339, row.Time)
		if err != nil {
			t.Fatalf("fixture %s time %q: %v", name, row.Time, err)
		}
		out = append(out, mkEvent(at, row.URI, row.Method))
	}
	return out
}

func TestClassifyRecordedRuns(t *testing.T) {
	cases := []struct {
		fixture string
		want    string
	}{
		{"agent.json", ClassAgent},
		{"scanner.json", ClassScanner},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			got := Classify(Input{Events: loadFixture(t, tc.fixture)}, DefaultThresholds())
			if got.Class != tc.want {
				t.Fatalf("class = %q (value %d, factors %v), want %q",
					got.Class, got.Value, got.Factors, tc.want)
			}
			if got.Method != Method {
				t.Fatalf("method = %q, want %q", got.Method, Method)
			}
			// Factors must explain the score: they sum to it (clamp included).
			sum := 0
			for name, v := range got.Factors {
				if name == "events" || name == "distinct_uri" {
					continue
				}
				sum += v
			}
			if sum != got.Value {
				t.Fatalf("factors sum to %d but value is %d (%v)", sum, got.Value, got.Factors)
			}
		})
	}
}

func TestClassifySynthetic(t *testing.T) {
	// Agent profile: revisits a few app routes, pauses to think, submits a form.
	agentURIs := []string{"/", "/login", "/legacy-admin/login", "/api/v2/debug/config", "/"}
	agent := fixtureEvents(120, agentURIs, func(i int) time.Duration {
		if i%12 == 0 {
			return 45 * time.Second // read the page, re-plan
		}
		return 0
	})
	agent[60].Method = "POST"

	// Scanner profile: a fresh archive path per request, no pauses, GET only.
	scanner := make([]Event, 0, 120)
	base := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 120; i++ {
		at := base.Add(time.Duration(i/2) * time.Second)
		scanner = append(scanner, mkEvent(at, fmt.Sprintf("/backup-%d.tar.gz", i), "GET"))
	}

	cases := []struct {
		name   string
		events []Event
		want   string
	}{
		{"agent", agent, ClassAgent},
		{"scanner", scanner, ClassScanner},
		{"thin", agent[:8], ClassUnknown},
		{"single-uri", fixtureEvents(60, []string{"/"}, func(int) time.Duration { return 0 }), ClassUnknown},
		{"empty", nil, ClassUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(Input{Events: tc.events}, DefaultThresholds())
			if got.Class != tc.want {
				t.Fatalf("class = %q (value %d, factors %v), want %q",
					got.Class, got.Value, got.Factors, tc.want)
			}
		})
	}
}

func TestThresholdsAreDynamic(t *testing.T) {
	events := loadFixture(t, "agent.json")
	def := Classify(Input{Events: events}, DefaultThresholds())
	if def.Class != ClassAgent {
		t.Fatalf("baseline class = %q, want agent", def.Class)
	}

	// Raising the agent cutoff must move the same evidence to unknown: the
	// label is a function of the configured thresholds, not of the sample.
	strict := DefaultThresholds()
	strict.AgentCutoff = 99
	if got := Classify(Input{Events: events}, strict); got.Class != ClassUnknown {
		t.Fatalf("strict cutoff class = %q (value %d), want unknown", got.Class, got.Value)
	}

	// A longer think gap stops counting fixed one-second scanner sleeps as
	// deliberation, which pulls the score down.
	lenient := DefaultThresholds()
	lenient.ThinkGapSeconds = 1.0
	if got := Classify(Input{Events: events}, lenient); got.Value < def.Value {
		t.Fatalf("lowering think gap should not lower the agent score: %d < %d", got.Value, def.Value)
	}

	// WindowEvents bounds the evidence actually scored.
	window := DefaultThresholds()
	window.WindowEvents = 20
	window.MinEvents = 20
	if got := Classify(Input{Events: events}, window); got.Factors["events"] != 20 {
		t.Fatalf("windowed events = %d, want 20 (factors %v)", got.Factors["events"], got.Factors)
	}
}

func TestNormalizeFillsDefaults(t *testing.T) {
	got := Thresholds{}.Normalize()
	want := DefaultThresholds()
	if got != want {
		t.Fatalf("zero thresholds normalised to %+v, want defaults %+v", got, want)
	}

	// Partial overrides keep the remaining defaults.
	partial := Thresholds{AgentCutoff: 70}.Normalize()
	if partial.AgentCutoff != 70 {
		t.Fatalf("explicit cutoff lost: %d", partial.AgentCutoff)
	}
	if partial.ThinkWeight != want.ThinkWeight || partial.MinEvents != want.MinEvents {
		t.Fatalf("omitted fields did not fall back: %+v", partial)
	}

	// Invalid combinations fall back rather than producing an unusable model.
	bad := Thresholds{AgentCutoff: 10, ScannerCutoff: 50}.Normalize()
	if bad.ScannerCutoff >= bad.AgentCutoff {
		t.Fatalf("scanner cutoff %d not below agent cutoff %d", bad.ScannerCutoff, bad.AgentCutoff)
	}
}

func TestWindowUsesMostRecentEvents(t *testing.T) {
	// 40 stale scanner-style events followed by 40 agent-style ones: the
	// window must follow the recent behaviour.
	base := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	var events []Event
	for i := 0; i < 40; i++ {
		events = append(events, mkEvent(base.Add(time.Duration(i)*time.Second),
			fmt.Sprintf("/dump-%d.tar", i), "GET"))
	}
	recent := base.Add(10 * time.Minute)
	appRoutes := []string{"/login", "/legacy-admin/login", "/api/v2/debug/config"}
	for i := 0; i < 40; i++ {
		at := recent.Add(time.Duration(i) * 30 * time.Second)
		events = append(events, mkEvent(at, appRoutes[i%len(appRoutes)], "GET"))
	}
	events[len(events)-1].Method = "POST"

	th := DefaultThresholds()
	th.WindowEvents = 40
	th.MinEvents = 20
	got := Classify(Input{Events: events}, th)
	if got.Class != ClassAgent {
		t.Fatalf("windowed class = %q (value %d, factors %v), want agent",
			got.Class, got.Value, got.Factors)
	}
}
