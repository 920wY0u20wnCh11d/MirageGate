// Package hunt correlates bounded request observations into advisory findings.
package hunt

import (
	"encoding/hex"
	"slices"
	"sync"
	"time"
)

const (
	HostGuardRejection = "host_guard_rejection"
	windowSeconds      = int64(600)
	maxSources         = 2048
	maxAnchors         = 4096
	maxGroupSources    = 8
)

type Observation struct {
	ReviewTier     int    `json:"review_tier,omitempty"`
	ReviewRule     string `json:"review_rule,omitempty"`
	APIRoute       string `json:"api_route,omitempty"`
	APIFamily      string `json:"api_family,omitempty"`
	Sensitive      bool   `json:"sensitive,omitempty"`
	SensitiveWrite bool   `json:"sensitive_write,omitempty"`
	Probe          bool   `json:"probe,omitempty"`
	Canary         bool   `json:"canary,omitempty"`
	Tooling        bool   `json:"tooling,omitempty"`
}

type Alert struct {
	ReviewTier     string   `json:"review_tier,omitempty"`
	Rule           string   `json:"rule"`
	SourceIPs      []string `json:"source_ips"`
	Host           string   `json:"host,omitempty"`
	Time           int64    `json:"-"`
	WindowStart    int64    `json:"window_start"`
	Requests       int      `json:"requests,omitempty"`
	DistinctHosts  int      `json:"distinct_hosts,omitempty"`
	Probes         int      `json:"probes,omitempty"`
	Canaries       int      `json:"canaries,omitempty"`
	Sensitive      int      `json:"sensitive,omitempty"`
	Writes         int      `json:"sensitive_writes,omitempty"`
	Tooling        int      `json:"tooling,omitempty"`
	Methods        []string `json:"methods,omitempty"`
	CorrelationKey string   `json:"-"`
}

type source struct {
	reviewLevel                                            int
	requests, probes, canaries, sensitive, writes, tooling int
	hosts                                                  []string
	emitted                                                map[string]bool
	recent                                                 [64]string
	next                                                   int
	trailHost                                              string
	trail                                                  []step
}

type step struct {
	route  string
	family string
	method string
}

type member struct {
	ip     string
	method string
}

type window struct {
	sources map[string]*source
	anchors map[string][]member
}

// Tracker retains the current and preceding event-time windows. Correlation is
// intentionally advisory and starts with an empty window after a restart.
type Tracker struct {
	mu      sync.Mutex
	latest  int64
	windows map[int64]*window
}

// Observe expects the source IP, normalized host and request ID to have been
// validated by the stream consumer. The returned alerts never change edge tier.
func (t *Tracker) Observe(at time.Time, ip, host, method, requestID string, evidence Observation) []Alert {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ip == "" || requestID == "" || at.Unix() <= 0 {
		return nil
	}
	start := at.Unix() / windowSeconds * windowSeconds
	if start < t.latest-windowSeconds {
		return nil
	}
	if t.windows == nil {
		t.windows = make(map[int64]*window, 2)
	}
	if start > t.latest {
		t.latest = start
		for old := range t.windows {
			if old < start-windowSeconds {
				delete(t.windows, old)
			}
		}
	}
	w := t.windows[start]
	if w == nil {
		w = &window{sources: make(map[string]*source), anchors: make(map[string][]member)}
		t.windows[start] = w
	}
	s := w.sources[ip]
	if s == nil {
		if len(w.sources) >= maxSources {
			return nil
		}
		s = &source{}
		w.sources[ip] = s
	}
	if slices.Contains(s.recent[:], requestID) {
		return nil
	}
	s.recent[s.next] = requestID
	s.next = (s.next + 1) % len(s.recent)
	s.requests++
	if host != "" && len(s.hosts) < 32 && !slices.Contains(s.hosts, host) {
		s.hosts = append(s.hosts, host)
	}
	if evidence.Probe {
		s.probes++
	}
	if evidence.Canary {
		s.canaries++
	}
	if evidence.Sensitive {
		s.sensitive++
		if evidence.SensitiveWrite {
			s.writes++
		}
	}
	if evidence.Tooling {
		s.tooling++
	}
	base := Alert{Time: at.Unix(), WindowStart: start, SourceIPs: []string{ip}, Host: host,
		Requests: s.requests, DistinctHosts: len(s.hosts), Probes: s.probes, Canaries: s.canaries,
		Sensitive: s.sensitive, Writes: s.writes, Tooling: s.tooling}
	var alerts []Alert
	// Host Guard never creates an IOC. Only emit increases in review priority
	// for a validated rule, independent of the normal hunt counters.
	if level := reviewLevel(evidence.ReviewRule); level > s.reviewLevel && level == evidence.ReviewTier {
		s.reviewLevel = level
		a := base
		a.Rule = evidence.ReviewRule
		a.ReviewTier = map[int]string{3: "T3", 4: "T4"}[level]
		alerts = append(alerts, a)
	}
	for _, rule := range []struct {
		name  string
		match bool
	}{
		{"repeated_probe", s.probes >= 2 && (s.tooling > 0 || s.sensitive > 0 || s.canaries > 0)},
		{"sensitive_write_burst", s.writes >= 2 && s.requests >= 4 && s.tooling > 0},
		{"multi_host_probe", len(s.hosts) >= 4 && s.requests >= 12 && (s.sensitive >= 3 || s.canaries >= 3)},
	} {
		if !rule.match || s.emitted[rule.name] {
			continue
		}
		if s.emitted == nil {
			s.emitted = make(map[string]bool)
		}
		s.emitted[rule.name] = true
		alert := base
		alert.Rule = rule.name
		alerts = append(alerts, alert)
	}
	return append(alerts, w.matchAPIActivity(s, ip, method, evidence, base)...)
}

func reviewLevel(rule string) int {
	switch rule {
	case "coordinated_api_scan", "unsigned_auth_probe", "metadata_probe", "upload_script_sweep":
		return 3
	case "unsigned_auth_reuse", "metadata_cross_host", "upload_execution_attempt":
		return 4
	}
	return 0
}

func validRouteKey(value string) bool {
	if len(value) != 32 {
		return false
	}
	var decoded [16]byte
	_, err := hex.Decode(decoded[:], []byte(value))
	return err == nil
}

// Corroborate a shared API route with follow-up requests to distinct siblings
// from each source and a varied set of methods across the sources.
func (w *window) matchAPIActivity(s *source, ip, method string, evidence Observation, base Alert) []Alert {
	if s.trailHost != base.Host {
		s.trailHost, s.trail = base.Host, s.trail[:0]
	}
	if base.Host == "" || !validRouteKey(evidence.APIRoute) || !validRouteKey(evidence.APIFamily) {
		return nil
	}
	for _, existing := range s.trail {
		if existing.route == evidence.APIRoute {
			return nil
		}
	}
	if len(s.trail) == 8 {
		copy(s.trail, s.trail[1:])
		s.trail = s.trail[:7]
	}
	s.trail = append(s.trail, step{evidence.APIRoute, evidence.APIFamily, method})
	var alerts []Alert
	for index, anchor := range s.trail {
		siblings := 0
		for _, followup := range s.trail[index+1:] {
			if followup.family == anchor.family {
				siblings++
			}
		}
		if siblings < 3 {
			continue
		}
		key := base.Host + "|" + anchor.route
		group := w.anchors[key]
		if (group == nil && len(w.anchors) >= maxAnchors) || len(group) >= maxGroupSources ||
			slices.ContainsFunc(group, func(m member) bool { return m.ip == ip }) {
			continue
		}
		group = append(group, member{ip, anchor.method})
		w.anchors[key] = group
		if alert := groupAlert(base, anchor.route, group); alert != nil {
			alerts = append(alerts, *alert)
		}
	}
	return alerts
}

func groupAlert(base Alert, route string, group []member) *Alert {
	if len(group) < 4 {
		return nil
	}
	var methods, ips []string
	writes := 0
	for _, m := range group {
		ips = append(ips, m.ip)
		if !slices.Contains(methods, m.method) {
			methods = append(methods, m.method)
			switch m.method {
			case "POST", "PUT", "PATCH", "DELETE":
				writes++
			}
		}
	}
	if writes < 3 {
		return nil
	}
	slices.Sort(ips)
	slices.Sort(methods)
	return &Alert{Rule: "shared_api_method_mix", Host: base.Host, SourceIPs: ips, Methods: methods,
		Time: base.Time, WindowStart: base.WindowStart, CorrelationKey: route}
}
