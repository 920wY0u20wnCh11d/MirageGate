package hunt

import (
	"fmt"
	"testing"
	"time"
)

func TestCorrelationRulesAndWindowBoundaries(t *testing.T) {
	tests := []struct {
		rule  string
		count int
		obs   func(int) Observation
	}{
		{"repeated_probe", 2, func(int) Observation { return Observation{Probe: true, Tooling: true} }},
		{"sensitive_write_burst", 4, func(i int) Observation {
			return Observation{Sensitive: i < 2, SensitiveWrite: i < 2, Tooling: true}
		}},
		{"multi_host_probe", 12, func(i int) Observation { return Observation{Sensitive: i < 3} }},
	}
	start := time.Unix(1800, 0)
	for _, tt := range tests {
		t.Run(tt.rule, func(t *testing.T) {
			var tracker Tracker
			for i := 0; i < tt.count+1; i++ {
				id := fmt.Sprint(i)
				host := fmt.Sprintf("host-%d.example.test", i%4)
				alerts := tracker.Observe(start, "192.0.2.1", host, "GET", id, tt.obs(i))
				if i == tt.count-1 {
					if len(alerts) != 1 || alerts[0].Rule != tt.rule || alerts[0].Requests != tt.count {
						t.Fatalf("expected one %s alert, got %#v", tt.rule, alerts)
					}
				} else if len(alerts) != 0 {
					t.Fatalf("unexpected alert at request %d: %#v", i+1, alerts)
				}
				if duplicate := tracker.Observe(start, "192.0.2.1", host, "GET", id, tt.obs(i)); len(duplicate) != 0 {
					t.Fatalf("duplicate counted: %#v", duplicate)
				}
			}
			if alerts := tracker.Observe(start.Add(10*time.Minute), "192.0.2.1", "host-1.example.test", "GET", "next", tt.obs(0)); len(alerts) != 0 {
				t.Fatalf("previous evidence carried into the next bucket: %#v", alerts)
			}
		})
	}
}

func TestSharedRouteRequiresMethodDiversityAndSiblingRequests(t *testing.T) {
	var tracker Tracker
	at := time.Unix(1800, 0)
	for index, tc := range []struct {
		host   string
		method string
		family int
	}{
		{"example.test", "POST", 1}, {"another.test", "PATCH", 1}, {"example.test", "DELETE", 2},
		{"example.test", "GET", 1}, {"example.test", "PUT", 1}, {"example.test", "DELETE", 1},
	} {
		ip := fmt.Sprintf("192.0.2.%d", index+1)
		for step := 0; step < 4; step++ {
			route, family, method := step+index*100, tc.family, "GET"
			if step == 0 {
				route, family, method = 0, 1, tc.method
			}
			alerts := tracker.Observe(at, ip, tc.host, method, fmt.Sprintf("%d-%d", index, step), Observation{
				APIRoute: fmt.Sprintf("%032x", route), APIFamily: fmt.Sprintf("%032x", family),
			})
			if index == 5 && step == 3 {
				if len(alerts) != 1 || alerts[0].Rule != "shared_api_method_mix" || len(alerts[0].SourceIPs) != 4 {
					t.Fatalf("cohort finding missing: %#v", alerts)
				}
			} else if len(alerts) != 0 {
				t.Fatalf("unrelated evidence formed a cohort: %#v", alerts)
			}
		}
	}
}

func TestGuardReviewPriority(t *testing.T) {
	var tracker Tracker
	for i, tc := range []struct {
		level int
		rule  string
		want  string
	}{
		{4, "untrusted", ""},
		{4, "metadata_probe", ""},
		{3, "metadata_probe", "T3"},
		{3, "metadata_probe", ""},
		{4, "metadata_cross_host", "T4"},
		{3, "metadata_probe", ""},
	} {
		got := tracker.Observe(time.Unix(1900, 0), "192.0.2.1", "test.invalid", "GET", fmt.Sprint(i),
			Observation{ReviewTier: tc.level, ReviewRule: tc.rule})
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("unexpected alert at %d: %#v", i, got)
			}
		} else if len(got) != 1 || got[0].ReviewTier != tc.want || got[0].Rule != tc.rule {
			t.Fatalf("wrong review priority at %d: %#v", i, got)
		}
	}
}
