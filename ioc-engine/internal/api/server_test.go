package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miragegate/ioc-engine/internal/store"
)

func newTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.UpsertIOC(context.Background(), store.IOC{
		IP: "8.8.8.8", Tier: "T3", FirstSeen: now.Add(-2 * time.Hour), LastSeen: now,
		Active: true, Seed: "seed_01", Confidence: 75,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertIOC(context.Background(), store.IOC{
		IP: "9.9.9.9", Tier: "T1", FirstSeen: now.Add(-2 * time.Hour), LastSeen: now, Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	return &Server{Store: st, Token: "token", Version: "test", MaxEDL: 100, IOCTTL: 24 * time.Hour}, st
}

func do(srv http.Handler, method, target, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

func TestHealthIsPublic(t *testing.T) {
	s, _ := newTestServer(t)
	rr := do(s.Routes(), http.MethodGet, "/healthz", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("health status: %d %s", rr.Code, rr.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body["ok"] != true {
		t.Fatalf("unexpected health body: %s", rr.Body.String())
	}
}

func TestAuthRequired(t *testing.T) {
	s, _ := newTestServer(t)
	for _, target := range []string{"/api/v1/iocs", "/api/v1/feeds/edl.txt"} {
		if rr := do(s.Routes(), http.MethodGet, target, ""); rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", target, rr.Code)
		}
		if rr := do(s.Routes(), http.MethodGet, target, "wrong"); rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", target, rr.Code)
		}
	}
}

func TestEDL(t *testing.T) {
	s, _ := newTestServer(t)
	rr := do(s.Routes(), http.MethodGet, "/api/v1/feeds/edl.txt", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("edl status: %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "8.8.8.8") {
		t.Fatalf("EDL missing active IP: %q", body)
	}
	if strings.Contains(body, "9.9.9.9") {
		t.Fatalf("EDL leaked inactive IP: %q", body)
	}
}

func TestSTIX(t *testing.T) {
	s, _ := newTestServer(t)
	rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?format=stix", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("stix status: %d %s", rr.Code, rr.Body.String())
	}
	var bundle map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle["type"] != "bundle" {
		t.Fatalf("not a bundle: %v", bundle["type"])
	}
	if id, _ := bundle["id"].(string); !strings.HasPrefix(id, "bundle--") {
		t.Fatalf("bad bundle id: %v", bundle["id"])
	}
	objects := bundle["objects"].([]any)
	if len(objects) != 2 {
		t.Fatalf("expected 2 indicators, got %d", len(objects))
	}
	ind := objects[0].(map[string]any)
	if ind["type"] != "indicator" || ind["spec_version"] != "2.1" {
		t.Fatalf("bad indicator: %#v", ind)
	}
	if id, _ := ind["id"].(string); !strings.HasPrefix(id, "indicator--") {
		t.Fatalf("bad indicator id: %v", ind["id"])
	}
	if pattern, _ := ind["pattern"].(string); !strings.HasPrefix(pattern, "[ipv4-addr:value = '") {
		t.Fatalf("bad pattern: %v", ind["pattern"])
	}
	for _, field := range []string{"created", "modified", "valid_from", "valid_until"} {
		ts, _ := ind[field].(string)
		if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", ts); err != nil {
			t.Fatalf("%s must carry STIX millisecond precision: %q (%v)", field, ts, err)
		}
	}
	// Indicator identity must be stable across fetches for downstream dedup.
	rr2 := do(s.Routes(), http.MethodGet, "/api/v1/iocs?format=stix", "token")
	var bundle2 map[string]any
	if err := json.Unmarshal(rr2.Body.Bytes(), &bundle2); err != nil {
		t.Fatal(err)
	}
	ind2 := bundle2["objects"].([]any)[0].(map[string]any)
	if ind2["id"] != ind["id"] {
		t.Fatalf("indicator id changed across fetches: %v vs %v", ind["id"], ind2["id"])
	}
}

func TestSTIXIPv6AndExpiredExclusion(t *testing.T) {
	s, st := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := st.UpsertIOC(ctx, store.IOC{
		IP: "2001:db8::1", Tier: "T3", FirstSeen: now.Add(-time.Hour), LastSeen: now, Active: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertIOC(ctx, store.IOC{
		IP: "192.0.2.99", Tier: "T4", FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-48 * time.Hour), Active: false,
	}); err != nil {
		t.Fatal(err)
	}
	rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?format=stix&since=2000-01-01T00:00:00Z", "token")
	var bundle map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	objects := bundle["objects"].([]any)
	var sawV6, sawExpired bool
	for _, obj := range objects {
		ind := obj.(map[string]any)
		pattern, _ := ind["pattern"].(string)
		if strings.Contains(pattern, "2001:db8::1") {
			sawV6 = true
			if !strings.HasPrefix(pattern, "[ipv6-addr:value = '") {
				t.Fatalf("IPv6 IOC must use ipv6-addr pattern: %s", pattern)
			}
		}
		if strings.Contains(pattern, "192.0.2.99") {
			sawExpired = true
		}
	}
	if !sawV6 {
		t.Fatal("IPv6 indicator missing from bundle")
	}
	if sawExpired {
		t.Fatal("expired IOC must not be re-animated into the STIX feed")
	}
}

func TestTierFilterAndValidation(t *testing.T) {
	s, _ := newTestServer(t)
	rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?min_tier=T3", "token")
	var body struct {
		Count int         `json:"count"`
		IOCs  []store.IOC `json:"iocs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || body.IOCs[0].IP != "8.8.8.8" {
		t.Fatalf("unexpected filtered result: %#v", body)
	}
	if rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?min_tier=T9", "token"); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad tier, got %d", rr.Code)
	}
	if rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?since=nope", "token"); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad since, got %d", rr.Code)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	s, _ := newTestServer(t)
	if rr := do(s.Routes(), http.MethodPost, "/api/v1/iocs", "token"); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}
}

func TestIOCConfidenceFields(t *testing.T) {
	s, st := newTestServer(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.UpsertIOC(context.Background(), store.IOC{
		IP: "198.51.100.9", Tier: "T4", FirstSeen: now.Add(-time.Hour), LastSeen: now,
		Active: true, Signals: "canary,exploit_attempt",
		SignalCounts: map[string]int{"canary": 12, "tooling": 40, "exploit_attempt": 1},
		EventCount:   50, MaxScore: 8, MaxIndependent: 3, OwnTier: 3,
		LastScore: 8, LastIndependent: 3,
	}); err != nil {
		t.Fatal(err)
	}
	rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?min_tier=T3", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Count int `json:"count"`
		IOCs  []struct {
			IP                string         `json:"ip"`
			Confidence        int            `json:"confidence"`
			ConfidenceBand    string         `json:"confidence_band"`
			ConfidenceMethod  string         `json:"confidence_method"`
			ConfidenceFactors map[string]int `json:"confidence_factors"`
			RequestConfidence int            `json:"request_confidence"`
			Evidence          *struct {
				EventCount            int  `json:"event_count"`
				MaxScore              int  `json:"max_score"`
				DistinctSignalClasses int  `json:"distinct_signal_classes"`
				IPFloorOnly           bool `json:"ip_floor_only"`
			} `json:"evidence"`
		} `json:"iocs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count < 1 {
		t.Fatalf("count: %d", body.Count)
	}
	var ioc *struct {
		IP                string         `json:"ip"`
		Confidence        int            `json:"confidence"`
		ConfidenceBand    string         `json:"confidence_band"`
		ConfidenceMethod  string         `json:"confidence_method"`
		ConfidenceFactors map[string]int `json:"confidence_factors"`
		RequestConfidence int            `json:"request_confidence"`
		Evidence          *struct {
			EventCount            int  `json:"event_count"`
			MaxScore              int  `json:"max_score"`
			DistinctSignalClasses int  `json:"distinct_signal_classes"`
			IPFloorOnly           bool `json:"ip_floor_only"`
		} `json:"evidence"`
	}
	for idx := range body.IOCs {
		if body.IOCs[idx].IP == "198.51.100.9" {
			ioc = &body.IOCs[idx]
		}
	}
	if ioc == nil {
		t.Fatalf("seed IP missing from response: %s", rr.Body.String())
	}
	if ioc.ConfidenceBand != "high" || ioc.ConfidenceMethod != "heuristic_v1" {
		t.Fatalf("confidence metadata: %#v", ioc)
	}
	if ioc.RequestConfidence <= 0 {
		t.Fatalf("request_confidence: %d", ioc.RequestConfidence)
	}
	if ioc.Evidence == nil || ioc.Evidence.EventCount != 50 || ioc.Evidence.MaxScore != 8 {
		t.Fatalf("evidence: %#v", ioc.Evidence)
	}
	if ioc.Evidence.DistinctSignalClasses != 3 {
		t.Fatalf("distinct classes: %#v", ioc.Evidence)
	}
	total := 0
	for _, v := range ioc.ConfidenceFactors {
		total += v
	}
	if total != ioc.Confidence {
		t.Fatalf("factors %v sum %d != confidence %d", ioc.ConfidenceFactors, total, ioc.Confidence)
	}
}

func TestDeleteIOCAndMetricsEndpoints(t *testing.T) {
	s, st := newTestServer(t)
	var cleanedIP, cleanedActor string
	s.SessionCleaner = func(_ context.Context, ip, actor string) error {
		cleanedIP = ip
		cleanedActor = actor
		return nil
	}
	s.StreamMetrics = func() (uint64, uint64) { return 42, 1 }

	// Unauthenticated requests must fail.
	if rr := do(s.Routes(), http.MethodGet, "/metrics", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("metrics without auth: got %d", rr.Code)
	}
	if rr := do(s.Routes(), http.MethodDelete, "/api/v1/iocs/8.8.8.8", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("delete without auth: got %d", rr.Code)
	}

	// Metrics returns Prometheus exposition format.
	rr := do(s.Routes(), http.MethodGet, "/metrics", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("metrics status: %d %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	for _, want := range []string{
		"miragegate_up 1",
		`miragegate_iocs_total{tier="T3"} 1`,
		`miragegate_iocs_by_class{client_class="unknown"}`,
		"miragegate_stream_events_processed_total 42",
		"miragegate_stream_events_errors_total 1",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q:\n%s", want, body)
		}
	}

	// DELETE /api/v1/iocs/{ip} removes IoC from SQLite and invokes SessionCleaner.
	del := do(s.Routes(), http.MethodDelete, "/api/v1/iocs/8.8.8.8", "token")
	if del.Code != http.StatusOK {
		t.Fatalf("delete status: %d %s", del.Code, del.Body.String())
	}
	if cleanedIP != "8.8.8.8" {
		t.Fatalf("expected SessionCleaner for 8.8.8.8, got ip=%q actor=%q", cleanedIP, cleanedActor)
	}
	if _, found, err := st.GetIOC(context.Background(), "8.8.8.8"); err != nil || found {
		t.Fatalf("expected 8.8.8.8 deleted from store, found=%v err=%v", found, err)
	}
	if rr := do(s.Routes(), http.MethodDelete, "/api/v1/iocs/not-an-ip", "token"); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IP delete, got %d", rr.Code)
	}
}

func TestListIOCsHostFilter(t *testing.T) {
	s, st := newTestServer(t)
	now := time.Now().UTC()
	for _, rec := range []store.IOC{
		{IP: "198.51.100.11", Tier: "T3", Active: true, Host: "alpha.example.com", FirstSeen: now, LastSeen: now},
		{IP: "198.51.100.12", Tier: "T3", Active: true, Host: "beta.example.com", FirstSeen: now, LastSeen: now},
	} {
		if err := st.UpsertIOC(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs?host=Alpha.Example.COM:8443", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("host filter status: %d %s", rr.Code, rr.Body.String())
	}
	var body struct {
		Count int         `json:"count"`
		IOCs  []store.IOC `json:"iocs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 1 || len(body.IOCs) != 1 || body.IOCs[0].IP != "198.51.100.11" || body.IOCs[0].Host != "alpha.example.com" {
		t.Fatalf("unexpected host-filtered result: %#v", body)
	}
}

func TestIOCNeverExpireAndCustomTTLWindow(t *testing.T) {
	s, st := newTestServer(t)
	old := time.Now().Add(-10 * 24 * time.Hour).UTC()
	if err := st.UpsertIOC(context.Background(), store.IOC{
		IP: "203.0.113.99", Tier: "T4", FirstSeen: old, LastSeen: old, Active: true, Seed: "seed_01",
	}); err != nil {
		t.Fatal(err)
	}

	// Default 24h window hides the 10-day-old IoC.
	rrDefault := do(s.Routes(), http.MethodGet, "/api/v1/iocs?active=true", "token")
	if strings.Contains(rrDefault.Body.String(), "203.0.113.99") {
		t.Fatalf("expected 24h window to exclude 10-day-old IoC: %s", rrDefault.Body.String())
	}

	// Raising IOCTTL to 15 days includes the 10-day-old IoC automatically (for waf_sync).
	s.IOCTTL = 15 * 24 * time.Hour
	rrLong := do(s.Routes(), http.MethodGet, "/api/v1/iocs?active=true", "token")
	if !strings.Contains(rrLong.Body.String(), "203.0.113.99") {
		t.Fatalf("expected 15d IOCTTL window to include 10-day-old IoC: %s", rrLong.Body.String())
	}

	// Never-expire mode includes ancient IoCs in JSON and STIX (without valid_until) until explicit DELETE.
	s.IOCTTL = 0
	s.IOCNeverExpire = true
	rrNever := do(s.Routes(), http.MethodGet, "/api/v1/iocs?active=true", "token")
	if !strings.Contains(rrNever.Body.String(), "203.0.113.99") {
		t.Fatalf("expected never-expire mode to return 10-day-old IoC: %s", rrNever.Body.String())
	}
	rrSTIX := do(s.Routes(), http.MethodGet, "/api/v1/iocs?active=true&format=stix", "token")
	if rrSTIX.Code != http.StatusOK || !strings.Contains(rrSTIX.Body.String(), "203.0.113.99") {
		t.Fatalf("expected never-expire STIX to include 10-day-old IoC: %d %s", rrSTIX.Code, rrSTIX.Body.String())
	}
	if strings.Contains(rrSTIX.Body.String(), `"valid_until"`) {
		t.Fatalf("expected never-expire STIX indicator to omit valid_until: %s", rrSTIX.Body.String())
	}

	// Explicit DELETE (make unban) still removes it immediately.
	del := do(s.Routes(), http.MethodDelete, "/api/v1/iocs/203.0.113.99", "token")
	if del.Code != http.StatusOK {
		t.Fatalf("delete status: %d %s", del.Code, del.Body.String())
	}
	rrAfter := do(s.Routes(), http.MethodGet, "/api/v1/iocs?active=true", "token")
	if strings.Contains(rrAfter.Body.String(), "203.0.113.99") {
		t.Fatalf("expected deleted IoC absent after explicit unban: %s", rrAfter.Body.String())
	}
}
