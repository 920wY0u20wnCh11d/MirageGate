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
