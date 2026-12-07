package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"miragegate/ioc-engine/internal/store"
)

func TestIOCDetailAndEvidence(t *testing.T) {
	s, st := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	tierSince := now.Add(-time.Minute)
	if err := st.UpsertIOC(ctx, store.IOC{
		IP:           "203.0.113.7",
		Tier:         "T3",
		FirstSeen:    now.Add(-2 * time.Hour),
		LastSeen:     now,
		Active:       true,
		FirstTier:    "T1",
		TierSince:    &tierSince,
		SignalCounts: map[string]int{"canary": 2, "tooling": 5},
		LastEscalation: &store.Escalation{
			From: "T1", To: "T3", At: now, RequestID: "req-1",
			URI: "/api/v2/debug/config", Signals: []string{"canary", "trap_probe"},
			Score: 7, Independent: 2, Turns: 12,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendEvent(ctx, store.IOCEvent{
		IP: "203.0.113.7", RequestID: "req-1", Time: now, Tier: "T3", PreviousTier: "T1",
		Score: 7, Independent: 2, Turns: 12, Signals: []string{"canary", "trap_probe"},
		URI: "/api/v2/debug/config", Method: "OPTIONS", Status: 403,
	}); err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{"/api/v1/iocs/203.0.113.7", "/api/v1/iocs/203.0.113.7/events"} {
		if rr := do(s.Routes(), http.MethodGet, target, ""); rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", target, rr.Code)
		}
	}

	rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs/203.0.113.7", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("detail status: %d %s", rr.Code, rr.Body.String())
	}
	var detail struct {
		IOC store.IOC `json:"ioc"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.IOC.FirstTier != "T1" || detail.IOC.SignalCounts["canary"] != 2 {
		t.Fatalf("detail ioc: %#v", detail.IOC)
	}
	if detail.IOC.LastEscalation == nil || detail.IOC.LastEscalation.To != "T3" {
		t.Fatalf("detail escalation: %#v", detail.IOC.LastEscalation)
	}

	rr = do(s.Routes(), http.MethodGet, "/api/v1/iocs/203.0.113.7/events?limit=1", "token")
	if rr.Code != http.StatusOK {
		t.Fatalf("events status: %d %s", rr.Code, rr.Body.String())
	}
	var events struct {
		IP     string           `json:"ip"`
		Count  int              `json:"count"`
		Events []store.IOCEvent `json:"events"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &events); err != nil {
		t.Fatal(err)
	}
	if events.IP != "203.0.113.7" || events.Count != 1 || len(events.Events) != 1 {
		t.Fatalf("events body: %#v", events)
	}
	if events.Events[0].Turns != 12 || len(events.Events[0].Signals) != 2 {
		t.Fatalf("event evidence: %#v", events.Events[0])
	}
}

func TestIOCDetailValidation(t *testing.T) {
	s, _ := newTestServer(t)
	if rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs/not-an-ip", "token"); rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid ip: %d", rr.Code)
	}
	if rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs/192.0.2.55", "token"); rr.Code != http.StatusNotFound {
		t.Fatalf("missing ioc: %d", rr.Code)
	}
	if rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs/203.0.113.7/events?limit=0", "token"); rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit: %d", rr.Code)
	}
	if rr := do(s.Routes(), http.MethodGet, "/api/v1/iocs/203.0.113.7/events?limit=501", "token"); rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit: %d", rr.Code)
	}
}
