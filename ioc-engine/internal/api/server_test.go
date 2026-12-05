package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"miragegate/ioc-engine/internal/store"
)

func TestEDLAndSTIX(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "iocs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	_ = st.UpsertIOC(context.Background(), store.IOC{
		IP: "8.8.8.8", Tier: "T3", FirstSeen: now, LastSeen: now, Active: true, Seed: "seed_01",
	})
	srv := (&Server{Store: st, Token: "token"}).Routes()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/feeds/edl.txt", nil)
	req.Header.Set("Authorization", "Bearer token")
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "8.8.8.8") {
		t.Fatalf("unexpected edl response: %d %s", rr.Code, rr.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/iocs?format=stix", nil)
	req2.Header.Set("Authorization", "Bearer token")
	rr2 := httptest.NewRecorder()
	srv.ServeHTTP(rr2, req2)
	if rr2.Code != 200 || !strings.Contains(rr2.Body.String(), `"type":"bundle"`) {
		t.Fatalf("unexpected stix: %d %s", rr2.Code, rr2.Body.String())
	}
}
