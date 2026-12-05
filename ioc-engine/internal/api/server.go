package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"miragegate/ioc-engine/internal/store"
)

type Server struct {
	Store *store.Store
	Token string
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.healthz)
	mux.HandleFunc("/api/v1/iocs", s.iocs)
	mux.HandleFunc("/api/v1/feeds/edl.txt", s.edl)
	return mux
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) auth(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(h, "Bearer ")
	gotH := sha256.Sum256([]byte(got))
	wantH := sha256.Sum256([]byte(s.Token))
	return subtle.ConstantTimeCompare(gotH[:], wantH[:]) == 1
}

func (s *Server) iocs(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	minTier := r.URL.Query().Get("min_tier")
	since := time.Now().Add(-24 * time.Hour)
	if v := r.URL.Query().Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = t
		}
	}
	active := r.URL.Query().Get("active") == "true"
	format := r.URL.Query().Get("format")
	iocs, err := s.Store.ListIOCs(r.Context(), minTier, since, active)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if format == "stix" {
		s.writeSTIX(w, iocs)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(iocs)
}

func (s *Server) writeSTIX(w http.ResponseWriter, iocs []store.IOC) {
	objects := make([]map[string]any, 0, len(iocs))
	for _, i := range iocs {
		objects = append(objects, map[string]any{
			"type":        "indicator",
			"spec_version": "2.1",
			"pattern_type": "stix",
			"pattern":     "[ipv4-addr:value = '" + i.IP + "']",
			"valid_from":  i.FirstSeen.Format(time.RFC3339),
			"name":        "MirageGate " + i.Tier + " actor",
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":    "bundle",
		"id":      "bundle--miragegate",
		"objects": objects,
	})
}

func (s *Server) edl(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ips, err := s.Store.ActiveIPs(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	for _, ip := range ips {
		_, _ = w.Write([]byte(ip + "\n"))
	}
}
