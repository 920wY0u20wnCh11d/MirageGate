// Package api exposes the authenticated Pull API: JSON, STIX 2.1 and EDL.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"miragegate/ioc-engine/internal/confidence"
	"miragegate/ioc-engine/internal/sanitize"
	"miragegate/ioc-engine/internal/store"
)

type Server struct {
	Store          *store.Store
	Token          string
	Version        string
	MaxEDL         int
	IOCTTL         time.Duration
	IOCNeverExpire bool
	SessionCleaner func(ctx context.Context, ip, actorKey string) error
	StreamMetrics  func() (processed, errors uint64)
	HuntMetrics    func() (guardEvents, alerts uint64)
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.healthz)
	mux.HandleFunc("/metrics", s.metrics)
	mux.HandleFunc("/api/v1/iocs", s.iocs)
	mux.HandleFunc("GET /api/v1/iocs/{ip}", s.ioc)
	mux.HandleFunc("DELETE /api/v1/iocs/{ip}", s.deleteIOC)
	mux.HandleFunc("GET /api/v1/iocs/{ip}/events", s.iocEvents)
	mux.HandleFunc("/api/v1/feeds/edl.txt", s.edl)
	return mux
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "database unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": s.Version})
}

func (s *Server) authorized(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(header, "Bearer ")
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(s.Token))
	return s.Token != "" && subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.authorized(r) {
		return true
	}
	w.Header().Set("WWW-Authenticate", "Bearer realm=\"miragegate\"")
	writeError(w, http.StatusUnauthorized, "unauthorized")
	return false
}

func (s *Server) iocs(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	minTier := strings.ToUpper(strings.TrimSpace(q.Get("min_tier")))
	if minTier != "" {
		if _, ok := sanitize.CleanTier(minTier); !ok {
			writeError(w, http.StatusBadRequest, "invalid min_tier")
			return
		}
	}
	var since time.Time
	if raw := q.Get("since"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		since = parsed
	} else if !s.IOCNeverExpire {
		window := s.IOCTTL
		if window <= 0 {
			window = 24 * time.Hour
		}
		since = time.Now().Add(-window)
	}
	activeOnly := q.Get("active") == "true"
	limit := 500
	if raw := q.Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 1000 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 1000")
			return
		}
		limit = value
	}
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format != "" && format != "json" && format != "stix" {
		writeError(w, http.StatusBadRequest, "format must be json or stix")
		return
	}
	host := sanitize.CleanHost(q.Get("host"))

	iocs, err := s.Store.ListIOCsByHost(r.Context(), minTier, host, since, activeOnly, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	enrichConfidence(iocs)
	if format == "stix" {
		s.writeSTIX(w, iocs)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"count": len(iocs), "iocs": iocs})
}

func (s *Server) ioc(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	ip, ok := sanitize.CleanIP(r.PathValue("ip"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid ip")
		return
	}
	ioc, found, err := s.Store.GetIOC(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "ioc not found")
		return
	}
	single := []store.IOC{ioc}
	enrichConfidence(single)
	ioc = single[0]
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ioc": ioc})
}

func (s *Server) deleteIOC(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	ip, ok := sanitize.CleanIP(r.PathValue("ip"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid ip")
		return
	}
	actorKey, found, err := s.Store.DeleteIOC(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	valkeyCleared := false
	if s.SessionCleaner != nil {
		if err := s.SessionCleaner(r.Context(), ip, actorKey); err == nil {
			valkeyCleared = true
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":        found,
		"ip":             ip,
		"valkey_cleared": valkeyCleared,
	})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	stats, err := s.Store.Stats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "metrics query failed")
		return
	}
	var b strings.Builder
	b.WriteString("# HELP miragegate_up MirageGate IoC engine availability.\n")
	b.WriteString("# TYPE miragegate_up gauge\n")
	b.WriteString("miragegate_up 1\n")
	b.WriteString("# HELP miragegate_iocs_total Stored IoCs by tier.\n")
	b.WriteString("# TYPE miragegate_iocs_total gauge\n")
	for _, tier := range store.Tiers() {
		fmt.Fprintf(&b, "miragegate_iocs_total{tier=%q} %d\n", tier, stats.IOCsByTier[tier])
	}
	b.WriteString("# HELP miragegate_iocs_active Active IoCs eligible for EDL by tier.\n")
	b.WriteString("# TYPE miragegate_iocs_active gauge\n")
	for _, tier := range store.Tiers() {
		fmt.Fprintf(&b, "miragegate_iocs_active{tier=%q} %d\n", tier, stats.ActiveByTier[tier])
	}
	b.WriteString("# HELP miragegate_iocs_by_class Stored IoCs by behavioral client class.\n")
	b.WriteString("# TYPE miragegate_iocs_by_class gauge\n")
	for _, class := range []string{"agent_like", "scanner_like", "unknown"} {
		fmt.Fprintf(&b, "miragegate_iocs_by_class{client_class=%q} %d\n", class, stats.IOCsByClass[class])
	}
	b.WriteString("# HELP miragegate_ioc_events_stored Total stored per-request evidence rows.\n")
	b.WriteString("# TYPE miragegate_ioc_events_stored gauge\n")
	fmt.Fprintf(&b, "miragegate_ioc_events_stored %d\n", stats.EventCount)
	b.WriteString("# HELP miragegate_webhook_queue_jobs Webhook queue rows by status.\n")
	b.WriteString("# TYPE miragegate_webhook_queue_jobs gauge\n")
	for _, status := range []string{"pending", "sending", "sent", "dead"} {
		fmt.Fprintf(&b, "miragegate_webhook_queue_jobs{status=%q} %d\n", status, stats.WebhookStatus[status])
	}
	if s.StreamMetrics != nil {
		processed, errs := s.StreamMetrics()
		b.WriteString("# HELP miragegate_stream_events_processed_total Valkey stream events processed.\n")
		b.WriteString("# TYPE miragegate_stream_events_processed_total counter\n")
		fmt.Fprintf(&b, "miragegate_stream_events_processed_total %d\n", processed)
		b.WriteString("# HELP miragegate_stream_events_errors_total Valkey stream event processing errors.\n")
		b.WriteString("# TYPE miragegate_stream_events_errors_total counter\n")
		fmt.Fprintf(&b, "miragegate_stream_events_errors_total %d\n", errs)
	}
	if s.HuntMetrics != nil {
		guardEvents, alerts := s.HuntMetrics()
		b.WriteString("# HELP miragegate_host_guard_events_total Host Guard observations consumed.\n")
		b.WriteString("# TYPE miragegate_host_guard_events_total counter\n")
		fmt.Fprintf(&b, "miragegate_host_guard_events_total %d\n", guardEvents)
		b.WriteString("# HELP miragegate_hunt_alerts_total Advisory correlation findings emitted.\n")
		b.WriteString("# TYPE miragegate_hunt_alerts_total counter\n")
		fmt.Fprintf(&b, "miragegate_hunt_alerts_total %d\n", alerts)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) iocEvents(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	ip, ok := sanitize.CleanIP(r.PathValue("ip"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid ip")
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = value
	}
	events, err := s.Store.IOCEvents(r.Context(), ip, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	count, err := s.Store.CountIOCEvents(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip, "count": count, "events": events})
}

func (s *Server) edl(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	limit := s.MaxEDL
	if limit <= 0 {
		limit = 10000
	}
	ips, err := s.Store.ActiveIPs(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if len(ips) == 0 {
		return
	}
	body := strings.Join(ips, "\n") + "\n"
	_, _ = w.Write([]byte(body))
}

// enrichConfidence recomputes the evidence-derived confidence at read time so
// the API always reflects current evidence (including staleness decay) rather
// than the snapshot stored on the last event.
func enrichConfidence(iocs []store.IOC) {
	now := time.Now().UTC()
	for idx := range iocs {
		i := &iocs[idx]
		result := confidence.Actor(confidence.Input{
			Tier:           i.Tier,
			SignalCounts:   i.SignalCounts,
			MaxScore:       i.MaxScore,
			MaxIndependent: i.MaxIndependent,
			EventCount:     i.EventCount,
			OwnTier:        i.OwnTier,
			LastSeen:       i.LastSeen,
			Now:            now,
		})
		i.Confidence = result.Value
		i.ConfidenceBand = result.Band
		i.ConfidenceFactors = result.Factors
		i.ConfidenceMethod = confidence.Method
		i.RequestConfidence = confidence.Request(i.LastScore, i.LastIndependent, i.Signals)
		evidence := confidence.BuildEvidence(i.Tier, i.SignalCounts, i.MaxScore,
			i.MaxIndependent, i.EventCount, i.OwnTier, i.LastSeen, now)
		i.Evidence = &evidence
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}
