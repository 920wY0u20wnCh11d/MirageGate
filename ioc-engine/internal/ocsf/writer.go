// Package ocsf writes OCSF v1.10.0 Detection Finding (class_uid 2004) NDJSON.
package ocsf

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"miragegate/ioc-engine/internal/hunt"
)

// findingNS anchors deterministic (UUIDv5) finding identities: the same
// IP/tier keeps the same finding UID across emissions and restarts so SIEMs
// can correlate updates instead of accumulating duplicates.
var findingNS = uuid.NewSHA1(uuid.NameSpaceDNS, []byte("miragegate.invalid"))

type Finding struct {
	IP           string
	Tier         string
	PreviousTier string
	Host         string
	URI          string
	ActorKey     string
	SessionID    string
	Seed         string
	Signals      string
	SignalCounts map[string]int
	Score        int
	Independent  int
	Turns        int
	RequestID    string
	RotationHint bool

	// Evidence-based confidence (see internal/confidence). ConfidenceBand is
	// "low"/"medium"/"high" and drives the OCSF confidence_id; the numeric
	// values are kept in unmapped for SIEM correlation.
	Confidence        int
	ConfidenceBand    string
	RequestConfidence int
	ConfidenceFactors map[string]int
	ConfidenceMethod  string

	// Behavioral client-class attribution (see internal/clientclass).
	ClientClass     string
	ClassConfidence int
	ClassFactors    map[string]int
	ClassMethod     string
}

type Options struct {
	MaxBytes     int64
	MaxFiles     int
	DedupeWindow time.Duration
	Now          func() time.Time
}

type Writer struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	size     int64
	maxBytes int64
	maxFiles int
	dedupe   time.Duration
	now      func() time.Time
	seen     map[string]time.Time
}

func New(path string) (*Writer, error) {
	return NewWithOptions(path, Options{})
}

func NewWithOptions(path string, opts Options) (*Writer, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 10 << 20
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 3
	}
	if opts.DedupeWindow <= 0 {
		opts.DedupeWindow = 10 * time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create ocsf dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open ocsf file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Writer{
		path: path, file: f, size: info.Size(),
		maxBytes: opts.MaxBytes, maxFiles: opts.MaxFiles,
		dedupe: opts.DedupeWindow, now: opts.Now,
		seen: make(map[string]time.Time),
	}, nil
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func severity(tier string) (int, string) {
	switch tier {
	case "T4":
		return 4, "High"
	case "T3":
		return 3, "Medium"
	case "T2":
		return 2, "Low"
	default:
		return 1, "Informational"
	}
}

// confidenceID maps the evidence-derived confidence band onto the OCSF
// Low/Medium/High enum. Findings produced by older callers without a band fall
// back to the conservative per-tier mapping.
func confidenceID(f Finding) int {
	switch f.ConfidenceBand {
	case "low":
		return 1 // Low
	case "medium":
		return 2 // Medium
	case "high":
		return 3 // High
	}
	switch f.Tier {
	case "T1":
		return 1
	case "T2":
		return 2
	default:
		return 3
	}
}

// Emit writes one finding. It returns false when the same IP/tier was emitted
// within the dedupe window.
func (w *Writer) Emit(f Finding) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return false, fmt.Errorf("writer closed")
	}
	if f.Tier == "" || f.Tier == "T0" {
		return false, nil
	}
	key := f.IP + "|" + f.Tier
	now := w.now().UTC()
	if emitted, ok := w.seen[key]; ok && now.Sub(emitted) < w.dedupe {
		return false, nil
	}

	severityID, severityName := severity(f.Tier)
	findingUID := "finding--" + uuid.NewSHA1(findingNS, []byte(f.IP+"|"+f.Tier)).String()
	signalCounts := f.SignalCounts
	if signalCounts == nil {
		signalCounts = map[string]int{}
	}
	observables := []map[string]any{
		{"name": "src_endpoint.ip", "type_id": 2, "type": "IP Address", "value": f.IP},
		{"name": "http_request.url", "type_id": 6, "type": "URL String", "value": f.URI},
	}
	if f.Host != "" {
		observables = append(observables, map[string]any{
			"name": "http_request.host", "type_id": 1, "type": "Hostname", "value": f.Host,
		})
	}
	record := map[string]any{
		"class_uid":     2004,
		"class_name":    "Detection Finding",
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      200401,
		"severity_id":   severityID,
		"severity":      severityName,
		"status_id":     1,
		"status":        "New",
		"time":          now.UnixMilli(),
		"metadata": map[string]any{
			"version": "1.10.0",
			"product": map[string]any{
				"name":        "MirageGate",
				"vendor_name": "MirageGate",
				"version":     "1.0.0",
			},
		},
		"finding_info": map[string]any{
			"uid":             findingUID,
			"title":           "MirageGate " + f.Tier + " deception engagement",
			"desc":            "Autonomous or suspicious probing was routed into a MirageGate deception tier.",
			"created_time":    now.UnixMilli(),
			"first_seen_time": now.UnixMilli(),
			"last_seen_time":  now.UnixMilli(),
			"types":           []string{"Deception Activity"},
			"confidence_id":   confidenceID(f),
		},
		"src_endpoint": map[string]any{
			"ip": f.IP,
		},
		"observables": observables,
		"unmapped": map[string]any{
			"host":               f.Host,
			"tier":               f.Tier,
			"previous_tier":      f.PreviousTier,
			"score":              f.Score,
			"independent":        f.Independent,
			"turns":              f.Turns,
			"signals":            f.Signals,
			"signal_counts":      signalCounts,
			"seed":               f.Seed,
			"session_id":         f.SessionID,
			"actor_key":          f.ActorKey,
			"request_id":         f.RequestID,
			"rotation_hint":      f.RotationHint,
			"confidence":         f.Confidence,
			"confidence_band":    f.ConfidenceBand,
			"request_confidence": f.RequestConfidence,
			"confidence_factors": f.ConfidenceFactors,
			"confidence_method":  f.ConfidenceMethod,
			"client_class":       f.ClientClass,
			"class_confidence":   f.ClassConfidence,
			"class_factors":      f.ClassFactors,
			"class_method":       f.ClassMethod,
		},
	}
	if err := w.writeLocked(record); err != nil {
		return false, err
	}
	w.seen[key] = now
	// Bound the in-process dedup map: entries older than the window are
	// useless, and one entry per unique IP|tier must not leak memory inside
	// the container's tight limit.
	if len(w.seen) > 4096 {
		for k, emitted := range w.seen {
			if now.Sub(emitted) >= w.dedupe {
				delete(w.seen, k)
			}
		}
	}
	return true, nil
}

// EmitHunt writes a correlation finding independently of T0–T4 findings.
func (w *Writer) EmitHunt(alert hunt.Alert) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return fmt.Errorf("writer closed")
	}
	if len(alert.SourceIPs) == 0 {
		return fmt.Errorf("hunt finding has no source")
	}
	scope := alert.SourceIPs[0]
	if alert.CorrelationKey != "" {
		scope = alert.Host
	}
	key := fmt.Sprintf("hunt|%s|%s|%s|%d", alert.Rule, scope, alert.CorrelationKey, alert.WindowStart)
	severityID, severityName := 2, "Low"
	if alert.ReviewTier != "" {
		severityID, severityName = severity(alert.ReviewTier)
	}
	return w.writeLocked(map[string]any{
		"class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "category_name": "Findings",
		"activity_id": 1, "activity_name": "Create", "type_uid": 200401, "severity_id": severityID, "severity": severityName,
		"status_id": 1, "status": "New", "time": alert.Time * 1000,
		"metadata": map[string]any{"version": "1.10.0", "product": map[string]any{"name": "MirageGate", "vendor_name": "MirageGate", "version": "1.0.0"}},
		"finding_info": map[string]any{
			"uid": "finding--" + uuid.NewSHA1(findingNS, []byte(key)).String(), "title": "MirageGate hunt: " + alert.Rule,
			"desc": "Correlated requests matched an advisory hunt rule.", "types": []string{"Hunt Correlation"},
			"created_time": alert.Time * 1000,
		},
		"src_endpoint": map[string]any{"ip": alert.SourceIPs[0]},
		"unmapped":     map[string]any{"event_kind": "hunt_alert", "hunt": alert},
	})
}

func (w *Writer) writeLocked(record map[string]any) error {
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if w.size > 0 && w.size+int64(len(line)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return err
		}
	}
	n, err := w.file.Write(line)
	w.size += int64(n)
	return err
}

func (w *Writer) rotateLocked() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	_ = os.Remove(w.path + "." + strconv.Itoa(w.maxFiles))
	for i := w.maxFiles - 1; i >= 1; i-- {
		_ = os.Rename(w.path+"."+strconv.Itoa(i), w.path+"."+strconv.Itoa(i+1))
	}
	if err := os.Rename(w.path, w.path+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}
