// Package ocsf writes OCSF v1.10.0 Detection Finding (class_uid 2004) NDJSON.
package ocsf

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

type Finding struct {
	IP           string
	Tier         string
	PreviousTier string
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
	findingUID := newUID("finding")
	signalCounts := f.SignalCounts
	if signalCounts == nil {
		signalCounts = map[string]int{}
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
			"confidence_id":   3,
		},
		"src_endpoint": map[string]any{
			"ip": f.IP,
		},
		"observables": []map[string]any{
			{"name": "src_endpoint.ip", "type": "IP Address", "value": f.IP},
			{"name": "http_request.url", "type": "URL String", "value": f.URI},
		},
		"unmapped": map[string]any{
			"tier":          f.Tier,
			"previous_tier": f.PreviousTier,
			"score":         f.Score,
			"independent":   f.Independent,
			"turns":         f.Turns,
			"signals":       f.Signals,
			"signal_counts": signalCounts,
			"seed":          f.Seed,
			"session_id":    f.SessionID,
			"actor_key":     f.ActorKey,
			"request_id":    f.RequestID,
			"rotation_hint": f.RotationHint,
		},
	}
	line, err := json.Marshal(record)
	if err != nil {
		return false, err
	}
	line = append(line, '\n')
	if w.size > 0 && w.size+int64(len(line)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return false, err
		}
	}
	n, err := w.file.Write(line)
	if err != nil {
		return false, err
	}
	w.size += int64(n)
	w.seen[key] = now
	return true, nil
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

func newUID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return prefix + "--00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return prefix + "--" + hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16])
}
