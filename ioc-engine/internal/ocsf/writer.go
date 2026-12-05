package ocsf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Writer struct {
	mu   sync.Mutex
	file *os.File
	seen map[string]time.Time
}

func New(path string) (*Writer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Writer{file: f, seen: map[string]time.Time{}}, nil
}

func (w *Writer) Close() error {
	return w.file.Close()
}

func (w *Writer) Emit(ip, tier, uri string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	key := ip + ":" + tier
	if _, ok := w.seen[key]; ok {
		return nil
	}
	w.seen[key] = time.Now()
	event := map[string]any{
		"class_uid": 2004,
		"category_uid": 2,
		"severity": severityByTier(tier),
		"status": "new",
		"time": time.Now().UTC().Format(time.RFC3339),
		"finding_info": map[string]any{
			"title": "MirageGate deception finding",
			"desc": "Autonomous probing activity routed into deception tier",
		},
		"src_endpoint": map[string]any{"ip": ip},
		"observables": []map[string]string{{"name": "uri", "value": uri}},
		"metadata": map[string]any{"version": "1.10.0"},
	}
	b, _ := json.Marshal(event)
	_, err := w.file.Write(append(b, '\n'))
	return err
}

func severityByTier(tier string) string {
	switch tier {
	case "T4":
		return "high"
	case "T3":
		return "medium"
	case "T2":
		return "low"
	default:
		return "informational"
	}
}
