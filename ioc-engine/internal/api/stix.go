package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"miragegate/ioc-engine/internal/store"
)

type stixBundle struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Objects []stixIndicator `json:"objects"`
}

type stixIndicator struct {
	Type               string    `json:"type"`
	SpecVersion        string    `json:"spec_version"`
	ID                 string    `json:"id"`
	Created            string    `json:"created"`
	Modified           string    `json:"modified"`
	Name               string    `json:"name"`
	Description        string    `json:"description,omitempty"`
	Pattern            string    `json:"pattern"`
	PatternType        string    `json:"pattern_type"`
	ValidFrom          string    `json:"valid_from"`
	ValidUntil         string    `json:"valid_until,omitempty"`
	Confidence         int       `json:"confidence,omitempty"`
	Labels             []string  `json:"labels,omitempty"`
	ExternalReferences []stixRef `json:"external_references,omitempty"`
}

type stixRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id,omitempty"`
}

func (s *Server) writeSTIX(w http.ResponseWriter, iocs []store.IOC) {
	ttl := s.IOCTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	objects := make([]stixIndicator, 0, len(iocs))
	for _, ioc := range iocs {
		validUntil := ioc.LastSeen.Add(ttl)
		if validUntil.Before(now) {
			validUntil = now.Add(ttl)
		}
		created := ioc.FirstSeen.UTC()
		if created.IsZero() || created.After(now) {
			created = now
		}
		modified := ioc.LastSeen.UTC()
		if modified.Before(created) {
			modified = created
		}
		objects = append(objects, stixIndicator{
			Type:        "indicator",
			SpecVersion: "2.1",
			ID:          "indicator--" + newUUID(),
			Created:     created.Format(time.RFC3339),
			Modified:    modified.Format(time.RFC3339),
			Name:        "MirageGate " + ioc.Tier + " actor " + ioc.IP,
			Description: "IP observed interacting with a MirageGate deception tier (seed " + ioc.Seed + ").",
			Pattern:     "[ipv4-addr:value = '" + ioc.IP + "']",
			PatternType: "stix",
			ValidFrom:   created.Format(time.RFC3339),
			ValidUntil:  validUntil.Format(time.RFC3339),
			Confidence:  ioc.Confidence,
			Labels:      []string{"malicious-activity", "deception"},
			ExternalReferences: []stixRef{
				{SourceName: "miragegate", ExternalID: "MG-" + ioc.Tier},
			},
		})
	}
	w.Header().Set("Content-Type", "application/stix+json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(stixBundle{
		Type:    "bundle",
		ID:      "bundle--" + newUUID(),
		Objects: objects,
	})
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16])
}
