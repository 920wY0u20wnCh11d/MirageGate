package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"miragegate/ioc-engine/internal/store"
)

// stixTimeLayout is RFC3339 with the millisecond precision STIX 2.1 requires.
const stixTimeLayout = "2006-01-02T15:04:05.000Z07:00"

// indicatorNS anchors deterministic (UUIDv5) indicator identities so repeated
// feed pulls reference the same object for the same IP instead of creating
// duplicates downstream.
var indicatorNS = uuid.NewSHA1(uuid.NameSpaceDNS, []byte("miragegate.invalid"))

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
	if !s.IOCNeverExpire && ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	objects := make([]stixIndicator, 0, len(iocs))
	for _, ioc := range iocs {
		validUntilStr := ""
		if !s.IOCNeverExpire {
			validUntil := ioc.LastSeen.Add(ttl)
			if !validUntil.After(now) {
				// Expired indicators are not re-animated with a fresh validity
				// window; they simply drop out of the feed.
				continue
			}
			validUntilStr = validUntil.Format(stixTimeLayout)
		}
		created := ioc.FirstSeen.UTC()
		if created.IsZero() || created.After(now) {
			created = now
		}
		modified := ioc.LastSeen.UTC()
		if modified.Before(created) {
			modified = created
		}
		patternObject := "ipv4-addr"
		if addr, err := netip.ParseAddr(ioc.IP); err == nil && addr.Is6() {
			patternObject = "ipv6-addr"
		}
		desc := "IP observed interacting with a MirageGate deception tier (seed " + ioc.Seed + ")."
		if ioc.Host != "" {
			desc = "IP observed interacting with a MirageGate deception tier on " + ioc.Host + " (seed " + ioc.Seed + ")."
		}
		objects = append(objects, stixIndicator{
			Type:        "indicator",
			SpecVersion: "2.1",
			ID:          "indicator--" + uuid.NewSHA1(indicatorNS, []byte(ioc.IP)).String(),
			Created:     created.Format(stixTimeLayout),
			Modified:    modified.Format(stixTimeLayout),
			Name:        "MirageGate " + ioc.Tier + " actor " + ioc.IP,
			Description: desc,
			Pattern:     "[" + patternObject + ":value = '" + ioc.IP + "']",
			PatternType: "stix",
			ValidFrom:   created.Format(stixTimeLayout),
			ValidUntil:  validUntilStr,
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
		ID:      "bundle--" + uuid.New().String(),
		Objects: objects,
	})
}
