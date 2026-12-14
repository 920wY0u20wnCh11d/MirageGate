// Package consumer drains the Valkey ioc:events stream, persists IoCs, emits
// OCSF findings and enqueues HMAC-signed state-transition webhooks.
package consumer

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"miragegate/ioc-engine/internal/clientclass"
	"miragegate/ioc-engine/internal/confidence"
	"miragegate/ioc-engine/internal/hunt"
	"miragegate/ioc-engine/internal/ocsf"
	"miragegate/ioc-engine/internal/sanitize"
	"miragegate/ioc-engine/internal/store"
	"miragegate/ioc-engine/internal/webhook"
)

const (
	Stream = "ioc:events"
	Group  = "ioc-engine"
)

type Event struct {
	Kind         string            `json:"kind,omitempty"`
	Hunt         *hunt.Observation `json:"hunt,omitempty"`
	Tier         string            `json:"tier"`
	TierNum      int               `json:"tier_num"`
	Score        int               `json:"score"`
	Independent  int               `json:"independent"`
	Turns        int               `json:"turns"`
	ProbeCount   int               `json:"probe_count"`
	Signals      string            `json:"signals"`
	SessionID    string            `json:"session_id"`
	ActorKey     string            `json:"actor_key"`
	Seed         string            `json:"seed"`
	IP           string            `json:"ip"`
	Host         string            `json:"host,omitempty"`
	URI          string            `json:"uri"`
	Method       string            `json:"method"`
	UA           string            `json:"ua"`
	Args         string            `json:"args"`
	RotationHint bool              `json:"rotation_hint"`
	// OwnTier is the tier this actor would hold without the shared IP floor.
	OwnTier     int    `json:"own_tier"`
	IPFloorUsed bool   `json:"ip_floor_used"`
	JA4         string `json:"ja4,omitempty"`
	Status      int    `json:"status"`
	TS          int64  `json:"ts"`
	RequestID   string `json:"request_id"`
}

type Service struct {
	Redis        *redis.Client
	Store        *store.Store
	Writer       *ocsf.Writer
	Hunt         *hunt.Tracker
	Targets      []string
	Cooldown     time.Duration
	ConsumerName string
	Logger       *log.Logger
	Verbose      bool
	OCSFWindow   time.Duration
	Now          func() time.Time
	// ClassThresholds tunes the client-class identifier; zero values fall back
	// to clientclass defaults.
	ClassThresholds clientclass.Thresholds

	processed   atomic.Uint64
	errCount    atomic.Uint64
	guardEvents atomic.Uint64
	huntAlerts  atomic.Uint64
}

// Metrics returns cumulative processed events and processing errors.
func (s *Service) Metrics() (processed, errs uint64) {
	return s.processed.Load(), s.errCount.Load()
}

func (s *Service) HuntMetrics() (guardEvents, alerts uint64) {
	return s.guardEvents.Load(), s.huntAlerts.Load()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func (s *Service) debugf(format string, args ...any) {
	if s.Verbose && s.Logger != nil {
		s.Logger.Printf("[verbose] "+format, args...)
	}
}

func (s *Service) consumerName() string {
	if s.ConsumerName != "" {
		return s.ConsumerName
	}
	return "consumer-1"
}

func (s *Service) Run(ctx context.Context) {
	if err := s.ensureGroup(ctx); err != nil {
		return
	}
	// Replay this consumer's pending entries first: a crash between delivery
	// and acknowledgement must not strand events in the PEL.
	s.drainPending(ctx)
	lastClaim := time.Now()
	for ctx.Err() == nil {
		// Periodically reclaim entries idle in any consumer's PEL (e.g. left
		// behind by a previous process that died mid-batch).
		if time.Since(lastClaim) >= 30*time.Second {
			lastClaim = time.Now()
			s.claimIdle(ctx)
		}
		res, err := s.Redis.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    Group,
			Consumer: s.consumerName(),
			Streams:  []string{Stream, ">"},
			Count:    50,
			Block:    2 * time.Second,
		}).Result()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logf("xreadgroup error: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		for _, stream := range res {
			for _, msg := range stream.Messages {
				s.processMessage(ctx, msg)
			}
		}
	}
}

// drainPending re-reads this consumer's unacknowledged entries (ID "0") until
// the PEL is empty, processing each one again.
func (s *Service) drainPending(ctx context.Context) {
	for ctx.Err() == nil {
		res, err := s.Redis.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    Group,
			Consumer: s.consumerName(),
			Streams:  []string{Stream, "0"},
			Count:    50,
		}).Result()
		if err != nil {
			if err != redis.Nil && ctx.Err() == nil {
				s.logf("pending drain error: %v", err)
			}
			return
		}
		n := 0
		for _, stream := range res {
			for _, msg := range stream.Messages {
				s.processMessage(ctx, msg)
				n++
			}
		}
		if n == 0 {
			return
		}
	}
}

// claimIdle reclaims entries that have been pending unacknowledged for over a
// minute, covering crashes of any consumer in the group.
func (s *Service) claimIdle(ctx context.Context) {
	msgs, _, err := s.Redis.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream:   Stream,
		Group:    Group,
		Consumer: s.consumerName(),
		MinIdle:  time.Minute,
		Start:    "0",
		Count:    50,
	}).Result()
	if err != nil {
		if ctx.Err() == nil {
			s.logf("xautoclaim error: %v", err)
		}
		return
	}
	for _, msg := range msgs {
		s.processMessage(ctx, msg)
	}
}

func (s *Service) ensureGroup(ctx context.Context) error {
	backoff := time.Second
	for {
		err := s.Redis.XGroupCreateMkStream(ctx, Stream, Group, "0").Err()
		if err == nil || strings.Contains(err.Error(), "BUSYGROUP") {
			return nil
		}
		s.logf("xgroup create failed (retrying): %v", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}

func (s *Service) processMessage(ctx context.Context, msg redis.XMessage) {
	ack := func() {
		if err := s.Redis.XAck(context.WithoutCancel(ctx), Stream, Group, msg.ID).Err(); err != nil {
			s.logf("xack failed for %s: %v", msg.ID, err)
		}
	}
	raw, ok := msg.Values["payload"].(string)
	if !ok || raw == "" {
		ack() // poison: nothing to process
		return
	}
	var ev Event
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		s.errCount.Add(1)
		s.logf("dropping malformed event %s: %v", msg.ID, err)
		ack() // poison: retrying cannot fix malformed JSON
		return
	}
	if err := s.Handle(ctx, ev); err != nil {
		s.errCount.Add(1)
		// Leave the entry pending: drainPending/claimIdle will retry it.
		// Acknowledging here would silently lose the event.
		s.logf("event handling failed for %s (left pending): %v", msg.ID, err)
		return
	}
	s.processed.Add(1)
	ack()
}

// classifyClient labels the actor from its recent request window. The current
// event is appended in memory because it is persisted after the IoC upsert.
func (s *Service) classifyClient(ctx context.Context, ip string, ev Event, at time.Time) clientclass.Result {
	th := s.ClassThresholds.Normalize()
	limit := th.WindowEvents - 1
	if limit < 1 {
		limit = 1
	}
	if limit > 500 {
		limit = 500
	}
	recent, err := s.Store.IOCEvents(ctx, ip, limit)
	if err != nil {
		s.logf("client class: recent events failed: %v", err)
		return clientclass.Result{Class: clientclass.ClassUnknown, Method: clientclass.Method}
	}
	window := make([]clientclass.Event, 0, len(recent)+1)
	for i := len(recent) - 1; i >= 0; i-- {
		window = append(window, clientclass.Event{
			Time: recent[i].Time, URI: recent[i].URI, Method: recent[i].Method,
		})
	}
	if at.IsZero() {
		at = s.now()
	}
	window = append(window, clientclass.Event{Time: at, URI: ev.URI, Method: ev.Method})
	return clientclass.Classify(clientclass.Input{Events: window}, th)
}

func (s *Service) Handle(ctx context.Context, ev Event) error {
	ip, ok := sanitize.CleanIP(ev.IP)
	if !ok {
		return nil
	}
	if ev.Kind == hunt.HostGuardRejection {
		s.guardEvents.Add(1)
		s.observe(ev, ip)
		return nil
	}
	tier, ok := sanitize.CleanTier(ev.Tier)
	if !ok {
		return nil
	}
	now := s.now()
	prev, found, err := s.Store.GetIOC(ctx, ip)
	if err != nil {
		return err
	}
	prevTier := ""
	firstSeen := now
	if found {
		prevTier = prev.Tier
		firstSeen = prev.FirstSeen
	}

	// Defence in depth: tier escalation is monotonic even if an edge bug or a
	// replayed event reports a lower tier.
	effective := tier
	if store.TierRank(prevTier) > store.TierRank(tier) {
		effective = prevTier
	}
	rank := store.TierRank(effective)
	prevRank := store.TierRank(prevTier)
	eventTime := now
	if ev.TS > 0 {
		eventTime = time.Unix(ev.TS, 0).UTC()
	}
	signalList := splitSignals(ev.Signals)
	signalCounts := map[string]int{}
	if found {
		for name, count := range prev.SignalCounts {
			signalCounts[name] = count
		}
	}
	for _, name := range signalList {
		signalCounts[name]++
	}

	// Evidence accumulation: counters only ever grow (with the IOC row's
	// lifetime), so confidence reflects the actor's whole observed history.
	eventCount := 1
	maxScore := ev.Score
	maxIndependent := ev.Independent
	ownTier := ev.OwnTier
	if found {
		eventCount = prev.EventCount + 1
		if prev.MaxScore > maxScore {
			maxScore = prev.MaxScore
		}
		if prev.MaxIndependent > maxIndependent {
			maxIndependent = prev.MaxIndependent
		}
		if prev.OwnTier > ownTier {
			ownTier = prev.OwnTier
		}
	}
	actorConfidence := confidence.Actor(confidence.Input{
		Tier:           effective,
		SignalCounts:   signalCounts,
		MaxScore:       maxScore,
		MaxIndependent: maxIndependent,
		EventCount:     eventCount,
		OwnTier:        ownTier,
		LastSeen:       now,
		Now:            now,
	})
	requestConfidence := confidence.Request(ev.Score, ev.Independent, ev.Signals)
	clientClass := s.classifyClient(ctx, ip, ev, eventTime)

	firstTier := effective
	var tierSince *time.Time
	var lastEscalation *store.Escalation
	if found {
		firstTier = prev.FirstTier
		if firstTier == "" {
			firstTier = prev.Tier
		}
		tierSince = prev.TierSince
		lastEscalation = prev.LastEscalation
	}
	if rank > prevRank && rank >= 1 {
		at := eventTime
		tierSince = &at
		lastEscalation = &store.Escalation{
			From:        prevTier,
			To:          effective,
			At:          eventTime,
			RequestID:   sanitize.CleanText(ev.RequestID, 64),
			Host:        sanitize.CleanHost(ev.Host),
			URI:         sanitize.CleanText(ev.URI, 256),
			Method:      sanitize.CleanText(ev.Method, 16),
			UA:          sanitize.CleanText(ev.UA, 256),
			Signals:     signalList,
			Score:       ev.Score,
			Independent: ev.Independent,
			Turns:       ev.Turns,
		}
	} else if tierSince == nil {
		at := eventTime
		tierSince = &at
	}

	host := sanitize.CleanHost(ev.Host)
	ioc := store.IOC{
		IP:              ip,
		ActorKey:        sanitize.CleanSessionID(ev.ActorKey),
		Tier:            effective,
		PreviousTier:    prevTier,
		FirstSeen:       firstSeen,
		LastSeen:        now,
		Active:          rank >= 3,
		Seed:            sanitize.CleanText(ev.Seed, 32),
		SessionID:       sanitize.CleanSessionID(ev.SessionID),
		Signals:         sanitize.CleanText(ev.Signals, 128),
		Host:            host,
		URI:             sanitize.CleanText(ev.URI, 256),
		Confidence:      actorConfidence.Value,
		EventCount:      eventCount,
		MaxScore:        maxScore,
		MaxIndependent:  maxIndependent,
		OwnTier:         ownTier,
		LastScore:       ev.Score,
		LastIndependent: ev.Independent,
		ClientClass:     clientClass.Class,
		ClassConfidence: clientClass.Value,
		ClassFactors:    clientClass.Factors,
		ClassMethod:     clientClass.Method,
		RotationHint:    ev.RotationHint || rank >= 2,
		FirstTier:       firstTier,
		TierSince:       tierSince,
		SignalCounts:    signalCounts,
		LastEscalation:  lastEscalation,
	}
	if err := s.Store.UpsertIOC(ctx, ioc); err != nil {
		return fmt.Errorf("upsert ioc: %w", err)
	}
	if _, err := s.Store.AppendEvent(ctx, store.IOCEvent{
		IP:           ip,
		RequestID:    sanitize.CleanText(ev.RequestID, 64),
		Time:         eventTime,
		Tier:         effective,
		PreviousTier: prevTier,
		Score:        ev.Score,
		Independent:  ev.Independent,
		Turns:        ev.Turns,
		Signals:      signalList,
		Host:         host,
		URI:          sanitize.CleanText(ev.URI, 256),
		Method:       sanitize.CleanText(ev.Method, 16),
		UA:           sanitize.CleanText(ev.UA, 256),
		ActorKey:     sanitize.CleanSessionID(ev.ActorKey),
		SessionID:    sanitize.CleanSessionID(ev.SessionID),
		Seed:         sanitize.CleanText(ev.Seed, 32),
		Status:       ev.Status,
	}); err != nil {
		s.logf("append ioc event failed: %v", err)
	}
	s.debugf("event ip=%s host=%s tier=%s->%s score=%d conf=%d(%s) class=%s uri=%s",
		ip, host, prevTier, effective, ev.Score, actorConfidence.Value, actorConfidence.Band, clientClass.Class, ioc.URI)

	if rank >= 1 && s.Writer != nil {
		window := s.OCSFWindow
		if window <= 0 {
			window = time.Hour
		}
		// Sliding per-(IP,tier) window enforced by MarkFinding's emitted_at
		// comparison; no clock-hour bucket (which double-emitted across
		// hour boundaries).
		key := ip + "|" + effective
		first, err := s.Store.MarkFinding(ctx, key, window, now)
		if err != nil {
			s.logf("finding dedupe failed: %v", err)
		} else if first {
			emitted, err := s.Writer.Emit(ocsf.Finding{
				IP:                ip,
				Tier:              effective,
				PreviousTier:      prevTier,
				Host:              ioc.Host,
				URI:               ioc.URI,
				ActorKey:          ioc.ActorKey,
				SessionID:         ioc.SessionID,
				Seed:              ioc.Seed,
				Signals:           ioc.Signals,
				SignalCounts:      ioc.SignalCounts,
				Score:             ev.Score,
				Independent:       ev.Independent,
				Turns:             ev.Turns,
				RequestID:         ev.RequestID,
				RotationHint:      ioc.RotationHint,
				Confidence:        actorConfidence.Value,
				ConfidenceBand:    actorConfidence.Band,
				RequestConfidence: requestConfidence,
				ConfidenceFactors: actorConfidence.Factors,
				ConfidenceMethod:  confidence.Method,
				ClientClass:       clientClass.Class,
				ClassConfidence:   clientClass.Value,
				ClassFactors:      clientClass.Factors,
				ClassMethod:       clientClass.Method,
			})
			if err != nil {
				s.logf("ocsf emit failed: %v", err)
			} else if emitted {
				s.debugf("ocsf emitted ip=%s host=%s tier=%s", ip, ioc.Host, effective)
			}
		}
	}

	for _, label := range planWebhooks(prevTier, effective) {
		if s.Cooldown > 0 {
			last, ok, err := s.Store.LastWebhookAt(ctx, ip, label)
			if err != nil {
				s.logf("webhook cooldown lookup failed: %v", err)
				continue
			}
			if ok && now.Sub(last) < s.Cooldown {
				s.debugf("webhook skipped (cooldown) ip=%s tier=%s", ip, label)
				continue
			}
		}
		payload := webhook.Payload{
			Event:             "miragegate.state_transition",
			IP:                ip,
			Tier:              effective,
			PreviousTier:      prevTier,
			SessionID:         ioc.SessionID,
			Seed:              ioc.Seed,
			Host:              ioc.Host,
			URI:               ioc.URI,
			Signals:           ioc.Signals,
			SignalCounts:      ioc.SignalCounts,
			Score:             ev.Score,
			Independent:       ev.Independent,
			Turns:             ev.Turns,
			RequestID:         ev.RequestID,
			RotationHint:      ioc.RotationHint,
			Confidence:        actorConfidence.Value,
			ConfidenceBand:    actorConfidence.Band,
			RequestConfidence: requestConfidence,
			ClientClass:       clientClass.Class,
			ClassConfidence:   clientClass.Value,
			Timestamp:         now.Unix(),
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		enqueued := 0
		for _, target := range s.Targets {
			if err := s.Store.EnqueueWebhook(ctx, store.WebhookJob{
				IP:           ip,
				Tier:         label,
				PreviousTier: prevTier,
				Target:       target,
				Payload:      string(body),
				NextAttempt:  now,
			}); err != nil {
				s.logf("enqueue webhook failed target=%s: %v", target, err)
				continue
			}
			enqueued++
		}
		if enqueued > 0 {
			s.debugf("webhook enqueued ip=%s host=%s tier=%s targets=%d", ip, ioc.Host, label, enqueued)
			if err := s.Store.RecordWebhook(ctx, ip, label, now); err != nil {
				s.logf("record webhook failed: %v", err)
			}
		}
	}
	s.observe(ev, ip)
	return nil
}

func (s *Service) observe(ev Event, ip string) {
	if s.Hunt == nil || s.Writer == nil || ev.Hunt == nil || ev.TS <= 0 {
		return
	}
	obs := *ev.Hunt
	if ev.Kind != hunt.HostGuardRejection {
		obs.ReviewTier, obs.ReviewRule = 0, ""
	}
	for _, alert := range s.Hunt.Observe(time.Unix(ev.TS, 0), ip, sanitize.CleanHost(ev.Host), sanitize.CleanSessionID(ev.Method),
		sanitize.CleanSessionID(ev.RequestID), obs) {
		if err := s.Writer.EmitHunt(alert); err != nil {
			s.errCount.Add(1)
			s.logf("hunt finding emit failed: %v", err)
			continue
		}
		s.huntAlerts.Add(1)
	}
}

// planWebhooks returns the transition labels that must fire for a tier move.
func planWebhooks(prevTier, newTier string) []string {
	prevRank := store.TierRank(prevTier)
	rank := store.TierRank(newTier)
	if rank < 0 {
		return nil
	}
	if prevRank < 4 && rank >= 4 {
		return []string{"T4"}
	}
	if prevRank < 3 && rank >= 3 {
		return []string{"T3"}
	}
	return nil
}

func splitSignals(raw string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		name := sanitize.CleanText(strings.TrimSpace(part), 32)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}
