package consumer

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/redis/go-redis/v9"
	"miragegate/ioc-engine/internal/ocsf"
	"miragegate/ioc-engine/internal/sanitize"
	"miragegate/ioc-engine/internal/store"
	"miragegate/ioc-engine/internal/webhook"
)

type Event struct {
	Tier      string `json:"tier"`
	SessionID string `json:"session_id"`
	Seed      string `json:"seed"`
	IP        string `json:"ip"`
	URI       string `json:"uri"`
}

type Service struct {
	Redis    *redis.Client
	Store    *store.Store
	Writer   *ocsf.Writer
	Webhook  *webhook.Sender
	Targets  []string
	Cooldown time.Duration
}

func (s *Service) Run(ctx context.Context) {
	_ = s.Redis.XGroupCreateMkStream(ctx, "ioc:events", "ioc-engine", "$").Err()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		res, err := s.Redis.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    "ioc-engine",
			Consumer: "consumer-1",
			Streams:  []string{"ioc:events", ">"},
			Count:    20,
			Block:    2 * time.Second,
		}).Result()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			log.Printf("xreadgroup error: %v", err)
			time.Sleep(time.Second)
			continue
		}
		for _, stream := range res {
			for _, msg := range stream.Messages {
				raw, _ := msg.Values["payload"].(string)
				var ev Event
				if err := json.Unmarshal([]byte(raw), &ev); err != nil {
					_ = s.Redis.XAck(ctx, "ioc:events", "ioc-engine", msg.ID).Err()
					continue
				}
				if ip, ok := sanitize.CleanIP(ev.IP); ok {
					now := time.Now().UTC()
					tier := sanitize.CleanText(ev.Tier, 8)
					i := store.IOC{
						IP:        ip,
						Tier:      tier,
						FirstSeen: now,
						LastSeen:  now,
						Active:    tier == "T3" || tier == "T4",
						Seed:      sanitize.CleanText(ev.Seed, 32),
					}
					_ = s.Store.UpsertIOC(ctx, i)
					_ = s.Writer.Emit(ip, tier, sanitize.CleanText(ev.URI, 256))
					if tier == "T3" || tier == "T4" {
						last, ok, _ := s.Store.LastWebhookAt(ctx, ip)
						if !ok || now.Sub(last) >= s.Cooldown {
							payload := map[string]any{
								"ip":   ip,
								"tier": tier,
								"uri":  sanitize.CleanText(ev.URI, 256),
							}
							delivered := false
							for _, t := range s.Targets {
								if err := s.Webhook.Send(ctx, t, payload); err != nil {
									log.Printf("webhook send failed target=%s err=%v", t, err)
									continue
								}
								delivered = true
							}
							if delivered {
								_ = s.Store.RecordWebhook(ctx, ip, tier, now)
							}
						}
					}
				}
				_ = s.Redis.XAck(ctx, "ioc:events", "ioc-engine", msg.ID).Err()
			}
		}
	}
}
