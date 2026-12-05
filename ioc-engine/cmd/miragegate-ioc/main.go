package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"miragegate/ioc-engine/internal/api"
	"miragegate/ioc-engine/internal/config"
	"miragegate/ioc-engine/internal/consumer"
	"miragegate/ioc-engine/internal/ocsf"
	"miragegate/ioc-engine/internal/store"
	"miragegate/ioc-engine/internal/webhook"
)

func main() {
	cfgPath := getenv("CONFIG_PATH", "/etc/miragegate/config.yaml")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("config load failed: %v", err)
	}

	dbPath := filepath.Join("/var/lib/miragegate", "iocs.db")
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("store open failed: %v", err)
	}
	defer st.Close()

	writer, err := ocsf.New("/var/log/miragegate/ocsf-findings.ndjson")
	if err != nil {
		log.Fatalf("ocsf writer open failed: %v", err)
	}
	defer writer.Close()

	redisClient := redis.NewClient(&redis.Options{
		Addr:     getenv("VALKEY_HOST", "valkey") + ":" + getenv("VALKEY_PORT", "6379"),
		Username: getenv("IOC_VALKEY_USER", "ioc_user"),
		Password: os.Getenv("IOC_VALKEY_PASS"),
		DB:       0,
	})

	sender := webhook.NewSender(time.Duration(cfg.Webhooks.TimeoutSeconds)*time.Second, os.Getenv("WEBHOOK_HMAC_SECRET"))
	cons := &consumer.Service{
		Redis:    redisClient,
		Store:    st,
		Writer:   writer,
		Webhook:  sender,
		Targets:  cfg.Webhooks.Targets,
		Cooldown: cfg.Cooldown(),
	}

	ctx, cancel := context.WithCancel(context.Background())
	go cons.Run(ctx)
	go expireLoop(ctx, st, time.Duration(cfg.Feeds.IOCTTLHours)*time.Hour)

	srv := &http.Server{
		Addr:    ":9090",
		Handler: (&api.Server{Store: st, Token: os.Getenv("IOC_API_BEARER_TOKEN")}).Routes(),
	}

	go func() {
		log.Printf("ioc-engine listening on :9090")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	sigch := make(chan os.Signal, 1)
	signal.Notify(sigch, syscall.SIGINT, syscall.SIGTERM)
	<-sigch
	cancel()
	shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	_ = srv.Shutdown(shutdownCtx)
}

func expireLoop(ctx context.Context, st *store.Store, ttl time.Duration) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = st.Expire(ctx, ttl)
		}
	}
}

func getenv(k, d string) string {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	return v
}
