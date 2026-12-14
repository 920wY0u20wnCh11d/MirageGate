// Command miragegate-ioc consumes deception telemetry and exposes the Pull API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"miragegate/ioc-engine/internal/api"
	"miragegate/ioc-engine/internal/clientclass"
	"miragegate/ioc-engine/internal/config"
	"miragegate/ioc-engine/internal/consumer"
	"miragegate/ioc-engine/internal/hunt"
	"miragegate/ioc-engine/internal/ocsf"
	"miragegate/ioc-engine/internal/store"
	"miragegate/ioc-engine/internal/webhook"
)

const version = "1.0.0"

// loadClassThresholds reads IOC_CLASS_THRESHOLDS (JSON) so the client-class
// identifier can be retuned per deployment without a rebuild. Invalid input is
// reported and ignored, keeping the calibrated defaults.
func loadClassThresholds(logger *log.Logger) clientclass.Thresholds {
	thresholds := clientclass.DefaultThresholds()
	raw := os.Getenv("IOC_CLASS_THRESHOLDS")
	if raw == "" {
		return thresholds
	}
	if err := json.Unmarshal([]byte(raw), &thresholds); err != nil {
		logger.Printf("IOC_CLASS_THRESHOLDS ignored: %v", err)
		return clientclass.DefaultThresholds()
	}
	logger.Printf("client class thresholds overridden from IOC_CLASS_THRESHOLDS")
	return thresholds.Normalize()
}

func main() {
	healthCheck := flag.Bool("health-check", false, "probe the local /healthz endpoint and exit")
	configPath := flag.String("config", envOr("CONFIG_PATH", "/etc/miragegate/config.yaml"), "read-only config file")
	flag.Parse()

	if *healthCheck {
		os.Exit(runHealthCheck())
	}

	logger := log.New(os.Stderr, "miragegate-ioc ", log.LstdFlags|log.LUTC)

	token := os.Getenv("IOC_API_BEARER_TOKEN")
	if len(token) < 16 || token == "change-me" {
		logger.Fatal("IOC_API_BEARER_TOKEN is missing or too short; run scripts/init-secrets.sh")
	}
	hmacSecret := os.Getenv("WEBHOOK_HMAC_SECRET")
	if len(hmacSecret) < 16 || hmacSecret == "change-me" {
		logger.Fatal("WEBHOOK_HMAC_SECRET is missing or too short; run scripts/init-secrets.sh")
	}
	valkeyPass := os.Getenv("IOC_VALKEY_PASS")
	if len(valkeyPass) < 16 || valkeyPass == "change-me" {
		logger.Fatal("IOC_VALKEY_PASS is missing or too short; run scripts/init-secrets.sh")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatalf("config: %v", err)
	}
	if listen := os.Getenv("IOC_LISTEN"); listen != "" {
		cfg.API.Listen = listen
	}

	dbPath := envOr("SQLITE_PATH", "/var/lib/miragegate/iocs.db")
	st, err := store.Open(dbPath)
	if err != nil {
		logger.Fatalf("store: %v", err)
	}
	defer st.Close()

	ocsfPath := envOr("OCSF_PATH", "/var/log/miragegate/ocsf-findings.ndjson")
	writer, err := ocsf.New(ocsfPath)
	if err != nil {
		logger.Fatalf("ocsf writer: %v", err)
	}
	defer writer.Close()

	redisClient := redis.NewClient(&redis.Options{
		Addr:         envOr("VALKEY_HOST", "valkey") + ":" + envOr("VALKEY_PORT", "6379"),
		Username:     envOr("IOC_VALKEY_USER", "ioc_user"),
		Password:     valkeyPass,
		DB:           0,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
		PoolSize:     4,
		MaxRetries:   1,
	})
	defer redisClient.Close()

	verbose := envBool("MIRAGE_VERBOSE")
	if verbose {
		logger.Printf("[verbose] enabled: listen=%s ioc_ttl=%s edl_max=%d cooldown=%s evidence_days=%d evidence_max_rows=%d webhook_targets=%d",
			cfg.API.Listen, cfg.IOCTTL(), cfg.Feeds.EDLMaxEntries, cfg.Cooldown(),
			int(cfg.EvidenceRetention()/(24*time.Hour)), cfg.Feeds.EvidenceMaxRows, len(cfg.Webhooks.Targets))
	}

	sender := webhook.NewSenderWithOptions(webhook.Options{
		Timeout:             cfg.WebhookTimeout(),
		Secret:              hmacSecret,
		AllowPrivateTargets: cfg.Webhooks.AllowPrivateTargets,
		AllowedPrivateHosts: cfg.Webhooks.AllowedPrivateHosts,
	})
	service := &consumer.Service{
		Redis:           redisClient,
		Store:           st,
		Writer:          writer,
		Hunt:            &hunt.Tracker{},
		Targets:         cfg.Webhooks.Targets,
		Cooldown:        cfg.Cooldown(),
		ConsumerName:    "consumer-1",
		Logger:          logger,
		Verbose:         verbose,
		ClassThresholds: loadClassThresholds(logger),
	}
	worker := &webhook.Worker{
		Store:      st,
		Sender:     sender,
		MaxRetries: cfg.Webhooks.Retries(),
		Base:       cfg.RetryBase(),
		Interval:   time.Second,
		Logger:     logger,
		Verbose:    verbose,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go service.Run(ctx)
	go worker.Run(ctx)
	go expireLoop(ctx, st, cfg.IOCTTL(), cfg.EvidenceRetention(), cfg.Feeds.EvidenceMaxRows, logger)

	apiServer := &api.Server{
		Store:          st,
		Token:          token,
		Version:        version,
		MaxEDL:         cfg.Feeds.EDLMaxEntries,
		IOCTTL:         cfg.IOCTTL(),
		IOCNeverExpire: cfg.IOCNeverExpire(),
		SessionCleaner: func(ctx context.Context, ip, actorKey string) error {
			keys := []string{"sess:ip:" + ip}
			if addr, err := netip.ParseAddr(ip); err == nil {
				addr = addr.Unmap()
				if addr.Is6() && cfg.IPv6PrefixLen > 0 && cfg.IPv6PrefixLen < 128 {
					if prefix, err := addr.Prefix(cfg.IPv6PrefixLen); err == nil {
						keys = append(keys, "sess:ip:"+prefix.Masked().String())
					}
				}
			}
			if actorKey != "" {
				keys = append(keys, "sess:"+actorKey)
			}
			return redisClient.Del(ctx, keys...).Err()
		},
		StreamMetrics: service.Metrics,
		HuntMetrics:   service.HuntMetrics,
	}
	srv := &http.Server{
		Addr:              cfg.API.Listen,
		Handler:           apiServer.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		if cfg.IOCNeverExpire() {
			logger.Printf("listening on %s (version %s, ioc_ttl=never)", cfg.API.Listen, version)
		} else {
			logger.Printf("listening on %s (version %s, ioc_ttl=%dh)", cfg.API.Listen, version, cfg.Feeds.TTLHours())
		}
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("listen: %v", err)
		}
	}()

	sigch := make(chan os.Signal, 1)
	signal.Notify(sigch, syscall.SIGINT, syscall.SIGTERM)
	<-sigch
	cancel()
	shutdownCtx, done := context.WithTimeout(context.Background(), 8*time.Second)
	defer done()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("shutdown: %v", err)
	}
	redisClient.Close()
	logger.Print("stopped")
}

func expireLoop(ctx context.Context, st *store.Store, ttl, evidenceRetention time.Duration, evidenceMaxRows int, logger *log.Logger) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := st.ExpireWithOptions(ctx, ttl, evidenceRetention, evidenceMaxRows); err != nil && ctx.Err() == nil {
				logger.Printf("expire: %v", err)
			}
		}
	}
}

func runHealthCheck() int {
	url := envOr("IOC_HEALTH_URL", "http://127.0.0.1:9090/healthz")
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "health check failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "health check status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}
