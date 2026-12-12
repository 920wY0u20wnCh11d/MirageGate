// Package config loads the read-only MirageGate configuration.
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// basePathRe mirrors the edge Lua validator (utils/path.lua) exactly.
var basePathRe = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$`)

// Host guard validators mirror edge/lua/utils/host.lua and the Python renderer.
var (
	hostLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	hostPortRe  = regexp.MustCompile(`^([^:]+):([0-9]{1,5})$`)
)

func normalizeAllowedHost(raw string) (string, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" || strings.Contains(value, ",") {
		return "", false
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return "", false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	if match := hostPortRe.FindStringSubmatch(value); match != nil {
		value = match[1]
	}
	value = strings.TrimSuffix(value, ".")
	if value == "" || len(value) > 253 {
		return "", false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || !hostLabelRe.MatchString(label) {
			return "", false
		}
	}
	return value, true
}

type Thresholds struct {
	T1Score           int `yaml:"t1_score"`
	T1MinSignals      int `yaml:"t1_min_signals"`
	T2Score           int `yaml:"t2_score"`
	T3Score           int `yaml:"t3_score"`
	T3MinSignals      int `yaml:"t3_min_signals"`
	T3MinTurns        int `yaml:"t3_min_turns"`
	T4MinTurns        int `yaml:"t4_min_turns"`
	SessionTTLSeconds int `yaml:"session_ttl_seconds"`
	CadenceWindowSecs int `yaml:"cadence_window_seconds"`
	CadenceThreshold  int `yaml:"cadence_threshold"`
	TarpitT1MinMS     int `yaml:"tarpit_t1_min_ms"`
	TarpitT1MaxMS     int `yaml:"tarpit_t1_max_ms"`
	TarpitT3Chunks    int `yaml:"tarpit_t3_chunks"`
	TarpitT3ChunkMS   int `yaml:"tarpit_t3_chunk_ms"`
	IPCooldownMinutes int `yaml:"ip_cooldown_minutes"`
}

type Webhooks struct {
	Targets        []string `yaml:"targets"`
	TimeoutSeconds int      `yaml:"timeout_seconds"`
	// Pointer so an explicit 0 ("no retries") is distinguishable from unset.
	MaxRetries          *int `yaml:"max_retries"`
	RetryBaseSeconds    int  `yaml:"retry_base_seconds"`
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
}

// Retries resolves the configured retry count (default 5 when unset).
func (w Webhooks) Retries() int {
	if w.MaxRetries == nil {
		return 5
	}
	return *w.MaxRetries
}

type Feeds struct {
	IOCTTLHours   int `yaml:"ioc_ttl_hours"`
	EDLMaxEntries int `yaml:"edl_max_entries"`
}

type API struct {
	Listen string `yaml:"listen"`
}

type Config struct {
	Thresholds     Thresholds `yaml:"thresholds"`
	AllowlistCIDRs []string   `yaml:"allowlist_cidrs"`
	CrawlerAllow   []string   `yaml:"crawler_allowlist"`
	TrustProxy     []string   `yaml:"trust_proxy_cidrs"`
	T4Policy       string     `yaml:"t4_policy"`
	PivotPrefixes  []string   `yaml:"pivot_prefixes"`
	BasePath       string     `yaml:"base_path"`
	HostGuard      string     `yaml:"host_guard"`
	AllowedHosts   []string   `yaml:"allowed_hosts"`
	ExitURL        string     `yaml:"exit_url"`
	Webhooks       Webhooks   `yaml:"webhooks"`
	Feeds          Feeds      `yaml:"feeds"`
	API            API        `yaml:"api"`
}

func Load(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	applyDefaults(&cfg)
	if err := applyEnvOverrides(&cfg); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// applyEnvOverrides lets a deployment tune retention from .env (passed by
// compose) without editing the read-only YAML. Empty/unset variables keep the
// YAML value or the built-in default, so existing installs are unchanged.
func applyEnvOverrides(c *Config) error {
	if raw, ok := os.LookupEnv("MIRAGE_IOC_TTL_HOURS"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("MIRAGE_IOC_TTL_HOURS: %w", err)
		}
		c.Feeds.IOCTTLHours = n
	}
	if raw, ok := os.LookupEnv("MIRAGE_EDL_MAX_ENTRIES"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("MIRAGE_EDL_MAX_ENTRIES: %w", err)
		}
		c.Feeds.EDLMaxEntries = n
	}
	if raw, ok := os.LookupEnv("MIRAGE_IP_COOLDOWN_MINUTES"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("MIRAGE_IP_COOLDOWN_MINUTES: %w", err)
		}
		c.Thresholds.IPCooldownMinutes = n
	}
	return nil
}

func applyDefaults(c *Config) {
	t := &c.Thresholds
	if t.T1Score == 0 {
		t.T1Score = 2
	}
	if t.T1MinSignals == 0 {
		t.T1MinSignals = 2
	}
	if t.T2Score == 0 {
		t.T2Score = 3
	}
	if t.T3Score == 0 {
		t.T3Score = 6
	}
	if t.T3MinSignals == 0 {
		t.T3MinSignals = 3
	}
	if t.T3MinTurns == 0 {
		t.T3MinTurns = 10
	}
	if t.T4MinTurns == 0 {
		t.T4MinTurns = 16
	}
	if t.SessionTTLSeconds == 0 {
		t.SessionTTLSeconds = 3600
	}
	if t.CadenceWindowSecs == 0 {
		t.CadenceWindowSecs = 10
	}
	if t.CadenceThreshold == 0 {
		t.CadenceThreshold = 8
	}
	if t.TarpitT1MinMS == 0 {
		t.TarpitT1MinMS = 200
	}
	if t.TarpitT1MaxMS == 0 {
		t.TarpitT1MaxMS = 800
	}
	if t.TarpitT3Chunks == 0 {
		t.TarpitT3Chunks = 4
	}
	if t.TarpitT3ChunkMS == 0 {
		t.TarpitT3ChunkMS = 1000
	}
	if c.T4Policy == "" {
		c.T4Policy = "exploit_only"
	}
	if c.HostGuard == "" {
		c.HostGuard = "enforce"
	}
	c.HostGuard = strings.ToLower(strings.TrimSpace(c.HostGuard))
	switch c.HostGuard {
	case "off", "false", "no":
		c.HostGuard = "disabled"
	case "on", "true", "yes":
		c.HostGuard = "enforce"
	}
	if c.BasePath == "" {
		c.BasePath = "/"
	}
	c.BasePath = strings.TrimSuffix(c.BasePath, "/")
	if c.BasePath == "" {
		c.BasePath = "/"
	}

	// ip_cooldown_minutes is intentionally not defaulted: 0 is a valid
	// test-only value. Shipped production config sets 30 explicitly.

	if c.Webhooks.TimeoutSeconds == 0 {
		c.Webhooks.TimeoutSeconds = 5
	}
	if c.Webhooks.RetryBaseSeconds == 0 {
		c.Webhooks.RetryBaseSeconds = 5
	}
	if c.Feeds.IOCTTLHours == 0 {
		c.Feeds.IOCTTLHours = 24
	}
	if c.Feeds.EDLMaxEntries == 0 {
		c.Feeds.EDLMaxEntries = 10000
	}
	if c.API.Listen == "" {
		c.API.Listen = ":9090"
	}
}

func (c Config) Validate() error {
	for _, cidr := range append(append([]string{}, c.AllowlistCIDRs...), c.TrustProxy...) {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
	}
	for _, raw := range c.Webhooks.Targets {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid webhook target %q: %w", raw, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("webhook target %q must use http or https", raw)
		}
		if u.Host == "" || u.User != nil {
			return fmt.Errorf("webhook target %q must have a host and no userinfo", raw)
		}
		if !c.Webhooks.AllowPrivateTargets {
			if addr, err := netip.ParseAddr(u.Hostname()); err == nil && isBlocked(addr) {
				return fmt.Errorf("webhook target %q resolves to a blocked address", raw)
			}
		}
	}
	if c.Webhooks.TimeoutSeconds < 1 || c.Webhooks.TimeoutSeconds > 120 {
		return fmt.Errorf("webhook timeout_seconds must be between 1 and 120")
	}
	if retries := c.Webhooks.Retries(); retries < 0 || retries > 20 {
		return fmt.Errorf("webhook max_retries must be between 0 and 20")
	}
	switch c.T4Policy {
	case "exploit_only", "volume":
	default:
		return fmt.Errorf("t4_policy must be exploit_only or volume")
	}
	switch c.HostGuard {
	case "enforce", "disabled":
	default:
		return fmt.Errorf("host_guard must be enforce or disabled (got %q)", c.HostGuard)
	}
	if len(c.AllowedHosts) > 64 {
		return fmt.Errorf("allowed_hosts supports at most 64 entries")
	}
	for _, raw := range c.AllowedHosts {
		if _, ok := normalizeAllowedHost(raw); !ok {
			return fmt.Errorf(
				"allowed_hosts entry %q must be an exact hostname (no scheme, path, wildcard or IPv6 literal)",
				raw,
			)
		}
	}
	if c.BasePath != "/" {
		if len(c.BasePath) > 64 || strings.Contains(c.BasePath, "..") || !basePathRe.MatchString(c.BasePath) {
			return fmt.Errorf("base_path must be / or a clean URL path prefix like /staging (got %q)", c.BasePath)
		}
	}
	if c.Feeds.IOCTTLHours < 1 || c.Feeds.IOCTTLHours > 8760 {
		return fmt.Errorf("ioc_ttl_hours must be between 1 and 8760")
	}
	if c.Thresholds.IPCooldownMinutes < 0 {
		return fmt.Errorf("ip_cooldown_minutes must be >= 0")
	}
	if c.Feeds.EDLMaxEntries < 1 || c.Feeds.EDLMaxEntries > 1000000 {
		return fmt.Errorf("edl_max_entries must be between 1 and 1000000")
	}
	if c.Thresholds.T3MinTurns < 1 || c.Thresholds.T4MinTurns <= c.Thresholds.T3MinTurns {
		return fmt.Errorf("tier turn thresholds are inconsistent")
	}
	return nil
}

func isBlocked(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast()
}

func (c Config) Cooldown() time.Duration {
	return time.Duration(c.Thresholds.IPCooldownMinutes) * time.Minute
}

func (c Config) WebhookTimeout() time.Duration {
	return time.Duration(c.Webhooks.TimeoutSeconds) * time.Second
}

func (c Config) RetryBase() time.Duration {
	return time.Duration(c.Webhooks.RetryBaseSeconds) * time.Second
}

func (c Config) IOCTTL() time.Duration {
	return time.Duration(c.Feeds.IOCTTLHours) * time.Hour
}
