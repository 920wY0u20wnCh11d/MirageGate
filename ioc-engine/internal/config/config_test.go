package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, "thresholds:\n  ip_cooldown_minutes: 30\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Thresholds.T1Score != 2 || cfg.Thresholds.T3MinTurns != 10 || cfg.Thresholds.T4MinTurns != 16 {
		t.Fatalf("unexpected defaults: %#v", cfg.Thresholds)
	}
	if cfg.T4Policy != "exploit_only" {
		t.Fatalf("unexpected T4 policy: %q", cfg.T4Policy)
	}
	if cfg.Cooldown() != 30*time.Minute {
		t.Fatalf("unexpected cooldown: %v", cfg.Cooldown())
	}
	if cfg.API.Listen != ":9090" || cfg.Feeds.EDLMaxEntries != 10000 {
		t.Fatalf("unexpected api/feed defaults: %#v %#v", cfg.API, cfg.Feeds)
	}
}

func TestRejectsInvalidT4Policy(t *testing.T) {
	_, err := Load(writeConfig(t, "t4_policy: persistence\n"))
	if err == nil {
		t.Fatal("expected invalid t4_policy to be rejected")
	}
}

func TestZeroCooldownIsPreserved(t *testing.T) {
	cfg, err := Load(writeConfig(t, "thresholds:\n  ip_cooldown_minutes: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cooldown() != 0 {
		t.Fatalf("expected zero cooldown, got %v", cfg.Cooldown())
	}
}

func TestRejectsPrivateWebhookTarget(t *testing.T) {
	for _, target := range []string{
		"http://127.0.0.1:9000/hook",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.1/hook",
		"ftp://example.com/hook",
		"http://user:pass@example.com/hook",
	} {
		body := "webhooks:\n  targets:\n    - " + target + "\n"
		if _, err := Load(writeConfig(t, body)); err == nil {
			t.Fatalf("expected target %q to be rejected", target)
		}
	}
}

func TestAllowsPrivateTargetsWhenExplicitlyEnabled(t *testing.T) {
	body := "webhooks:\n  allow_private_targets: true\n  targets:\n    - http://127.0.0.1:9999/hook\n"
	if _, err := Load(writeConfig(t, body)); err != nil {
		t.Fatalf("expected private target to be allowed in test mode: %v", err)
	}
}

func TestRejectsInvalidCIDR(t *testing.T) {
	if _, err := Load(writeConfig(t, "allowlist_cidrs:\n  - 10.0.0.0/33\n")); err == nil {
		t.Fatal("expected invalid CIDR to be rejected")
	}
}

func TestBasePathValidation(t *testing.T) {
	cfg, err := Load(writeConfig(t, "t4_policy: exploit_only\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BasePath != "/" {
		t.Fatalf("default base_path should be /, got %q", cfg.BasePath)
	}
	cfg, err = Load(writeConfig(t, "base_path: /staging/\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BasePath != "/staging" {
		t.Fatalf("trailing slash should normalize, got %q", cfg.BasePath)
	}
	for _, bad := range []string{"staging", "/a..b", "/staging;evil"} {
		if _, err := Load(writeConfig(t, "base_path: "+bad+"\n")); err == nil {
			t.Fatalf("expected base_path %q to be rejected", bad)
		}
	}
}

func TestHostGuardValidation(t *testing.T) {
	cfg, err := Load(writeConfig(t, "host_guard: enforce\nallowed_hosts:\n  - Decoy.Example.COM.\n  - 127.0.0.1\n  - decoy.example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HostGuard != "enforce" {
		t.Fatalf("host_guard should stay enforce, got %q", cfg.HostGuard)
	}
	if len(cfg.AllowedHosts) != 3 {
		t.Fatalf("expected 3 configured entries, got %#v", cfg.AllowedHosts)
	}

	// "off" is the documented .env spelling; YAML parsers may resolve it as a
	// boolean, so both spellings must normalize to the same mode.
	for _, body := range []string{"host_guard: off\n", "host_guard: disabled\n", "host_guard: false\n"} {
		cfg, err := Load(writeConfig(t, body))
		if err != nil {
			t.Fatalf("host_guard %q rejected: %v", body, err)
		}
		if cfg.HostGuard != "disabled" {
			t.Fatalf("host_guard %q should normalize to disabled, got %q", body, cfg.HostGuard)
		}
	}

	// An enforced but empty list is valid at config time: .env can supply the
	// hosts at runtime, and the edge fails closed when none are configured.
	if _, err := Load(writeConfig(t, "host_guard: enforce\nallowed_hosts: []\n")); err != nil {
		t.Fatalf("enforce with a runtime-supplied host list should load: %v", err)
	}

	if _, err := Load(writeConfig(t, "host_guard: strict\n")); err == nil {
		t.Fatal("expected invalid host_guard mode to be rejected")
	}
	for _, bad := range []string{
		"https://example.com",
		"*.example.com",
		"exa_mple.com",
		"-bad.example",
		"a..b",
		"example.com@evil",
		"[::1]",
	} {
		body := fmt.Sprintf("allowed_hosts:\n  - %q\n", bad)
		if _, err := Load(writeConfig(t, body)); err == nil {
			t.Fatalf("expected allowed_hosts entry %q to be rejected", bad)
		}
	}
}

func TestMaxRetriesDefaultAndExplicitZero(t *testing.T) {
	cfg, err := Load(writeConfig(t, "webhooks:\n  timeout_seconds: 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Webhooks.Retries() != 5 {
		t.Fatalf("unset max_retries should default to 5, got %d", cfg.Webhooks.Retries())
	}
	cfg, err = Load(writeConfig(t, "webhooks:\n  max_retries: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Webhooks.Retries() != 0 {
		t.Fatalf("explicit max_retries: 0 must be preserved, got %d", cfg.Webhooks.Retries())
	}
	if _, err := Load(writeConfig(t, "webhooks:\n  max_retries: 21\n")); err == nil {
		t.Fatal("expected out-of-range max_retries to be rejected")
	}
}
