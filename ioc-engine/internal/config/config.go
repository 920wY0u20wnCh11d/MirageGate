package config

import (
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Thresholds struct {
		IPCooldownMinutes int `yaml:"ip_cooldown_minutes"`
	} `yaml:"thresholds"`
	Webhooks struct {
		Targets        []string `yaml:"targets"`
		TimeoutSeconds int      `yaml:"timeout_seconds"`
	} `yaml:"webhooks"`
	Feeds struct {
		IOCTTLHours int `yaml:"ioc_ttl_hours"`
	} `yaml:"feeds"`
}

func Load(path string) (Config, error) {
	cfg := Config{}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Thresholds.IPCooldownMinutes == 0 {
		cfg.Thresholds.IPCooldownMinutes = 30
	}
	if cfg.Webhooks.TimeoutSeconds == 0 {
		cfg.Webhooks.TimeoutSeconds = 5
	}
	if cfg.Feeds.IOCTTLHours == 0 {
		cfg.Feeds.IOCTTLHours = 24
	}
	return cfg, nil
}

func (c Config) Cooldown() time.Duration {
	return time.Duration(c.Thresholds.IPCooldownMinutes) * time.Minute
}
