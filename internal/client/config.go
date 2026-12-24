package client

import (
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
)

const (
	DefaultCheckinInterval   = time.Hour
	DefaultInventoryInterval = 6 * time.Hour
	MinCheckinInterval       = 15 * time.Minute
	MaxCheckinInterval       = 24 * time.Hour
	MinInventoryInterval     = time.Hour
	MaxInventoryInterval     = 7 * 24 * time.Hour
)

// Config is all the server can change: two intervals, each kept within bounds, the rules it turns off and the paths
// it excepts from them. It holds no command, rule content or collection setting, so the server cannot make the agent
// run or gather anything new.
type Config struct {
	CheckinInterval   time.Duration
	InventoryInterval time.Duration
	DisabledRules     []string
	RuleExceptions    []rules.Exception
}

type wireConfig struct {
	CheckinIntervalSeconds   float64           `json:"checkin_interval_seconds"`
	InventoryIntervalSeconds float64           `json:"inventory_interval_seconds"`
	DisabledRules            []string          `json:"disabled_rules"`
	RuleExceptions           []rules.Exception `json:"rule_exceptions"`
}

func DefaultConfig() Config {
	return Config{CheckinInterval: DefaultCheckinInterval, InventoryInterval: DefaultInventoryInterval}
}

func bounded(seconds float64, fallback time.Duration, low time.Duration, high time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	if seconds >= high.Seconds() {
		return high
	}
	return max(time.Duration(seconds*float64(time.Second)), low)
}

func (w wireConfig) config() Config {
	return Config{
		CheckinInterval:   bounded(w.CheckinIntervalSeconds, DefaultCheckinInterval, MinCheckinInterval, MaxCheckinInterval),
		InventoryInterval: bounded(w.InventoryIntervalSeconds, DefaultInventoryInterval, MinInventoryInterval, MaxInventoryInterval),
		DisabledRules:     w.DisabledRules,
		RuleExceptions:    w.RuleExceptions,
	}
}
