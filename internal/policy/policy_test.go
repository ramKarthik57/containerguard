package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPolicyDefaultConfigIsAuditOnly(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Mitigation.Mode != "audit" {
		t.Fatalf("DefaultConfig mitigation.mode must be 'audit', got %q", cfg.Mitigation.Mode)
	}
	if cfg.Mitigation.DefaultAction != "alert" {
		t.Fatalf("DefaultConfig default_action must be 'alert', got %q", cfg.Mitigation.DefaultAction)
	}
	if cfg.Mitigation.AllowCgroupKillEscalation {
		t.Fatalf("DefaultConfig allow_cgroup_kill_escalation must be false")
	}
	if len(cfg.Mitigation.AllowedTargets) != 0 {
		t.Fatalf("DefaultConfig allowed_targets must be empty")
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("DefaultConfig must pass Validate: %v", err)
	}
}

func TestShippedConfigIsAuditOnlyAndValid(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "containerguard.yaml")
	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("shipped config %s failed LoadFile/Validate: %v", cfgPath, err)
	}
	if cfg.Mitigation.Mode != "audit" {
		t.Fatalf("shipped config mitigation.mode must default to 'audit', got %q", cfg.Mitigation.Mode)
	}
	if cfg.Export.Prometheus.ListenAddr != "127.0.0.1:9115" {
		t.Fatalf("shipped config prometheus.listen_addr must default to loopback 127.0.0.1:9115, got %q", cfg.Export.Prometheus.ListenAddr)
	}
	if cfg.Mitigation.AllowCgroupKillEscalation {
		t.Fatalf("shipped config allow_cgroup_kill_escalation must default to false")
	}
	if len(cfg.Rules) != 7 {
		t.Fatalf("expected 7 rules in shipped config, got %d", len(cfg.Rules))
	}
}

func TestPolicyLoadAndValidate(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.yaml")

	yamlContent := `
version: "v2"
daemon:
  metrics_interval: 10s
  pending_ttl: 3s
  ringbuf_size_kb: 8192
  log_level: "debug"
mitigation:
  enabled: true
  mode: "enforce"
  default_action: "kill"
  cooldown: 2s
  allow_cgroup_kill_escalation: false
  allowed_targets: ["cg-lab-victim"]
export:
  jsonl:
    events_log: "test_events.jsonl"
    alerts_log: "test_alerts.jsonl"
    mitigations_log: "test_mitigations.jsonl"
  prometheus:
    enabled: true
    listen_addr: "127.0.0.1:9999"
    path: "/metrics"
rules:
  - id: "CG-RULE-001"
    name: "Privileged Breakout"
    severity: "CRITICAL"
    enabled: true
    mitigation_action: "kill"
    conditions:
      match_binaries: ["nsenter", "unshare"]
      container_only: true
`
	if err := os.WriteFile(cfgFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("Failed to write test config: %v", err)
	}

	mgr, err := NewManager(cfgFile)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer mgr.Close()

	cfg := mgr.Get()
	if cfg.Daemon.RingbufSizeKB != 8192 {
		t.Errorf("Expected RingbufSizeKB 8192, got %d", cfg.Daemon.RingbufSizeKB)
	}
	if cfg.Daemon.PendingTTL != 3*time.Second {
		t.Errorf("Expected PendingTTL 3s, got %v", cfg.Daemon.PendingTTL)
	}
	if len(cfg.Rules) != 1 {
		t.Fatalf("Expected 1 rule, got %d", len(cfg.Rules))
	}
	if cfg.Rules[0].ID != "CG-RULE-001" {
		t.Errorf("Expected rule ID CG-RULE-001, got %s", cfg.Rules[0].ID)
	}
}

func TestPolicyValidateStrictEnumsAndAllowlist(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"invalid_mode", func(c *Config) { c.Mitigation.Mode = "permissive" }},
		{"uppercase_mode", func(c *Config) { c.Mitigation.Mode = "ENFORCE" }},
		{"invalid_default_action", func(c *Config) { c.Mitigation.DefaultAction = "terminate" }},
		{"negative_cooldown", func(c *Config) { c.Mitigation.Cooldown = -1 * time.Second }},
		{"enforce_without_allowlist", func(c *Config) {
			c.Mitigation.Mode = "enforce"
			c.Mitigation.AllowedTargets = nil
		}},
		{"enforce_with_host_allowlist", func(c *Config) {
			c.Mitigation.Mode = "enforce"
			c.Mitigation.AllowedTargets = []string{"host"}
		}},
		{"enforce_with_wildcard_allowlist", func(c *Config) {
			c.Mitigation.Mode = "enforce"
			c.Mitigation.AllowedTargets = []string{"*"}
		}},
		{"invalid_rule_severity", func(c *Config) {
			c.Rules = []RuleDefinition{{
				ID: "R1", Severity: "EXTREME", Enabled: true,
				Conditions: RuleConditions{MatchBinaries: []string{"nmap"}},
			}}
		}},
		{"invalid_rule_action", func(c *Config) {
			c.Rules = []RuleDefinition{{
				ID: "R1", Severity: "HIGH", MitigationAction: "drop", Enabled: true,
				Conditions: RuleConditions{MatchBinaries: []string{"nmap"}},
			}}
		}},
		{"duplicate_rule_id", func(c *Config) {
			c.Rules = []RuleDefinition{
				{ID: "R1", Severity: "HIGH", Enabled: false},
				{ID: "R1", Severity: "LOW", Enabled: false},
			}
		}},
		{"enabled_rule_no_conditions", func(c *Config) {
			c.Rules = []RuleDefinition{{ID: "R1", Severity: "HIGH", Enabled: true}}
		}},
		{"prometheus_wildcard_bind", func(c *Config) {
			c.Export.Prometheus.Enabled = true
			c.Export.Prometheus.ListenAddr = ":9115"
		}},
		{"prometheus_non_local_bind", func(c *Config) {
			c.Export.Prometheus.Enabled = true
			c.Export.Prometheus.ListenAddr = "0.0.0.0:9115"
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(cfg)
			if err := Validate(cfg); err == nil {
				t.Fatalf("expected Validate to fail for %s, but it succeeded", tc.name)
			}
		})
	}
}

func TestPolicyDynamicReloadAndInvalidRetention(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.yaml")

	yaml1 := `
version: "v2"
daemon:
  ringbuf_size_kb: 4096
  pending_ttl: 1s
rules:
  - id: "CG-RULE-001"
    severity: "CRITICAL"
`
	if err := os.WriteFile(cfgFile, []byte(yaml1), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	mgr, err := NewManager(cfgFile)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer mgr.Close()

	reloadCount := 0
	mgr.OnReload(func(oldCfg, newCfg *Config) {
		reloadCount++
	})

	// 1. Valid reload succeeds
	yaml2 := `
version: "v2"
daemon:
  ringbuf_size_kb: 16384
  pending_ttl: 1s
rules:
  - id: "CG-RULE-001"
    severity: "CRITICAL"
  - id: "CG-RULE-002"
    severity: "HIGH"
`
	if err := os.WriteFile(cfgFile, []byte(yaml2), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if reloadCount != 1 || len(mgr.Get().Rules) != 2 {
		t.Fatalf("expected 1 reload and 2 rules, got count=%d rules=%d", reloadCount, len(mgr.Get().Rules))
	}

	// 2. Invalid reload (e.g. enforce without allowlist or bad YAML) MUST fail and retain yaml2
	badYaml := `
version: "v2"
mitigation:
  mode: "enforce"
  default_action: "kill"
daemon:
  ringbuf_size_kb: 16384
  pending_ttl: 1s
`
	if err := os.WriteFile(cfgFile, []byte(badYaml), 0644); err != nil {
		t.Fatalf("WriteFile badYaml failed: %v", err)
	}
	if err := mgr.Reload(); err == nil {
		t.Fatalf("expected invalid reload to return error")
	}
	if reloadCount != 1 {
		t.Errorf("OnReload callback must NOT fire on invalid reload (got count=%d)", reloadCount)
	}
	retained := mgr.Get()
	if retained.Mitigation.Mode != "audit" || len(retained.Rules) != 2 || retained.Daemon.RingbufSizeKB != 16384 {
		t.Errorf("expected previous valid config to remain intact after failed reload, got mode=%s rules=%d",
			retained.Mitigation.Mode, len(retained.Rules))
	}
}
