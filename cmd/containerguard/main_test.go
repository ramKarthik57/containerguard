package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/policy"
)

func TestStartupAuditLockPersistsAcrossReload(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "policy.yaml")

	yaml1 := `
version: "v2"
daemon:
  metrics_interval: 5s
  pending_ttl: 2s
  ringbuf_size_kb: 4096
mitigation:
  enabled: true
  mode: "enforce"
  default_action: "kill"
  allowed_targets: ["cg-lab-test"]
rules:
  - id: "CG-RULE-002"
    name: "Writable Exec"
    severity: "HIGH"
    enabled: true
    mitigation_action: "kill"
    conditions:
      path_prefixes: ["/tmp/"]
      container_only: true
`
	if err := os.WriteFile(cfgPath, []byte(yaml1), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	mgr, activeCfg, auditLocked, err := loadAndValidatePolicy(cfgPath, "audit", "", "", "", 16384, 2*time.Second)
	if err != nil {
		t.Fatalf("loadAndValidatePolicy failed: %v", err)
	}
	defer mgr.Close()

	if !auditLocked || activeCfg.Mitigation.Mode != "audit" {
		t.Fatalf("expected auditLocked=true and Mode=audit, got locked=%v mode=%s", auditLocked, activeCfg.Mitigation.Mode)
	}

	lineageTracker := lineage.NewLineageTracker(100, 1*time.Minute)
	detEngine := detection.NewEngine(lineageTracker)
	detEngine.ConfigureFromPolicy(activeCfg)
	mitigEngine := mitigation.NewEngine(activeCfg.Mitigation)

	registerPolicyReloadHook(mgr, detEngine, mitigEngine, auditLocked)

	// Reload config that still asks for mode: enforce
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	if mitigEngine.Mode() != "audit" {
		t.Fatalf("startup audit lock violated after reload! expected 'audit', got %q", mitigEngine.Mode())
	}
}

func TestDefaultAuditConfigRemainsLockedAcrossReloadWithoutCLIFlag(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "policy.yaml")

	auditYAML := `
version: "v2"
daemon:
  metrics_interval: 5s
  pending_ttl: 2s
  ringbuf_size_kb: 4096
mitigation:
  enabled: true
  mode: "audit"
  default_action: "alert"
export:
  prometheus:
    enabled: true
    listen_addr: "127.0.0.1:19115"
rules:
  - id: "CG-RULE-002"
    name: "Writable Exec"
    severity: "HIGH"
    enabled: true
    mitigation_action: "kill"
    conditions:
      path_prefixes: ["/tmp/"]
      container_only: true
`
	if err := os.WriteFile(cfgPath, []byte(auditYAML), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	// Start with NO -mode CLI flag (mitigationMode == "") against default audit YAML
	mgr, activeCfg, auditLocked, err := loadAndValidatePolicy(cfgPath, "", "", "", "", 16384, 2*time.Second)
	if err != nil {
		t.Fatalf("loadAndValidatePolicy failed: %v", err)
	}
	defer mgr.Close()

	if !auditLocked || activeCfg.Mitigation.Mode != "audit" {
		t.Fatalf("expected auditLocked=true even without -mode flag, got auditLocked=%v mode=%q", auditLocked, activeCfg.Mitigation.Mode)
	}

	lineageTracker := lineage.NewLineageTracker(100, 1*time.Minute)
	detEngine := detection.NewEngine(lineageTracker)
	detEngine.ConfigureFromPolicy(activeCfg)
	mitigEngine := mitigation.NewEngine(activeCfg.Mitigation)
	registerPolicyReloadHook(mgr, detEngine, mitigEngine, auditLocked)

	// Reload config attempting to escalate to mode: enforce
	enforceYAML := `
version: "v2"
daemon:
  metrics_interval: 5s
  pending_ttl: 2s
  ringbuf_size_kb: 4096
mitigation:
  enabled: true
  mode: "enforce"
  default_action: "kill"
  allowed_targets: ["cg-lab-test"]
export:
  prometheus:
    enabled: true
    listen_addr: "127.0.0.1:19115"
rules:
  - id: "CG-RULE-002"
    name: "Writable Exec"
    severity: "HIGH"
    enabled: true
    mitigation_action: "kill"
    conditions:
      path_prefixes: ["/tmp/"]
      container_only: true
`
	if err := os.WriteFile(cfgPath, []byte(enforceYAML), 0644); err != nil {
		t.Fatalf("WriteFile enforceYAML failed: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	if mitigEngine.Mode() != "audit" {
		t.Fatalf("audit lock MUST stay enforced after reload without CLI flag; got mode=%q", mitigEngine.Mode())
	}
}

func TestLoadPolicyRejectsInvalidModeAndInvalidFile(t *testing.T) {
	if _, _, _, err := loadAndValidatePolicy("configs/containerguard.yaml", "bogus", "", "", "", 16384, 2*time.Second); err == nil {
		t.Errorf("expected invalid -mode 'bogus' to fail")
	}

	tmpDir := t.TempDir()
	badCfg := filepath.Join(tmpDir, "bad.yaml")
	_ = os.WriteFile(badCfg, []byte("mitigation:\n  mode: enforce\n"), 0644)
	if _, _, _, err := loadAndValidatePolicy(badCfg, "", "", "", "", 16384, 2*time.Second); err == nil {
		t.Errorf("expected invalid config file (enforce without allowlist) to fail")
	}
}

func TestPrepareExclusiveResourcePathsGuardsHistoricalEvidence(t *testing.T) {
	tmp := t.TempDir()
	basePolicy := policy.DefaultConfig()
	existingDB := filepath.Join(tmp, "existing.db")
	_ = os.WriteFile(existingDB, []byte("old"), 0644)
	basePolicy.Export.SQLite.Path = existingDB

	// 1. Direct invocation refusing pre-existing SQLite database and ALL pre-existing JSONL paths
	if _, err := prepareExclusiveResourcePaths(basePolicy, true, time.Second, "g2_test_1", "", filepath.Join(tmp, "res.jsonl"), ""); err == nil {
		t.Fatalf("expected prepareExclusiveResourcePaths to refuse pre-existing SQLite DB")
	}
	for _, field := range []string{"events", "alerts", "mitigations", "correlations"} {
		cfgX := policy.DefaultConfig()
		cfgX.Export.SQLite.Path = filepath.Join(tmp, "fresh_"+field+".db")
		existingLog := filepath.Join(tmp, "existing_"+field+".jsonl")
		_ = os.WriteFile(existingLog, []byte("{}\n"), 0644)
		switch field {
		case "events":
			cfgX.Export.JSONL.EventsLog = existingLog
			cfgX.Export.JSONL.AlertsLog = filepath.Join(tmp, "fresh_a.jsonl")
			cfgX.Export.JSONL.MitigationsLog = filepath.Join(tmp, "fresh_m.jsonl")
		case "alerts":
			cfgX.Export.JSONL.EventsLog = filepath.Join(tmp, "fresh_e.jsonl")
			cfgX.Export.JSONL.AlertsLog = existingLog
			cfgX.Export.JSONL.MitigationsLog = filepath.Join(tmp, "fresh_m.jsonl")
		case "mitigations":
			cfgX.Export.JSONL.EventsLog = filepath.Join(tmp, "fresh_e.jsonl")
			cfgX.Export.JSONL.AlertsLog = filepath.Join(tmp, "fresh_a.jsonl")
			cfgX.Export.JSONL.MitigationsLog = existingLog
		case "correlations":
			cfgX.Export.JSONL.EventsLog = filepath.Join(tmp, "fresh_e.jsonl")
			cfgX.Export.JSONL.AlertsLog = filepath.Join(tmp, "fresh_a.jsonl")
			cfgX.Export.JSONL.MitigationsLog = filepath.Join(tmp, "fresh_m.jsonl")
			cfgX.Export.JSONL.CorrelationsLog = existingLog
		}
		if _, err := prepareExclusiveResourcePaths(cfgX, true, time.Second, "g3_excl_"+field, "", "", ""); err == nil {
			t.Fatalf("expected prepareExclusiveResourcePaths to refuse pre-existing %s JSONL", field)
		}
	}

	// Positive resource bounds required when RequireBounds or Correlation.Enabled
	cfgUnbounded := policy.DefaultConfig()
	cfgUnbounded.Resource.RequireBounds = true
	if _, err := prepareExclusiveResourcePaths(cfgUnbounded, true, time.Second, "g3_unbounded", filepath.Join(tmp, "runs_ub"), "", ""); err == nil {
		t.Fatalf("expected unbounded resource config with RequireBounds=true to fail validation")
	}

	// 2. Exclusive -run-dir creates brand-new isolated paths and rejects second reuse of same run_id
	cfg2 := policy.DefaultConfig()
	runsBase := filepath.Join(tmp, "runs")
	enabled, err := prepareExclusiveResourcePaths(cfg2, true, time.Second, "g2_excl_1", runsBase, "", "")
	if err != nil || !enabled {
		t.Fatalf("expected exclusive -run-dir setup to succeed, got enabled=%v err=%v", enabled, err)
	}
	if !strings.Contains(cfg2.Export.SQLite.Path, "g2_excl_1") || !strings.Contains(cfg2.Export.JSONL.ResourcesLog, "g2_excl_1") {
		t.Fatalf("expected run-scoped DB and JSONL paths, got sqlite=%s res=%s", cfg2.Export.SQLite.Path, cfg2.Export.JSONL.ResourcesLog)
	}
	if _, err := prepareExclusiveResourcePaths(policy.DefaultConfig(), true, time.Second, "g2_excl_1", runsBase, "", ""); err == nil {
		t.Fatalf("expected second run reusing g2_excl_1 in same -run-dir to fail closed")
	}
	if _, err := prepareExclusiveResourcePaths(policy.DefaultConfig(), true, 50*time.Millisecond, "g2_bad_int", runsBase, "", ""); err == nil {
		t.Fatalf("expected out-of-bounds resource interval (50ms) to fail validation")
	}
}
