package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/mitigation"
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
