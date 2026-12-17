package detection

import (
	"path/filepath"
	"testing"
	"time"

	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/telemetry"
)

func TestDetectionRules(t *testing.T) {
	tracker := lineage.NewLineageTracker(100, 1*time.Minute)
	engine := NewEngine(tracker)

	// 1. Host confirmed event executing nsenter should NOT trigger container breakout alert
	hostEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionHostConfirmed,
		Filename:      "/usr/bin/nsenter",
		Comm:          "nsenter",
		SeqNum:        1,
		CapturedAt:    time.Now(),
		ContainerID:   "host",
		ContainerName: "HOST",
	}
	alerts := engine.Evaluate(hostEv)
	if len(alerts) != 0 {
		t.Errorf("expected 0 alerts for host event, got %d", len(alerts))
	}

	// 2. Container event executing nsenter SHOULD trigger CRITICAL alert (Rule 001)
	contEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/usr/bin/nsenter",
		Comm:          "nsenter",
		SeqNum:        2,
		CapturedAt:    time.Now(),
		CgroupID:      400,
		TGID:          1234,
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	tracker.RecordExec(contEv)
	alerts = engine.Evaluate(contEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for container nsenter, got %d", len(alerts))
	}
	if alerts[0].Severity != SeverityCritical {
		t.Errorf("expected CRITICAL severity, got %s", alerts[0].Severity)
	}
	if len(alerts[0].MitreTechniques) == 0 {
		t.Errorf("expected MITRE ATT&CK techniques, got none")
	}

	// 3. Container executing script from /tmp (Rule 002)
	tmpEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/tmp/exploit.sh",
		Comm:          "exploit.sh",
		SeqNum:        3,
		CapturedAt:    time.Now(),
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	alerts = engine.Evaluate(tmpEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for /tmp execution, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CG-RULE-002" {
		t.Errorf("expected rule CG-RULE-002, got %s", alerts[0].RuleID)
	}

	// 4. Container executing /bin/sh triggers CG-RULE-003
	shEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/bin/sh",
		Comm:          "sh",
		SeqNum:        4,
		CapturedAt:    time.Now(),
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	alerts = engine.Evaluate(shEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for /bin/sh execution, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CG-RULE-003" {
		t.Errorf("expected rule CG-RULE-003, got %s", alerts[0].RuleID)
	}

	// 5. Setuid execution triggers CG-RULE-004
	setuidEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/usr/bin/passwd",
		Comm:          "passwd",
		SeqNum:        5,
		CapturedAt:    time.Now(),
		UID:           1000,
		EUID:          0,
		SetuidExec:    true,
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	alerts = engine.Evaluate(setuidEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for setuid execution, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CG-RULE-004" {
		t.Errorf("expected rule CG-RULE-004, got %s", alerts[0].RuleID)
	}

	// 6. Fileless execution triggers CG-RULE-005
	filelessEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "memfd:payload",
		Comm:          "payload",
		SeqNum:        6,
		CapturedAt:    time.Now(),
		AtEmptyPath:   true,
		AtFlags:       0x1000,
		Dfd:           5,
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	alerts = engine.Evaluate(filelessEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for fileless execution, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CG-RULE-005" {
		t.Errorf("expected rule CG-RULE-005, got %s", alerts[0].RuleID)
	}

	// 7. Reconnaissance triggers CG-RULE-006
	reconEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/usr/bin/nmap",
		Comm:          "nmap",
		SeqNum:        7,
		CapturedAt:    time.Now(),
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	alerts = engine.Evaluate(reconEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for nmap execution, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CG-RULE-006" {
		t.Errorf("expected rule CG-RULE-006, got %s", alerts[0].RuleID)
	}

	// 8. Defense evasion triggers CG-RULE-007
	evasionEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/usr/bin/shred",
		Comm:          "shred",
		SeqNum:        8,
		CapturedAt:    time.Now(),
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}
	alerts = engine.Evaluate(evasionEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert for shred execution, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CG-RULE-007" {
		t.Errorf("expected rule CG-RULE-007, got %s", alerts[0].RuleID)
	}
}

func TestConfigureFromPolicy(t *testing.T) {
	tracker := lineage.NewLineageTracker(100, 1*time.Minute)
	engine := NewEngine(tracker)

	cfg := &policy.Config{
		Rules: []policy.RuleDefinition{
			{
				ID:               "CUSTOM-001",
				Name:             "Custom Cryptominer Detect",
				Description:      "Detects xmrig miner",
				Severity:         "CRITICAL",
				Enabled:          true,
				MitigationAction: "kill",
				MitreAttack:      []string{"T1496"},
				Conditions: policy.RuleConditions{
					MatchBinaries: []string{"xmrig", "minerd"},
					ContainerOnly: true,
				},
			},
		},
	}

	engine.ConfigureFromPolicy(cfg)

	minerEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		Filename:      "/opt/xmrig",
		Comm:          "xmrig",
		SeqNum:        10,
		CapturedAt:    time.Now(),
		ContainerID:   "cont-target",
		ContainerName: "target-container",
	}

	alerts := engine.Evaluate(minerEv)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert from custom policy rule, got %d", len(alerts))
	}
	if alerts[0].RuleID != "CUSTOM-001" {
		t.Errorf("expected CUSTOM-001, got %s", alerts[0].RuleID)
	}
	if alerts[0].MitigationAction != "kill" {
		t.Errorf("expected kill action, got %s", alerts[0].MitigationAction)
	}
}

func TestConfigureFromPolicyEmptyClearsRules(t *testing.T) {
	tracker := lineage.NewLineageTracker(100, 1*time.Minute)
	engine := NewEngine(tracker)

	if engine.RulesCount() != 7 {
		t.Fatalf("expected 7 default rules, got %d", engine.RulesCount())
	}

	engine.ConfigureFromPolicy(&policy.Config{
		Rules: []policy.RuleDefinition{},
	})

	if engine.RulesCount() != 0 {
		t.Fatalf("expected empty rules slice to clear active rules, got %d", engine.RulesCount())
	}

	ev := &telemetry.SecurityEvent{
		State:    telemetry.AttributionResolved,
		Filename: "/usr/bin/nsenter",
		Comm:     "nsenter",
	}
	if alerts := engine.Evaluate(ev); len(alerts) != 0 {
		t.Errorf("expected 0 alerts after clearing rules, got %d", len(alerts))
	}
}

func TestConfigureFromPolicyHonorsAllRuleFields(t *testing.T) {
	tracker := lineage.NewLineageTracker(100, 1*time.Minute)
	engine := NewEngine(tracker)

	cfg := &policy.Config{
		Rules: []policy.RuleDefinition{
			{
				ID:               "CG-RULE-001",
				Name:             "Custom Escape Rule",
				Severity:         "LOW",
				Enabled:          true,
				MitigationAction: "alert",
				Conditions: policy.RuleConditions{
					MatchBinaries: []string{"custom-escape"},
					ContainerOnly: true,
				},
			},
			{
				ID:               "CG-RULE-004",
				Name:             "Setuid Disabled Flag",
				Severity:         "CRITICAL",
				Enabled:          true,
				MitigationAction: "freeze",
				Conditions: policy.RuleConditions{
					RequireSetuidFlag: false,
					ContainerOnly:     true,
				},
			},
			{
				ID:               "CG-RULE-006",
				Name:             "Host Scope Recon",
				Severity:         "MEDIUM",
				Enabled:          true,
				MitigationAction: "alert",
				Conditions: policy.RuleConditions{
					MatchBinaries: []string{"nmap"},
					ContainerOnly: false,
				},
			},
		},
	}
	engine.ConfigureFromPolicy(cfg)

	// 1. CG-RULE-001 must NOT match nsenter since YAML overrode MatchBinaries to ["custom-escape"]
	if alerts := engine.Evaluate(&telemetry.SecurityEvent{
		State: telemetry.AttributionResolved, Filename: "/usr/bin/nsenter", Comm: "nsenter",
	}); len(alerts) != 0 {
		t.Errorf("expected CG-RULE-001 to honor configured match_binaries and ignore nsenter, got %d alerts", len(alerts))
	}

	// 2. CG-RULE-001 must match custom-escape with overridden Severity=LOW and ignore PENDING state when ContainerOnly=true
	if alerts := engine.Evaluate(&telemetry.SecurityEvent{
		State: telemetry.AttributionPending, Filename: "/usr/bin/custom-escape", Comm: "custom-escape",
	}); len(alerts) != 0 {
		t.Errorf("expected ContainerOnly=true to reject PENDING state, got %d alerts", len(alerts))
	}
	alerts := engine.Evaluate(&telemetry.SecurityEvent{
		State: telemetry.AttributionResolved, Filename: "/usr/bin/custom-escape", Comm: "custom-escape",
	})
	if len(alerts) != 1 || alerts[0].Severity != SeverityLow || alerts[0].MitigationAction != "alert" {
		t.Fatalf("expected LOW/alert alert for custom-escape, got %+v", alerts)
	}

	// 3. CG-RULE-004 with RequireSetuidFlag=false must NOT trigger on setuid event
	if alerts := engine.Evaluate(&telemetry.SecurityEvent{
		State: telemetry.AttributionResolved, Filename: "/usr/bin/passwd", UID: 1000, EUID: 0, SetuidExec: true,
	}); len(alerts) != 0 {
		t.Errorf("expected CG-RULE-004 with require_setuid_flag=false not to fire, got %d alerts", len(alerts))
	}

	// 4. CG-RULE-006 with ContainerOnly=false must match host scope
	hostRecon := engine.Evaluate(&telemetry.SecurityEvent{
		State: telemetry.AttributionHostConfirmed, Filename: "/usr/bin/nmap", Comm: "nmap",
	})
	if len(hostRecon) != 1 || hostRecon[0].RuleID != "CG-RULE-006" {
		t.Fatalf("expected CG-RULE-006 with container_only=false to trigger on host scope, got %+v", hostRecon)
	}
}

func TestShippedYAMLAllSevenRulesPositiveAndNegative(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "containerguard.yaml")
	cfg, err := policy.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile(%s) failed: %v", cfgPath, err)
	}

	tracker := lineage.NewLineageTracker(200, 1*time.Minute)
	engine := NewEngine(tracker)
	engine.ConfigureFromPolicy(cfg)

	if engine.RulesCount() != 7 {
		t.Fatalf("expected 7 configured rules from YAML, got %d", engine.RulesCount())
	}

	positives := []struct {
		ruleID string
		ev     *telemetry.SecurityEvent
	}{
		{"CG-RULE-001", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "/usr/bin/nsenter", Comm: "nsenter"}},
		{"CG-RULE-002", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "/tmp/dropper", Comm: "dropper"}},
		{"CG-RULE-003", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "/bin/sh", Comm: "sh"}},
		{"CG-RULE-004", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "/usr/bin/su", UID: 1000, EUID: 0, SetuidExec: true}},
		{"CG-RULE-005", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "memfd:elf", AtEmptyPath: true, AtFlags: 0x1000}},
		{"CG-RULE-006", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "/usr/bin/nmap", Comm: "nmap"}},
		{"CG-RULE-007", &telemetry.SecurityEvent{State: telemetry.AttributionResolved, Filename: "/usr/bin/shred", Comm: "shred"}},
	}

	for _, p := range positives {
		p.ev.SeqNum = 1
		p.ev.CapturedAt = time.Now()
		alerts := engine.Evaluate(p.ev)
		if len(alerts) != 1 || alerts[0].RuleID != p.ruleID {
			t.Errorf("positive test for %s failed: got %+v", p.ruleID, alerts)
		}
		// Negative: same event on HOST or UNRESOLVED must NOT trigger container_only rule
		hostCopy := *p.ev
		hostCopy.State = telemetry.AttributionHostConfirmed
		if hostAlerts := engine.Evaluate(&hostCopy); len(hostAlerts) != 0 {
			t.Errorf("negative host scope test for %s failed: got %d alerts", p.ruleID, len(hostAlerts))
		}
		unresCopy := *p.ev
		unresCopy.State = telemetry.AttributionUnresolved
		if unresAlerts := engine.Evaluate(&unresCopy); len(unresAlerts) != 0 {
			t.Errorf("negative unresolved scope test for %s failed: got %d alerts", p.ruleID, len(unresAlerts))
		}
	}
}
