package detection

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/telemetry"
)

// Severity represents alert severity.
type Severity string

const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Alert represents a deterministic detection alert enriched with threat context.
type Alert struct {
	ID               string                   `json:"id"`
	RuleID           string                   `json:"rule_id"`
	Title            string                   `json:"title"`
	Description      string                   `json:"description"`
	Severity         Severity                 `json:"severity"`
	MitigationAction string                   `json:"mitigation_action,omitempty"`
	MitreTechniques  []string                 `json:"mitre_techniques,omitempty"`
	Timestamp        time.Time                `json:"timestamp"`
	Event            *telemetry.SecurityEvent `json:"event"`
	Lineage          string                   `json:"lineage,omitempty"`
}

// Rule defines the interface for deterministic intrusion detection checks.
type Rule interface {
	ID() string
	Name() string
	Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert
}

// Engine evaluates deterministic rules against telemetry events.
type Engine struct {
	mu      sync.RWMutex
	rules   []Rule
	tracker *lineage.LineageTracker
}

// NewEngine initializes the detection engine with standard deterministic rules.
func NewEngine(tracker *lineage.LineageTracker) *Engine {
	e := &Engine{
		tracker: tracker,
	}
	// Register full Phase I + Phase II rule suite with default container-only scope
	e.RegisterRule(&ContainerEscapeRule{ContainerOnly: true})
	e.RegisterRule(&WritableDirExecutionRule{ContainerOnly: true})
	e.RegisterRule(&ContainerShellRule{ContainerOnly: true})
	e.RegisterRule(&SetuidExecutionRule{ContainerOnly: true, RequireSetuid: true})
	e.RegisterRule(&FilelessExecutionRule{ContainerOnly: true, RequireEmptyPath: true})
	e.RegisterRule(&ReconnaissanceRule{ContainerOnly: true})
	e.RegisterRule(&DefenseEvasionRule{ContainerOnly: true})
	return e
}

// RegisterRule appends a rule to the engine.
func (e *Engine) RegisterRule(r Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, r)
}

// SetRules cleanly replaces the current rule set (e.g. on policy reload).
func (e *Engine) SetRules(rules []Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = rules
}

// RulesCount returns the number of active rules (useful for testing reloads).
func (e *Engine) RulesCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

func parseSeverity(custom string, fallback Severity) Severity {
	switch strings.ToUpper(custom) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	default:
		return fallback
	}
}

func matchesScope(event *telemetry.SecurityEvent, containerOnly bool) bool {
	if event == nil {
		return false
	}
	if containerOnly {
		return event.State == telemetry.AttributionResolved
	}
	return true
}

func matchBinary(event *telemetry.SecurityEvent, pattern string) bool {
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "/") {
		return event.Filename == pattern
	}
	return event.Filename == pattern || strings.HasSuffix(event.Filename, "/"+pattern) || event.Comm == pattern
}

// ConfigureFromPolicy updates the rule set based on dynamic policy definitions.
// An explicit empty rules list clears all active rules.
func (e *Engine) ConfigureFromPolicy(cfg *policy.Config) {
	if cfg == nil {
		return
	}
	if len(cfg.Rules) == 0 {
		e.SetRules(nil)
		return
	}

	var newRules []Rule
	for _, rd := range cfg.Rules {
		if !rd.Enabled {
			continue
		}
		switch rd.ID {
		case "CG-RULE-001":
			newRules = append(newRules, &ContainerEscapeRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
				CustomBinaries:   rd.Conditions.MatchBinaries,
			})
		case "CG-RULE-002":
			newRules = append(newRules, &WritableDirExecutionRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
				CustomPaths:      rd.Conditions.PathPrefixes,
			})
		case "CG-RULE-003":
			newRules = append(newRules, &ContainerShellRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
				CustomShells:     rd.Conditions.MatchBinaries,
			})
		case "CG-RULE-004":
			newRules = append(newRules, &SetuidExecutionRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				RequireSetuid:    rd.Conditions.RequireSetuidFlag,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
			})
		case "CG-RULE-005":
			newRules = append(newRules, &FilelessExecutionRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				RequireEmptyPath: rd.Conditions.RequireEmptyPathFlag,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
			})
		case "CG-RULE-006":
			newRules = append(newRules, &ReconnaissanceRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
				CustomBinaries:   rd.Conditions.MatchBinaries,
			})
		case "CG-RULE-007":
			newRules = append(newRules, &DefenseEvasionRule{
				PolicyConfigured: true,
				ContainerOnly:    rd.Conditions.ContainerOnly,
				CustomTitle:      rd.Name,
				CustomDesc:       rd.Description,
				CustomSeverity:   rd.Severity,
				CustomAction:     rd.MitigationAction,
				CustomMitre:      rd.MitreAttack,
				CustomBinaries:   rd.Conditions.MatchBinaries,
			})
		default:
			// Generic custom declarative rule
			newRules = append(newRules, NewDynamicRule(rd))
		}
	}

	e.SetRules(newRules)
}

// Evaluate evaluates all active rules against an event.
func (e *Engine) Evaluate(event *telemetry.SecurityEvent) []*Alert {
	if event == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	var alerts []*Alert
	for _, rule := range e.rules {
		if alert := rule.Evaluate(event, e.tracker); alert != nil {
			alerts = append(alerts, alert)
		}
	}
	return alerts
}

// =========================================================================
// RULE 001: Container Breakout Utilities
// =========================================================================

type ContainerEscapeRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
	CustomBinaries   []string
}

func (r *ContainerEscapeRule) ID() string   { return "CG-RULE-001" }
func (r *ContainerEscapeRule) Name() string { return "Privileged Container Breakout Utility Executed" }

func (r *ContainerEscapeRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	if !r.PolicyConfigured {
		containerOnly = true
	}
	if !matchesScope(event, containerOnly) {
		return nil
	}

	suspicious := []string{"nsenter", "unshare", "capsh", "chroot", "modprobe", "insmod"}
	if r.PolicyConfigured {
		if len(r.CustomBinaries) == 0 {
			return nil
		}
		suspicious = r.CustomBinaries
	}

	for _, s := range suspicious {
		if matchBinary(event, s) {
			chain := ""
			if tracker != nil {
				node, _ := tracker.GetProcess(event.Key)
				if node == nil {
					node, _ = tracker.FindProcessByTGID(event.CgroupID, event.TGID)
				}
				chain = tracker.FormatChain(node)
			}

			action := "kill"
			if r.CustomAction != "" {
				action = r.CustomAction
			}
			mitre := []string{"T1611", "T1068"}
			if len(r.CustomMitre) > 0 {
				mitre = r.CustomMitre
			}
			title := r.Name()
			if r.CustomTitle != "" {
				title = r.CustomTitle
			}
			desc := fmt.Sprintf("Process executed breakout utility '%s' associated with namespace manipulation or privilege escalation", s)
			if r.CustomDesc != "" {
				desc = r.CustomDesc
			}

			return &Alert{
				ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
				RuleID:           r.ID(),
				Title:            title,
				Description:      desc,
				Severity:         parseSeverity(r.CustomSeverity, SeverityCritical),
				MitigationAction: action,
				MitreTechniques:  mitre,
				Timestamp:        event.CapturedAt,
				Event:            event,
				Lineage:          chain,
			}
		}
	}
	return nil
}

// =========================================================================
// RULE 002: Writable Directory Execution
// =========================================================================

type WritableDirExecutionRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
	CustomPaths      []string
}

func (r *WritableDirExecutionRule) ID() string   { return "CG-RULE-002" }
func (r *WritableDirExecutionRule) Name() string { return "Execution From Writable Directory" }

func (r *WritableDirExecutionRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	if !r.PolicyConfigured {
		containerOnly = true
	}
	if !matchesScope(event, containerOnly) {
		return nil
	}

	exec := event.Filename
	writableDirs := []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/"}
	if r.PolicyConfigured {
		if len(r.CustomPaths) == 0 {
			return nil
		}
		writableDirs = r.CustomPaths
	}

	for _, d := range writableDirs {
		if strings.HasPrefix(exec, d) {
			action := "kill"
			if r.CustomAction != "" {
				action = r.CustomAction
			}
			mitre := []string{"T1059", "T1543"}
			if len(r.CustomMitre) > 0 {
				mitre = r.CustomMitre
			}
			title := r.Name()
			if r.CustomTitle != "" {
				title = r.CustomTitle
			}
			desc := fmt.Sprintf("Executable launched from writable memory/temp mount '%s'", exec)
			if r.CustomDesc != "" {
				desc = r.CustomDesc
			}

			return &Alert{
				ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
				RuleID:           r.ID(),
				Title:            title,
				Description:      desc,
				Severity:         parseSeverity(r.CustomSeverity, SeverityHigh),
				MitigationAction: action,
				MitreTechniques:  mitre,
				Timestamp:        event.CapturedAt,
				Event:            event,
			}
		}
	}
	return nil
}

// =========================================================================
// RULE 003: Container Shell Ingress
// =========================================================================

type ContainerShellRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
	CustomShells     []string
}

type InteractiveShellRule = ContainerShellRule

func (r *ContainerShellRule) ID() string   { return "CG-RULE-003" }
func (r *ContainerShellRule) Name() string { return "Interactive Container Shell Ingress" }

func (r *ContainerShellRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	if !r.PolicyConfigured {
		containerOnly = true
	}
	if !matchesScope(event, containerOnly) {
		return nil
	}

	shells := []string{"/bin/sh", "/bin/bash", "/bin/dash", "/bin/ash", "/bin/zsh"}
	if r.PolicyConfigured {
		if len(r.CustomShells) == 0 {
			return nil
		}
		shells = r.CustomShells
	}

	for _, s := range shells {
		if matchBinary(event, s) {
			action := "alert"
			if r.CustomAction != "" {
				action = r.CustomAction
			}
			mitre := []string{"T1059.004"}
			if len(r.CustomMitre) > 0 {
				mitre = r.CustomMitre
			}
			title := "Shell Binary Executed Inside Container"
			if r.CustomTitle != "" {
				title = r.CustomTitle
			}
			desc := fmt.Sprintf("Shell binary '%s' executed in container %s", s, event.ContainerName)
			if r.CustomDesc != "" {
				desc = r.CustomDesc
			}

			return &Alert{
				ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
				RuleID:           r.ID(),
				Title:            title,
				Description:      desc,
				Severity:         parseSeverity(r.CustomSeverity, SeverityMedium),
				MitigationAction: action,
				MitreTechniques:  mitre,
				Timestamp:        event.CapturedAt,
				Event:            event,
			}
		}
	}
	return nil
}

// =========================================================================
// RULE 004: Setuid Privilege Escalation Execution
// =========================================================================

type SetuidExecutionRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	RequireSetuid    bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
}

func (r *SetuidExecutionRule) ID() string   { return "CG-RULE-004" }
func (r *SetuidExecutionRule) Name() string { return "Setuid Privilege Escalation Execution" }

func (r *SetuidExecutionRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	requireSetuid := r.RequireSetuid
	if !r.PolicyConfigured {
		containerOnly = true
		requireSetuid = true
	}
	if !matchesScope(event, containerOnly) || !requireSetuid {
		return nil
	}

	// Flag SetuidExec or EUID != UID (elevated to root)
	isSetuid := event.SetuidExec || (event.Raw.Flags&(1<<9) != 0) || (event.EUID != event.UID && event.EUID == 0)
	if !isSetuid {
		return nil
	}

	action := "freeze"
	if r.CustomAction != "" {
		action = r.CustomAction
	}
	mitre := []string{"T1548.001"}
	if len(r.CustomMitre) > 0 {
		mitre = r.CustomMitre
	}
	title := r.Name()
	if r.CustomTitle != "" {
		title = r.CustomTitle
	}
	desc := fmt.Sprintf("Process executed with elevated effective credentials (UID: %d -> EUID: %d)", event.UID, event.EUID)
	if r.CustomDesc != "" {
		desc = r.CustomDesc
	}

	return &Alert{
		ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
		RuleID:           r.ID(),
		Title:            title,
		Description:      desc,
		Severity:         parseSeverity(r.CustomSeverity, SeverityCritical),
		MitigationAction: action,
		MitreTechniques:  mitre,
		Timestamp:        event.CapturedAt,
		Event:            event,
	}
}

// =========================================================================
// RULE 005: Fileless In-Memory Execution (memfd / execveat AT_EMPTY_PATH)
// =========================================================================

type FilelessExecutionRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	RequireEmptyPath bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
}

func (r *FilelessExecutionRule) ID() string   { return "CG-RULE-005" }
func (r *FilelessExecutionRule) Name() string { return "Fileless In-Memory Execution" }

func (r *FilelessExecutionRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	requireEmptyPath := r.RequireEmptyPath
	if !r.PolicyConfigured {
		containerOnly = true
		requireEmptyPath = true
	}
	if !matchesScope(event, containerOnly) || !requireEmptyPath {
		return nil
	}

	// Flag AtEmptyPath or ATFlags & 0x1000
	isFileless := event.AtEmptyPath || (event.Raw.Flags&(1<<5) != 0) || (event.AtFlags&0x1000 != 0)
	if !isFileless {
		return nil
	}

	action := "kill"
	if r.CustomAction != "" {
		action = r.CustomAction
	}
	mitre := []string{"T1620", "T1059"}
	if len(r.CustomMitre) > 0 {
		mitre = r.CustomMitre
	}
	title := r.Name()
	if r.CustomTitle != "" {
		title = r.CustomTitle
	}
	desc := fmt.Sprintf("Execution invoked fileless via execveat with AT_EMPTY_PATH (dfd: %d, binary: %s)", event.Dfd, event.Filename)
	if r.CustomDesc != "" {
		desc = r.CustomDesc
	}

	return &Alert{
		ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
		RuleID:           r.ID(),
		Title:            title,
		Description:      desc,
		Severity:         parseSeverity(r.CustomSeverity, SeverityHigh),
		MitigationAction: action,
		MitreTechniques:  mitre,
		Timestamp:        event.CapturedAt,
		Event:            event,
	}
}

// =========================================================================
// RULE 006: Anomalous Reconnaissance & Discovery Utilities
// =========================================================================

type ReconnaissanceRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
	CustomBinaries   []string
}

func (r *ReconnaissanceRule) ID() string   { return "CG-RULE-006" }
func (r *ReconnaissanceRule) Name() string { return "Reconnaissance & Discovery Utilities" }

func (r *ReconnaissanceRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	if !r.PolicyConfigured {
		containerOnly = true
	}
	if !matchesScope(event, containerOnly) {
		return nil
	}

	reconBinaries := []string{"nmap", "tcpdump", "arp-scan", "masscan", "zmap"}
	if r.PolicyConfigured {
		if len(r.CustomBinaries) == 0 {
			return nil
		}
		reconBinaries = r.CustomBinaries
	}

	for _, b := range reconBinaries {
		if matchBinary(event, b) {
			action := "alert"
			if r.CustomAction != "" {
				action = r.CustomAction
			}
			mitre := []string{"T1046", "T1018"}
			if len(r.CustomMitre) > 0 {
				mitre = r.CustomMitre
			}
			title := r.Name()
			if r.CustomTitle != "" {
				title = r.CustomTitle
			}
			desc := fmt.Sprintf("Network reconnaissance / system discovery binary '%s' invoked in container %s", b, event.ContainerName)
			if r.CustomDesc != "" {
				desc = r.CustomDesc
			}

			return &Alert{
				ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
				RuleID:           r.ID(),
				Title:            title,
				Description:      desc,
				Severity:         parseSeverity(r.CustomSeverity, SeverityMedium),
				MitigationAction: action,
				MitreTechniques:  mitre,
				Timestamp:        event.CapturedAt,
				Event:            event,
			}
		}
	}
	return nil
}

// =========================================================================
// RULE 007: Defense Evasion & History Tampering
// =========================================================================

type DefenseEvasionRule struct {
	PolicyConfigured bool
	ContainerOnly    bool
	CustomTitle      string
	CustomDesc       string
	CustomSeverity   string
	CustomAction     string
	CustomMitre      []string
	CustomBinaries   []string
}

func (r *DefenseEvasionRule) ID() string   { return "CG-RULE-007" }
func (r *DefenseEvasionRule) Name() string { return "Defense Evasion & History Tampering" }

func (r *DefenseEvasionRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	containerOnly := r.ContainerOnly
	if !r.PolicyConfigured {
		containerOnly = true
	}
	if !matchesScope(event, containerOnly) {
		return nil
	}

	evasionBinaries := []string{"shred", "wipefs", "srm"}
	if r.PolicyConfigured {
		if len(r.CustomBinaries) == 0 {
			return nil
		}
		evasionBinaries = r.CustomBinaries
	}

	for _, b := range evasionBinaries {
		if matchBinary(event, b) {
			action := "alert"
			if r.CustomAction != "" {
				action = r.CustomAction
			}
			mitre := []string{"T1070.003", "T1070.002"}
			if len(r.CustomMitre) > 0 {
				mitre = r.CustomMitre
			}
			title := r.Name()
			if r.CustomTitle != "" {
				title = r.CustomTitle
			}
			desc := fmt.Sprintf("Potential defense evasion / anti-forensics tool '%s' invoked in container %s", b, event.ContainerName)
			if r.CustomDesc != "" {
				desc = r.CustomDesc
			}

			return &Alert{
				ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.ID()),
				RuleID:           r.ID(),
				Title:            title,
				Description:      desc,
				Severity:         parseSeverity(r.CustomSeverity, SeverityHigh),
				MitigationAction: action,
				MitreTechniques:  mitre,
				Timestamp:        event.CapturedAt,
				Event:            event,
			}
		}
	}
	return nil
}

// =========================================================================
// Dynamic Declarative Rule
// =========================================================================

type DynamicRule struct {
	def policy.RuleDefinition
}

func NewDynamicRule(def policy.RuleDefinition) *DynamicRule {
	return &DynamicRule{def: def}
}

func (r *DynamicRule) ID() string   { return r.def.ID }
func (r *DynamicRule) Name() string { return r.def.Name }

func (r *DynamicRule) Evaluate(event *telemetry.SecurityEvent, tracker *lineage.LineageTracker) *Alert {
	if !matchesScope(event, r.def.Conditions.ContainerOnly) {
		return nil
	}

	for _, p := range r.def.Conditions.PathPrefixes {
		if strings.HasPrefix(event.Filename, p) {
			return r.buildAlert(event)
		}
	}

	for _, b := range r.def.Conditions.MatchBinaries {
		if matchBinary(event, b) {
			return r.buildAlert(event)
		}
	}

	if r.def.Conditions.RequireSetuidFlag && (event.SetuidExec || event.Raw.Flags&(1<<9) != 0 || (event.EUID != event.UID && event.EUID == 0)) {
		return r.buildAlert(event)
	}

	if r.def.Conditions.RequireEmptyPathFlag && (event.AtEmptyPath || event.Raw.Flags&(1<<5) != 0 || event.AtFlags&0x1000 != 0) {
		return r.buildAlert(event)
	}

	return nil
}

func (r *DynamicRule) buildAlert(event *telemetry.SecurityEvent) *Alert {
	return &Alert{
		ID:               fmt.Sprintf("ALERT-%d-%s", event.SeqNum, r.def.ID),
		RuleID:           r.def.ID,
		Title:            r.def.Name,
		Description:      r.def.Description,
		Severity:         parseSeverity(r.def.Severity, SeverityMedium),
		MitigationAction: r.def.MitigationAction,
		MitreTechniques:  r.def.MitreAttack,
		Timestamp:        event.CapturedAt,
		Event:            event,
	}
}
