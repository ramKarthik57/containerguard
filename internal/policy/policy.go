package policy

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// DaemonConfig defines daemon-level operational settings.
type DaemonConfig struct {
	MetricsInterval time.Duration `yaml:"metrics_interval"`
	PendingTTL      time.Duration `yaml:"pending_ttl"`
	RingbufSizeKB   int           `yaml:"ringbuf_size_kb"`
	LogLevel        string        `yaml:"log_level"`
}

// MitigationConfig defines active response parameters.
type MitigationConfig struct {
	Enabled                   bool          `yaml:"enabled"`
	Mode                      string        `yaml:"mode"`           // "audit" or "enforce"
	DefaultAction             string        `yaml:"default_action"` // "alert", "kill", "freeze", "quarantine"
	Cooldown                  time.Duration `yaml:"cooldown"`
	AllowCgroupKillEscalation bool          `yaml:"allow_cgroup_kill_escalation"` // explicit opt-in required for cgroup.kill escalation
	AllowedTargets            []string      `yaml:"allowed_targets"`              // explicit allowlist of container names/IDs
}

// JSONLExportConfig defines paths for JSON lines storage.
type JSONLExportConfig struct {
	EventsLog       string `yaml:"events_log"`
	AlertsLog       string `yaml:"alerts_log"`
	MitigationsLog  string `yaml:"mitigations_log"`
	ResourcesLog    string `yaml:"resources_log"`
	CorrelationsLog string `yaml:"correlations_log"`
}

// ResourceConfig configures bounded, read-only cgroup v2 CPU, memory, I/O, and PSI telemetry sampling.
type ResourceConfig struct {
	Enabled       bool          `yaml:"enabled"`
	Interval      time.Duration `yaml:"interval"`
	RunID         string        `yaml:"run_id"`
	CgroupRoot    string        `yaml:"cgroup_root"`
	MaxSamples    uint64        `yaml:"max_samples"`
	MaxDuration   time.Duration `yaml:"max_duration"`
	RequireBounds bool          `yaml:"require_bounds"`
}

// CorrelationConfig configures Gate G3 read-only cross-tenant impact correlation.
type CorrelationConfig struct {
	Enabled              bool          `yaml:"enabled"`
	PreEventWindow       time.Duration `yaml:"pre_event_window"`
	ObservationWindow    time.Duration `yaml:"observation_window"`
	PostEventWindow      time.Duration `yaml:"post_event_window"`
	MinBaselineSamples   int           `yaml:"min_baseline_samples"`
	BaselineHistoryLimit int           `yaml:"baseline_history_limit"`
	MaxSampleAge         time.Duration `yaml:"max_sample_age"`
	EvalInterval         time.Duration `yaml:"eval_interval"`
	ZScoreThreshold      float64       `yaml:"z_score_threshold"`
	IORatioThreshold     float64       `yaml:"io_ratio_threshold"`
	PSIThresholdPct      float64       `yaml:"psi_threshold_pct"`
	ScoreThreshold       float64       `yaml:"score_threshold"`
	SharedHostKernel     bool          `yaml:"shared_host_kernel"`
	SharedBlockDevice    bool          `yaml:"shared_block_device"`
}

// PrometheusConfig defines Prometheus metrics server configuration.
type PrometheusConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	Path       string `yaml:"path"`
}

// WebhookConfig defines remote alert forwarder settings.
type WebhookConfig struct {
	Enabled bool          `yaml:"enabled"`
	URL     string        `yaml:"url"`
	Timeout time.Duration `yaml:"timeout"`
}

// SQLiteExportConfig defines SQLite database storage configuration.
type SQLiteExportConfig struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

// ExportConfig bundles all export sinks.
type ExportConfig struct {
	JSONL      JSONLExportConfig  `yaml:"jsonl"`
	SQLite     SQLiteExportConfig `yaml:"sqlite"`
	Prometheus PrometheusConfig   `yaml:"prometheus"`
	Webhook    WebhookConfig      `yaml:"webhook"`
}

// RuleConditions represents matching criteria for a detection rule.
type RuleConditions struct {
	MatchBinaries        []string `yaml:"match_binaries"`
	PathPrefixes         []string `yaml:"path_prefixes"`
	ContainerOnly        bool     `yaml:"container_only"`
	RequireSetuidFlag    bool     `yaml:"require_setuid_flag"`
	RequireEmptyPathFlag bool     `yaml:"require_empty_path_flag"`
}

// RuleDefinition represents a declarative rule specification.
type RuleDefinition struct {
	ID               string         `yaml:"id"`
	Name             string         `yaml:"name"`
	Description      string         `yaml:"description"`
	Severity         string         `yaml:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	Enabled          bool           `yaml:"enabled"`
	MitigationAction string         `yaml:"mitigation_action"` // alert, kill, freeze, quarantine
	MitreAttack      []string       `yaml:"mitre_attack"`
	Conditions       RuleConditions `yaml:"conditions"`
}

// KubernetesConfig configures Kubernetes/containerd discovery, tenant mapping, and shared-kernel guards.
type KubernetesConfig struct {
	Enabled                bool              `yaml:"enabled"`
	InCluster              bool              `yaml:"in_cluster"`
	KubeconfigPath         string            `yaml:"kubeconfig_path"`
	ClusterName            string            `yaml:"cluster_name"`
	NodeName               string            `yaml:"node_name"`
	NodeCgroupScope        bool              `yaml:"node_cgroup_scope"`
	CgroupRoot             string            `yaml:"cgroup_root"`
	SyncInterval           time.Duration     `yaml:"sync_interval"`
	MetadataTTL            time.Duration     `yaml:"metadata_ttl"`
	IgnoreExternalClusters bool              `yaml:"ignore_external_clusters"`
	TenantPodLabelKeys     []string          `yaml:"tenant_pod_label_keys"`
	TenantNSLabelKeys      []string          `yaml:"tenant_namespace_label_keys"`
	TenantNamespaceMap     map[string]string `yaml:"tenant_namespace_map"`
	AllowPodLabelFallback  bool              `yaml:"allow_pod_label_fallback"`
}

// Config represents the top-level ContainerGuard policy configuration.
type Config struct {
	Version     string            `yaml:"version"`
	Daemon      DaemonConfig      `yaml:"daemon"`
	Mitigation  MitigationConfig  `yaml:"mitigation"`
	Export      ExportConfig      `yaml:"export"`
	Kubernetes  KubernetesConfig  `yaml:"kubernetes"`
	Resource    ResourceConfig    `yaml:"resource"`
	Correlation CorrelationConfig `yaml:"correlation"`
	Rules       []RuleDefinition  `yaml:"rules"`
}

// DefaultConfig provides conservative defaults.
func DefaultConfig() *Config {
	return &Config{
		Version: "v2",
		Daemon: DaemonConfig{
			MetricsInterval: 5 * time.Second,
			PendingTTL:      2 * time.Second,
			RingbufSizeKB:   16384,
			LogLevel:        "info",
		},
		Mitigation: MitigationConfig{
			Enabled:                   true,
			Mode:                      "audit",
			DefaultAction:             "alert",
			Cooldown:                  5 * time.Second,
			AllowCgroupKillEscalation: false,
			AllowedTargets:            nil,
		},
		Export: ExportConfig{
			JSONL: JSONLExportConfig{
				EventsLog:      "exec_paths_events.jsonl",
				AlertsLog:      "exec_paths_alerts.jsonl",
				MitigationsLog: "exec_paths_mitigations.jsonl",
				ResourcesLog:   "",
			},
			SQLite: SQLiteExportConfig{
				Enabled: true,
				Path:    "docs/evidence/containerguard_evidence.db",
			},
			Prometheus: PrometheusConfig{
				Enabled:    true,
				ListenAddr: "127.0.0.1:9115",
				Path:       "/metrics",
			},
			Webhook: WebhookConfig{
				Enabled: false,
				URL:     "",
				Timeout: 3 * time.Second,
			},
		},
		Kubernetes: KubernetesConfig{
			Enabled:                false,
			InCluster:              false,
			CgroupRoot:             "/sys/fs/cgroup",
			SyncInterval:           2 * time.Second,
			MetadataTTL:            15 * time.Second,
			IgnoreExternalClusters: true,
			TenantPodLabelKeys: []string{
				"containerguard.io/tenant",
				"tenant.containerguard.io/name",
			},
			TenantNSLabelKeys: []string{
				"containerguard.io/tenant",
				"tenant.containerguard.io/name",
			},
			TenantNamespaceMap:    map[string]string{},
			AllowPodLabelFallback: false,
		},
		Resource: ResourceConfig{
			Enabled:     false,
			Interval:    1 * time.Second,
			CgroupRoot:  "/sys/fs/cgroup",
			MaxSamples:  0,
			MaxDuration: 0,
		},
		Correlation: CorrelationConfig{
			Enabled:              false,
			PreEventWindow:       10 * time.Second,
			ObservationWindow:    6 * time.Second,
			PostEventWindow:      6 * time.Second,
			MinBaselineSamples:   3,
			BaselineHistoryLimit: 120,
			MaxSampleAge:         5 * time.Second,
			EvalInterval:         1 * time.Second,
			ZScoreThreshold:      2.5,
			IORatioThreshold:     3.0,
			PSIThresholdPct:      5.0,
			ScoreThreshold:       0.45,
			SharedHostKernel:     true,
			SharedBlockDevice:    true,
		},
		Rules: nil,
	}
}

// Manager manages active policy configuration and thread-safe dynamic reloads.
type Manager struct {
	mu         sync.RWMutex
	cfgPath    string
	current    *Config
	onReload   []func(oldCfg, newCfg *Config)
	stopReload chan struct{}
}

// NewManager creates a policy manager from the given file path.
func NewManager(cfgPath string) (*Manager, error) {
	m := &Manager{
		cfgPath:    cfgPath,
		current:    DefaultConfig(),
		stopReload: make(chan struct{}),
	}

	if cfgPath != "" {
		cfg, err := LoadFile(cfgPath)
		if err != nil {
			return nil, fmt.Errorf("loading initial policy config: %w", err)
		}
		m.current = cfg
	}

	return m, nil
}

// LoadFile parses and validates a policy YAML file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading file %s: %w", path, err)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing YAML %s: %w", path, err)
	}

	if err := Validate(cfg); err != nil {
		return nil, fmt.Errorf("validating configuration: %w", err)
	}

	return cfg, nil
}

// ValidateAction verifies that a mitigation action string is a supported enum value.
func ValidateAction(action string) error {
	switch action {
	case "alert", "kill", "freeze", "quarantine":
		return nil
	default:
		return fmt.Errorf("invalid mitigation action %q: must be alert, kill, freeze, or quarantine", action)
	}
}

// ValidateLoopbackListenAddr ensures a listen address explicitly binds loopback only.
func ValidateLoopbackListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen_addr %q (expected loopback host:port): %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("listen_addr %q missing port", addr)
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return fmt.Errorf("listen_addr %q must explicitly bind loopback (e.g. 127.0.0.1:%s), not all interfaces", addr, port)
	}
	if h == "localhost" {
		return nil
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen_addr %q is non-loopback; only loopback addresses are permitted", addr)
	}
	return nil
}

// Validate checks for structural and semantic validity.
func Validate(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("configuration cannot be nil")
	}
	if cfg.Daemon.RingbufSizeKB <= 0 {
		return fmt.Errorf("daemon.ringbuf_size_kb must be positive")
	}
	if cfg.Daemon.PendingTTL <= 0 {
		return fmt.Errorf("daemon.pending_ttl must be positive")
	}
	if cfg.Daemon.MetricsInterval <= 0 {
		return fmt.Errorf("daemon.metrics_interval must be positive")
	}
	if cfg.Resource.Enabled {
		if cfg.Resource.Interval < 200*time.Millisecond || cfg.Resource.Interval > 60*time.Second {
			return fmt.Errorf("resource.interval %s out of bounds [200ms, 60s]", cfg.Resource.Interval)
		}
		if cfg.Resource.MaxDuration < 0 {
			return fmt.Errorf("resource.max_duration cannot be negative")
		}
		if (cfg.Resource.RequireBounds || cfg.Correlation.Enabled) && cfg.Resource.MaxSamples == 0 && cfg.Resource.MaxDuration == 0 {
			return fmt.Errorf("bounded Gate G3/research execution requires positive resource.max_samples or resource.max_duration")
		}
		if cfg.Resource.RunID != "" && (strings.Contains(cfg.Resource.RunID, "..") || strings.ContainsAny(cfg.Resource.RunID, "/\\ ")) {
			return fmt.Errorf("resource.run_id %q contains forbidden path characters", cfg.Resource.RunID)
		}
	}
	if cfg.Correlation.Enabled {
		if !cfg.Resource.Enabled {
			return fmt.Errorf("correlation.enabled requires resource.enabled=true")
		}
		if cfg.Correlation.PreEventWindow <= 0 || cfg.Correlation.ObservationWindow <= 0 || cfg.Correlation.PostEventWindow < 0 {
			return fmt.Errorf("correlation windows must have positive pre_event_window and observation_window and non-negative post_event_window")
		}
		if cfg.Correlation.MinBaselineSamples < 2 {
			return fmt.Errorf("correlation.min_baseline_samples must be >= 2 (got %d)", cfg.Correlation.MinBaselineSamples)
		}
		if cfg.Correlation.MaxSampleAge <= 0 {
			return fmt.Errorf("correlation.max_sample_age must be positive")
		}
	}

	switch cfg.Mitigation.Mode {
	case "audit", "enforce":
	default:
		return fmt.Errorf("mitigation.mode %q invalid: must be 'audit' or 'enforce'", cfg.Mitigation.Mode)
	}

	if err := ValidateAction(cfg.Mitigation.DefaultAction); err != nil {
		return fmt.Errorf("mitigation.default_action: %w", err)
	}
	if cfg.Mitigation.Cooldown < 0 {
		return fmt.Errorf("mitigation.cooldown cannot be negative")
	}

	if cfg.Export.Prometheus.Enabled && cfg.Export.Prometheus.ListenAddr != "" {
		if err := ValidateLoopbackListenAddr(cfg.Export.Prometheus.ListenAddr); err != nil {
			return fmt.Errorf("export.prometheus.listen_addr: %w", err)
		}
	}

	if cfg.Mitigation.Mode == "enforce" && cfg.Mitigation.Enabled {
		if len(cfg.Mitigation.AllowedTargets) == 0 {
			return fmt.Errorf("mitigation.mode 'enforce' requires non-empty mitigation.allowed_targets explicit opt-in")
		}
		for i, target := range cfg.Mitigation.AllowedTargets {
			trimmed := strings.TrimSpace(target)
			if trimmed == "" || strings.EqualFold(trimmed, "host") || trimmed == "*" {
				return fmt.Errorf("mitigation.allowed_targets[%d] %q is unsafe or empty", i, target)
			}
		}
	}

	seenIDs := make(map[string]bool, len(cfg.Rules))
	for i, r := range cfg.Rules {
		if r.ID == "" {
			return fmt.Errorf("rule[%d] missing ID", i)
		}
		if seenIDs[r.ID] {
			return fmt.Errorf("duplicate rule ID %q", r.ID)
		}
		seenIDs[r.ID] = true

		switch r.Severity {
		case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		case "":
			return fmt.Errorf("rule[%s] missing severity", r.ID)
		default:
			return fmt.Errorf("rule[%s] invalid severity %q: must be LOW, MEDIUM, HIGH, or CRITICAL", r.ID, r.Severity)
		}

		if r.MitigationAction != "" {
			if err := ValidateAction(r.MitigationAction); err != nil {
				return fmt.Errorf("rule[%s]: %w", r.ID, err)
			}
		}

		if r.Enabled {
			hasCondition := len(r.Conditions.MatchBinaries) > 0 ||
				len(r.Conditions.PathPrefixes) > 0 ||
				r.Conditions.RequireSetuidFlag ||
				r.Conditions.RequireEmptyPathFlag
			if !hasCondition {
				return fmt.Errorf("enabled rule[%s] must specify at least one condition", r.ID)
			}
		}
	}
	return nil
}

// Get returns a thread-safe snapshot of the current configuration.
func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// OnReload registers a callback invoked whenever configuration is reloaded.
func (m *Manager) OnReload(cb func(oldCfg, newCfg *Config)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onReload = append(m.onReload, cb)
}

// Reload re-reads configuration from disk and notifies subscribers.
func (m *Manager) Reload() error {
	if m.cfgPath == "" {
		return fmt.Errorf("no config path defined")
	}

	newCfg, err := LoadFile(m.cfgPath)
	if err != nil {
		return fmt.Errorf("reloading policy: %w", err)
	}

	m.mu.Lock()
	oldCfg := m.current
	m.current = newCfg
	callbacks := append([]func(oldCfg, newCfg *Config){}, m.onReload...)
	m.mu.Unlock()

	for _, cb := range callbacks {
		cb(oldCfg, newCfg)
	}

	return nil
}

// StartSignalReloader starts listening for SIGHUP to trigger dynamic hot-reloads.
func (m *Manager) StartSignalReloader() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGHUP)

	go func() {
		for {
			select {
			case <-sigChan:
				if err := m.Reload(); err != nil {
					fmt.Fprintf(os.Stderr, "[policy] Error reloading configuration: %v\n", err)
				} else {
					fmt.Fprintf(os.Stdout, "[policy] Configuration hot-reloaded successfully.\n")
				}
			case <-m.stopReload:
				signal.Stop(sigChan)
				return
			}
		}
	}()
}

// Close terminates reload listeners.
func (m *Manager) Close() {
	close(m.stopReload)
}
