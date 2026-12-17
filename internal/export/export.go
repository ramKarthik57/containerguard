package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"cg-smoke-test/internal/correlation"
	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/storage"
	"cg-smoke-test/internal/telemetry"
)

// MetricsProvider interfaces the telemetry accounting snapshot.
type MetricsProvider interface {
	Snapshot() telemetry.MetricsSnapshot
}

// ResourceMetricsProvider exposes Gate G2 resource sampler counters to Prometheus cleanly.
type ResourceMetricsProvider interface {
	SnapshotAccounting() resource.SamplerAccounting
}

// CorrelationMetricsProvider exposes Gate G3 correlation counters to Prometheus cleanly.
type CorrelationMetricsProvider interface {
	SnapshotAccounting() correlation.EngineAccounting
}

// MultiSinkExporter coordinates writing to JSONL files, Prometheus metrics, and webhooks.
type MultiSinkExporter struct {
	mu                   sync.Mutex
	cfg                  policy.ExportConfig
	metricsProv          MetricsProvider
	resourceProv         ResourceMetricsProvider
	corrProv             CorrelationMetricsProvider
	accounting           *telemetry.TelemetryAccounting
	eventsFile           *os.File
	alertsFile           *os.File
	mitigFile            *os.File
	sqliteStore          *storage.SQLiteStorage
	promServer           *http.Server
	httpClient           *http.Client
	alertCounts          map[string]*atomic.Uint64 // "rule_id:severity" -> count
	mitigCounts          map[string]*atomic.Uint64 // "action:success" -> count
	persistenceAttempted atomic.Uint64
	persistenceSucceeded atomic.Uint64
	persistenceFailed    atomic.Uint64
	activeClosed         bool
}

// NewMultiSinkExporter initializes all export channels.
func NewMultiSinkExporter(cfg policy.ExportConfig, prov MetricsProvider) (*MultiSinkExporter, error) {
	e := &MultiSinkExporter{
		cfg:         cfg,
		metricsProv: prov,
		httpClient: &http.Client{
			Timeout: cfg.Webhook.Timeout,
		},
		alertCounts: make(map[string]*atomic.Uint64),
		mitigCounts: make(map[string]*atomic.Uint64),
	}
	if acc, ok := prov.(*telemetry.TelemetryAccounting); ok {
		e.accounting = acc
	}

	// 1. Initialize JSONL files if paths configured
	if cfg.JSONL.EventsLog != "" {
		dir := filepath.Dir(cfg.JSONL.EventsLog)
		if dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return nil, fmt.Errorf("creating events log directory: %w", err)
			}
		}
		f, err := os.OpenFile(cfg.JSONL.EventsLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return nil, fmt.Errorf("opening events log: %w", err)
		}
		e.eventsFile = f
	}

	if cfg.JSONL.AlertsLog != "" {
		dir := filepath.Dir(cfg.JSONL.AlertsLog)
		if dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				_ = e.Close()
				return nil, fmt.Errorf("creating alerts log directory: %w", err)
			}
		}
		f, err := os.OpenFile(cfg.JSONL.AlertsLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			_ = e.Close()
			return nil, fmt.Errorf("opening alerts log: %w", err)
		}
		e.alertsFile = f
	}

	if cfg.JSONL.MitigationsLog != "" {
		dir := filepath.Dir(cfg.JSONL.MitigationsLog)
		if dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				_ = e.Close()
				return nil, fmt.Errorf("creating mitigations log directory: %w", err)
			}
		}
		f, err := os.OpenFile(cfg.JSONL.MitigationsLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			_ = e.Close()
			return nil, fmt.Errorf("opening mitigations log: %w", err)
		}
		e.mitigFile = f
	}

	// 2. Initialize SQLite database if configured
	if cfg.SQLite.Enabled && cfg.SQLite.Path != "" {
		sqlStore, err := storage.NewSQLiteStorage(cfg.SQLite.Path)
		if err != nil {
			_ = e.Close()
			return nil, fmt.Errorf("initializing sqlite exporter: %w", err)
		}
		e.sqliteStore = sqlStore
	}

	return e, nil
}

// SQLite returns the configured SQLiteStorage instance (or nil if SQLite export is disabled).
func (e *MultiSinkExporter) SQLite() *storage.SQLiteStorage {
	return e.sqliteStore
}

// SetResourceMetricsProvider attaches an optional Gate G2 resource sampler for Prometheus exposition.
func (e *MultiSinkExporter) SetResourceMetricsProvider(rp ResourceMetricsProvider) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resourceProv = rp
}

// SetCorrelationMetricsProvider attaches an optional Gate G3 correlation engine for Prometheus exposition.
func (e *MultiSinkExporter) SetCorrelationMetricsProvider(cp CorrelationMetricsProvider) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.corrProv = cp
}

// PersistenceStats returns cumulative persistence counters across all sinks.
func (e *MultiSinkExporter) PersistenceStats() (attempted, succeeded, failed uint64) {
	return e.persistenceAttempted.Load(), e.persistenceSucceeded.Load(), e.persistenceFailed.Load()
}

func (e *MultiSinkExporter) recordPersistenceOutcome(sinkErrs []error, sinksConfigured int) error {
	if sinksConfigured == 0 {
		return nil
	}
	e.persistenceAttempted.Add(1)
	if e.accounting != nil {
		e.accounting.PersistenceAttempted.Add(1)
	}

	joined := errors.Join(sinkErrs...)
	if joined != nil {
		e.persistenceFailed.Add(1)
		if e.accounting != nil {
			e.accounting.PersistenceFailed.Add(1)
		}
		return joined
	}

	e.persistenceSucceeded.Add(1)
	if e.accounting != nil {
		e.accounting.PersistenceSucceeded.Add(1)
	}
	return nil
}

// StartPrometheusServer starts the Prometheus HTTP metrics exporter on a validated loopback address.
func (e *MultiSinkExporter) StartPrometheusServer(ctx context.Context) error {
	if !e.cfg.Prometheus.Enabled || e.cfg.Prometheus.ListenAddr == "" {
		return nil
	}

	if err := policy.ValidateLoopbackListenAddr(e.cfg.Prometheus.ListenAddr); err != nil {
		return fmt.Errorf("prometheus server refused non-loopback address: %w", err)
	}

	mux := http.NewServeMux()
	path := e.cfg.Prometheus.Path
	if path == "" {
		path = "/metrics"
	}

	mux.HandleFunc(path, e.handlePrometheusMetrics)

	server := &http.Server{
		Addr:              e.cfg.Prometheus.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	e.promServer = server

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[export] Prometheus server error: %v\n", err)
		}
	}()

	return nil
}

// ExportEvent writes an enriched security event to JSONL and SQLite.
func (e *MultiSinkExporter) ExportEvent(ev *telemetry.SecurityEvent) error {
	if ev == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var sinkErrs []error
	sinks := 0

	if e.sqliteStore != nil {
		sinks++
		if err := e.sqliteStore.WriteEvent(ev); err != nil {
			sinkErrs = append(sinkErrs, fmt.Errorf("sqlite WriteEvent: %w", err))
		}
	}

	if e.eventsFile != nil {
		sinks++
		data, err := json.Marshal(ev)
		if err != nil {
			sinkErrs = append(sinkErrs, fmt.Errorf("marshal event: %w", err))
		} else {
			data = append(data, '\n')
			if _, wErr := e.eventsFile.Write(data); wErr != nil {
				sinkErrs = append(sinkErrs, fmt.Errorf("jsonl WriteEvent: %w", wErr))
			}
		}
	}

	return e.recordPersistenceOutcome(sinkErrs, sinks)
}

// ExportAlert writes an alert to JSONL, SQLite, updates Prometheus counters, and posts to Webhook.
func (e *MultiSinkExporter) ExportAlert(alert *detection.Alert) error {
	if alert == nil {
		return nil
	}

	e.mu.Lock()
	key := fmt.Sprintf("%s:%s", alert.RuleID, alert.Severity)
	ctr, ok := e.alertCounts[key]
	if !ok {
		ctr = &atomic.Uint64{}
		e.alertCounts[key] = ctr
	}
	ctr.Add(1)

	var sinkErrs []error
	sinks := 0

	if e.sqliteStore != nil {
		sinks++
		if err := e.sqliteStore.WriteAlert(alert); err != nil {
			sinkErrs = append(sinkErrs, fmt.Errorf("sqlite WriteAlert: %w", err))
		}
	}

	if e.alertsFile != nil {
		sinks++
		data, err := json.Marshal(alert)
		if err != nil {
			sinkErrs = append(sinkErrs, fmt.Errorf("marshal alert: %w", err))
		} else {
			data = append(data, '\n')
			if _, wErr := e.alertsFile.Write(data); wErr != nil {
				sinkErrs = append(sinkErrs, fmt.Errorf("jsonl WriteAlert: %w", wErr))
			}
		}
	}
	err := e.recordPersistenceOutcome(sinkErrs, sinks)
	e.mu.Unlock()

	// Webhook dispatch (asynchronous)
	if e.cfg.Webhook.Enabled && e.cfg.Webhook.URL != "" {
		go e.sendWebhook(alert)
	}

	return err
}

// ExportMitigation writes a mitigation record to JSONL, SQLite, and updates counters.
func (e *MultiSinkExporter) ExportMitigation(rec *mitigation.Record) error {
	if rec == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	successStr := "true"
	if !rec.Success {
		successStr = "false"
	}
	key := fmt.Sprintf("%s:%s", rec.ActionTaken, successStr)
	ctr, ok := e.mitigCounts[key]
	if !ok {
		ctr = &atomic.Uint64{}
		e.mitigCounts[key] = ctr
	}
	ctr.Add(1)

	var sinkErrs []error
	sinks := 0

	if e.sqliteStore != nil {
		sinks++
		if err := e.sqliteStore.WriteMitigation(rec); err != nil {
			sinkErrs = append(sinkErrs, fmt.Errorf("sqlite WriteMitigation: %w", err))
		}
	}

	if e.mitigFile != nil {
		sinks++
		data, err := json.Marshal(rec)
		if err != nil {
			sinkErrs = append(sinkErrs, fmt.Errorf("marshal mitigation: %w", err))
		} else {
			data = append(data, '\n')
			if _, wErr := e.mitigFile.Write(data); wErr != nil {
				sinkErrs = append(sinkErrs, fmt.Errorf("jsonl WriteMitigation: %w", wErr))
			}
		}
	}

	return e.recordPersistenceOutcome(sinkErrs, sinks)
}

func (e *MultiSinkExporter) sendWebhook(alert *detection.Alert) {
	data, err := json.Marshal(alert)
	if err != nil {
		return
	}

	req, err := http.NewRequest("POST", e.cfg.Webhook.URL, bytes.NewBuffer(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ContainerGuard-Exporter/v2")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

func (e *MultiSinkExporter) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	var snap telemetry.MetricsSnapshot
	if e.metricsProv != nil {
		snap = e.metricsProv.Snapshot()
	}

	// 1. Core Kernel Telemetry Counters
	fmt.Fprintf(w, "# HELP containerguard_hook_calls_total Total eBPF tracepoint hook invocations in kernel\n")
	fmt.Fprintf(w, "# TYPE containerguard_hook_calls_total counter\n")
	fmt.Fprintf(w, "containerguard_hook_calls_total %d\n\n", snap.KernelHookInvocations)

	fmt.Fprintf(w, "# HELP containerguard_ringbuf_submitted_total Total events submitted to BPF ring buffer\n")
	fmt.Fprintf(w, "# TYPE containerguard_ringbuf_submitted_total counter\n")
	fmt.Fprintf(w, "containerguard_ringbuf_submitted_total %d\n\n", snap.KernelRingBufferSubmit)

	fmt.Fprintf(w, "# HELP containerguard_ringbuf_reserve_drops_total Total events dropped in kernel due to ring buffer saturation\n")
	fmt.Fprintf(w, "# TYPE containerguard_ringbuf_reserve_drops_total counter\n")
	fmt.Fprintf(w, "containerguard_ringbuf_reserve_drops_total %d\n\n", snap.KernelRingBufferDrops)

	fmt.Fprintf(w, "# HELP containerguard_events_processed_total Total events processed through userspace pipeline\n")
	fmt.Fprintf(w, "# TYPE containerguard_events_processed_total counter\n")
	fmt.Fprintf(w, "containerguard_events_processed_total %d\n\n", snap.EventsProcessed)

	fmt.Fprintf(w, "# HELP containerguard_sequence_gaps_total Sequence number anomalies detected by ingester\n")
	fmt.Fprintf(w, "# TYPE containerguard_sequence_gaps_total counter\n")
	fmt.Fprintf(w, "containerguard_sequence_gaps_total %d\n\n", snap.SequenceGapsDetected)

	// 2. Exact Loss Invariant Conservation Gauge
	invariantVal := 0
	if snap.KernelHookInvocations == snap.KernelRingBufferSubmit+snap.KernelRingBufferDrops {
		invariantVal = 1
	}
	fmt.Fprintf(w, "# HELP containerguard_loss_invariant_satisfied 1 if Hooks == Submissions + Drops, 0 if violated\n")
	fmt.Fprintf(w, "# TYPE containerguard_loss_invariant_satisfied gauge\n")
	fmt.Fprintf(w, "containerguard_loss_invariant_satisfied %d\n\n", invariantVal)

	// 3. Detection Alerts by Rule & Severity
	e.mu.Lock()
	fmt.Fprintf(w, "# HELP containerguard_alerts_total Total intrusion alerts triggered\n")
	fmt.Fprintf(w, "# TYPE containerguard_alerts_total counter\n")
	for key, ctr := range e.alertCounts {
		parts := bytes.Split([]byte(key), []byte(":"))
		if len(parts) == 2 {
			fmt.Fprintf(w, "containerguard_alerts_total{rule_id=\"%s\",severity=\"%s\"} %d\n", parts[0], parts[1], ctr.Load())
		}
	}
	fmt.Fprintf(w, "\n")

	// 4. Mitigations by Action & Outcome
	fmt.Fprintf(w, "# HELP containerguard_mitigations_total Total runtime containment actions executed\n")
	fmt.Fprintf(w, "# TYPE containerguard_mitigations_total counter\n")
	for key, ctr := range e.mitigCounts {
		parts := bytes.Split([]byte(key), []byte(":"))
		if len(parts) == 2 {
			fmt.Fprintf(w, "containerguard_mitigations_total{action=\"%s\",success=\"%s\"} %d\n", parts[0], parts[1], ctr.Load())
		}
	}
	e.mu.Unlock()

	// 5. Durable Sink Persistence Accounting (separate from kernel hook accounting)
	fmt.Fprintf(w, "\n# HELP containerguard_persistence_attempted_total Total persistence batch writes attempted\n")
	fmt.Fprintf(w, "# TYPE containerguard_persistence_attempted_total counter\n")
	fmt.Fprintf(w, "containerguard_persistence_attempted_total %d\n\n", e.persistenceAttempted.Load())

	fmt.Fprintf(w, "# HELP containerguard_persistence_succeeded_total Total persistence batch writes succeeded\n")
	fmt.Fprintf(w, "# TYPE containerguard_persistence_succeeded_total counter\n")
	fmt.Fprintf(w, "containerguard_persistence_succeeded_total %d\n\n", e.persistenceSucceeded.Load())

	fmt.Fprintf(w, "# HELP containerguard_persistence_failed_total Total persistence batch writes failed\n")
	fmt.Fprintf(w, "# TYPE containerguard_persistence_failed_total counter\n")
	fmt.Fprintf(w, "containerguard_persistence_failed_total %d\n\n", e.persistenceFailed.Load())

	// 6. Runtime & Kubernetes Attribution Accounting
	fmt.Fprintf(w, "# HELP containerguard_attribution_resolved_total Total events attributed to a container or pod\n")
	fmt.Fprintf(w, "# TYPE containerguard_attribution_resolved_total counter\n")
	fmt.Fprintf(w, "containerguard_attribution_resolved_total %d\n\n", snap.AttributionResolved)

	fmt.Fprintf(w, "# HELP containerguard_attribution_unresolved_total Total events remaining unresolved (metadata unavailable or unassigned)\n")
	fmt.Fprintf(w, "# TYPE containerguard_attribution_unresolved_total counter\n")
	fmt.Fprintf(w, "containerguard_attribution_unresolved_total %d\n\n", snap.AttributionUnresolved)

	fmt.Fprintf(w, "# HELP containerguard_attribution_host_confirmed_total Total host or node-infrastructure events excluded cleanly\n")
	fmt.Fprintf(w, "# TYPE containerguard_attribution_host_confirmed_total counter\n")
	fmt.Fprintf(w, "containerguard_attribution_host_confirmed_total %d\n\n", snap.AttributionHost)

	fmt.Fprintf(w, "# HELP containerguard_attribution_stale_mapping_total Total events resolved to invalidated/restarted stale containers\n")
	fmt.Fprintf(w, "# TYPE containerguard_attribution_stale_mapping_total counter\n")
	fmt.Fprintf(w, "containerguard_attribution_stale_mapping_total %d\n\n", snap.AttributionStale)

	fmt.Fprintf(w, "# HELP containerguard_attribution_filtered_foreign_node_total Total events filtered by shared-kernel node-cgroup scope or external cluster isolation\n")
	fmt.Fprintf(w, "# TYPE containerguard_attribution_filtered_foreign_node_total counter\n")
	fmt.Fprintf(w, "containerguard_attribution_filtered_foreign_node_total %d\n", snap.AttributionFilteredForeign)

	e.mu.Lock()
	rp := e.resourceProv
	cp := e.corrProv
	e.mu.Unlock()
	if rp != nil {
		rs := rp.SnapshotAccounting()
		fmt.Fprintf(w, "\n# HELP containerguard_resource_samples_collected_total Total canonical container resource+PSI samples collected\n")
		fmt.Fprintf(w, "# TYPE containerguard_resource_samples_collected_total counter\n")
		fmt.Fprintf(w, "containerguard_resource_samples_collected_total %d\n\n", rs.SamplesCollected)

		fmt.Fprintf(w, "# HELP containerguard_resource_sample_errors_total Total failed container resource sample attempts\n")
		fmt.Fprintf(w, "# TYPE containerguard_resource_sample_errors_total counter\n")
		fmt.Fprintf(w, "containerguard_resource_sample_errors_total %d\n\n", rs.SampleErrors)

		fmt.Fprintf(w, "# HELP containerguard_resource_counter_resets_total Total container counter resets or instance transitions\n")
		fmt.Fprintf(w, "# TYPE containerguard_resource_counter_resets_total counter\n")
		fmt.Fprintf(w, "containerguard_resource_counter_resets_total %d\n", rs.CounterResets)
	}
	if cp != nil {
		cs := cp.SnapshotAccounting()
		fmt.Fprintf(w, "\n# HELP containerguard_correlations_emitted_total Total Gate G3 cross-tenant correlation assessments emitted\n")
		fmt.Fprintf(w, "# TYPE containerguard_correlations_emitted_total counter\n")
		fmt.Fprintf(w, "containerguard_correlations_emitted_total %d\n\n", cs.CorrelationsEmitted)

		fmt.Fprintf(w, "# HELP containerguard_correlation_queue_drops_total Non-blocking queue drops in correlation engine\n")
		fmt.Fprintf(w, "# TYPE containerguard_correlation_queue_drops_total counter\n")
		fmt.Fprintf(w, "containerguard_correlation_queue_drops_total %d\n\n", cs.QueueDrops)

		fmt.Fprintf(w, "# HELP containerguard_correlation_persistence_failures_total Correlation sink persistence failures\n")
		fmt.Fprintf(w, "# TYPE containerguard_correlation_persistence_failures_total counter\n")
		fmt.Fprintf(w, "containerguard_correlation_persistence_failures_total %d\n", cs.PersistenceFailures)
	}
}

// Close flushes and closes active export files.
func (e *MultiSinkExporter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.activeClosed {
		return nil
	}
	e.activeClosed = true

	var firstErr error
	if e.sqliteStore != nil {
		if err := e.sqliteStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.eventsFile != nil {
		if err := e.eventsFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.alertsFile != nil {
		if err := e.alertsFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.mitigFile != nil {
		if err := e.mitigFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}
