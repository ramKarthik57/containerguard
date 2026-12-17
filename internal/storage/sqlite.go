package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"cg-smoke-test/internal/containment"
	"cg-smoke-test/internal/correlation"
	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/telemetry"
)

// SQLiteStorage provides persistent relational querying for events, alerts, and mitigations.
type SQLiteStorage struct {
	mu sync.Mutex
	db *sql.DB
}

// NewSQLiteStorage opens or creates a structured SQLite evidence database.
func NewSQLiteStorage(dbPath string) (*SQLiteStorage, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil && filepath.Dir(dbPath) != "." {
		return nil, fmt.Errorf("creating database directory: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite db %s: %w", dbPath, err)
	}

	// Enable WAL mode with busy timeout for safe concurrent readers and writers
	if _, err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("setting sqlite pragma: %w", err)
	}

	s := &SQLiteStorage{db: db}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initializing sqlite schema: %w", err)
	}

	return s, nil
}

func (s *SQLiteStorage) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS events (
		seq_num INTEGER PRIMARY KEY,
		timestamp_ns INTEGER NOT NULL,
		captured_at TEXT NOT NULL,
		cgroup_id INTEGER NOT NULL,
		parent_cgroup_id INTEGER,
		container_id TEXT,
		container_name TEXT,
		runtime TEXT DEFAULT '',
		node_name TEXT DEFAULT '',
		namespace TEXT DEFAULT '',
		pod_name TEXT DEFAULT '',
		pod_uid TEXT DEFAULT '',
		tenant TEXT DEFAULT '',
		tenant_source TEXT DEFAULT '',
		attribution_source TEXT DEFAULT '',
		attribution_confidence TEXT DEFAULT '',
		tgid INTEGER NOT NULL,
		parent_tgid INTEGER,
		start_time_ns INTEGER NOT NULL,
		comm TEXT NOT NULL,
		filename TEXT NOT NULL,
		exit_code INTEGER,
		uid INTEGER,
		euid INTEGER,
		state TEXT NOT NULL,
		flags INTEGER,
		raw_json TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_events_container ON events(container_id);
	CREATE INDEX IF NOT EXISTS idx_events_tgid ON events(tgid, start_time_ns);

	CREATE TABLE IF NOT EXISTS alerts (
		id TEXT PRIMARY KEY,
		seq_num INTEGER NOT NULL,
		rule_id TEXT NOT NULL,
		title TEXT NOT NULL,
		severity TEXT NOT NULL,
		action TEXT,
		container_id TEXT,
		container_name TEXT,
		runtime TEXT DEFAULT '',
		node_name TEXT DEFAULT '',
		namespace TEXT DEFAULT '',
		pod_name TEXT DEFAULT '',
		pod_uid TEXT DEFAULT '',
		tenant TEXT DEFAULT '',
		tgid INTEGER NOT NULL,
		filename TEXT NOT NULL,
		mitre_techniques TEXT,
		lineage TEXT,
		timestamp TEXT NOT NULL,
		raw_json TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
	CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

	CREATE TABLE IF NOT EXISTS mitigations (
		id TEXT PRIMARY KEY,
		alert_id TEXT NOT NULL,
		rule_id TEXT NOT NULL,
		action_taken TEXT NOT NULL,
		mode TEXT NOT NULL,
		container_id TEXT,
		container_name TEXT,
		node_name TEXT DEFAULT '',
		namespace TEXT DEFAULT '',
		pod_name TEXT DEFAULT '',
		tenant TEXT DEFAULT '',
		tgid INTEGER NOT NULL,
		success INTEGER NOT NULL,
		message TEXT NOT NULL,
		timestamp TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_mitigations_container ON mitigations(container_id);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	migrations := []struct {
		table string
		cols  []string
	}{
		{
			table: "events",
			cols:  []string{"runtime", "node_name", "namespace", "pod_name", "pod_uid", "tenant", "tenant_source", "attribution_source", "attribution_confidence"},
		},
		{
			table: "alerts",
			cols:  []string{"runtime", "node_name", "namespace", "pod_name", "pod_uid", "tenant"},
		},
		{
			table: "mitigations",
			cols:  []string{"node_name", "namespace", "pod_name", "tenant"},
		},
	}
	for _, m := range migrations {
		if err := s.ensureColumns(m.table, m.cols); err != nil {
			return err
		}
	}
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_events_k8s ON events(namespace, pod_name, tenant);`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_alerts_k8s ON alerts(namespace, pod_name, tenant);`)

	resourceSchema := `
	CREATE TABLE IF NOT EXISTS resource_samples (
		sample_id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL,
		sequence INTEGER NOT NULL,
		timestamp TEXT NOT NULL,
		interval_seconds REAL,
		cluster_name TEXT DEFAULT '',
		node_name TEXT DEFAULT '',
		namespace TEXT DEFAULT '',
		pod_name TEXT DEFAULT '',
		pod_uid TEXT DEFAULT '',
		container_id TEXT NOT NULL,
		container_name TEXT DEFAULT '',
		runtime TEXT DEFAULT '',
		cgroup_id INTEGER NOT NULL,
		cgroup_path TEXT NOT NULL,
		tenant TEXT DEFAULT '',
		tenant_source TEXT DEFAULT '',
		attribution_confidence TEXT DEFAULT '',
		generation INTEGER NOT NULL,
		is_delta_valid INTEGER NOT NULL,
		cpu_cores_consumed REAL DEFAULT 0,
		cpu_percent_single REAL DEFAULT 0,
		cpu_quota_util_pct REAL,
		cpu_nr_throttled INTEGER DEFAULT 0,
		cpu_throttled_usec INTEGER DEFAULT 0,
		cpu_status TEXT NOT NULL,
		memory_current_bytes INTEGER DEFAULT 0,
		memory_max_bytes INTEGER DEFAULT 0,
		memory_unlimited INTEGER NOT NULL,
		memory_limit_util_pct REAL,
		memory_status TEXT NOT NULL,
		io_read_bps REAL DEFAULT 0,
		io_write_bps REAL DEFAULT 0,
		io_status TEXT NOT NULL,
		cpu_psi_some_avg10 REAL,
		cpu_psi_some_total_usec INTEGER,
		cpu_psi_status TEXT NOT NULL,
		mem_psi_some_avg10 REAL,
		mem_psi_some_total_usec INTEGER,
		mem_psi_full_avg10 REAL,
		mem_psi_status TEXT NOT NULL,
		io_psi_some_avg10 REAL,
		io_psi_some_total_usec INTEGER,
		io_psi_full_avg10 REAL,
		io_psi_status TEXT NOT NULL,
		raw_json TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_resource_run_seq ON resource_samples(run_id, sequence);
	CREATE INDEX IF NOT EXISTS idx_resource_tenant ON resource_samples(tenant, namespace, pod_name);
	CREATE INDEX IF NOT EXISTS idx_resource_container ON resource_samples(container_id, cgroup_id);

	CREATE TABLE IF NOT EXISTS run_manifests (
		run_id TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		invalidation_reason TEXT DEFAULT '',
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS correlations (
		correlation_id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL,
		sequence INTEGER NOT NULL,
		timestamp TEXT NOT NULL,
		classification TEXT NOT NULL,
		confidence TEXT NOT NULL,
		heuristic_impact_index REAL DEFAULT 0,
		source_container_id TEXT NOT NULL,
		source_container_name TEXT DEFAULT '',
		source_namespace TEXT DEFAULT '',
		source_pod TEXT DEFAULT '',
		source_node TEXT DEFAULT '',
		source_tenant TEXT DEFAULT '',
		affected_container_id TEXT NOT NULL,
		affected_container_name TEXT DEFAULT '',
		affected_namespace TEXT DEFAULT '',
		affected_pod TEXT DEFAULT '',
		affected_node TEXT DEFAULT '',
		affected_tenant TEXT DEFAULT '',
		shared_node INTEGER NOT NULL,
		source_precedes INTEGER NOT NULL,
		recovery_observed INTEGER NOT NULL,
		trigger_kind TEXT NOT NULL,
		trigger_rule_id TEXT DEFAULT '',
		evidence_summary TEXT NOT NULL,
		raw_json TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_corr_run_seq ON correlations(run_id, sequence);
	CREATE INDEX IF NOT EXISTS idx_corr_class_tenants ON correlations(classification, source_tenant, affected_tenant);

	CREATE TABLE IF NOT EXISTS containment_actions (
		action_id TEXT PRIMARY KEY,
		run_id TEXT NOT NULL,
		sequence INTEGER NOT NULL,
		timestamp TEXT NOT NULL,
		mode TEXT NOT NULL,
		status TEXT NOT NULL,
		correlation_id TEXT NOT NULL,
		target_container_id TEXT NOT NULL,
		target_pod TEXT DEFAULT '',
		target_tenant TEXT DEFAULT '',
		action TEXT NOT NULL,
		proposed_cpu_max TEXT DEFAULT '',
		orig_cpu_max TEXT DEFAULT '',
		restored_cpu_max TEXT DEFAULT '',
		rollback_reason TEXT DEFAULT '',
		raw_json TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_contain_run_seq ON containment_actions(run_id, sequence);
	`
	_, err := s.db.Exec(resourceSchema)
	return err
}

func (s *SQLiteStorage) ensureColumns(table string, cols []string) error {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr == nil {
			existing[strings.ToLower(name)] = true
		}
	}
	_ = rows.Close()

	for _, col := range cols {
		if !existing[strings.ToLower(col)] {
			if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s TEXT DEFAULT ''", table, col)); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteEvent stores a security event into SQLite.
func (s *SQLiteStorage) WriteEvent(event *telemetry.SecurityEvent) error {
	if event == nil {
		return nil
	}

	data, err := json.Marshal(event)
	if err != nil {
		return err
	}

	query := `
	INSERT OR REPLACE INTO events (
		seq_num, timestamp_ns, captured_at, cgroup_id, parent_cgroup_id,
		container_id, container_name, runtime, node_name, namespace, pod_name, pod_uid,
		tenant, tenant_source, attribution_source, attribution_confidence,
		tgid, parent_tgid, start_time_ns,
		comm, filename, exit_code, uid, euid, state, flags, raw_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`

	s.mu.Lock()
	defer s.mu.Unlock()

	_, err = s.db.Exec(query,
		event.SeqNum,
		event.KernelTimeNS,
		event.CapturedAt.Format(time.RFC3339Nano),
		event.CgroupID,
		event.ParentCgroupID,
		event.ContainerID,
		event.ContainerName,
		event.Runtime,
		event.NodeName,
		event.Namespace,
		event.PodName,
		event.PodUID,
		event.Tenant,
		event.TenantSource,
		event.AttributionSource,
		event.AttributionConfidence,
		event.TGID,
		event.ParentTGID,
		event.StartTimeNS,
		event.Comm,
		event.Filename,
		event.ExitCode,
		event.UID,
		event.EUID,
		string(event.State),
		event.Raw.Flags,
		string(data),
	)
	return err
}

// WriteAlert stores an alert into SQLite.
func (s *SQLiteStorage) WriteAlert(alert *detection.Alert) error {
	if alert == nil {
		return nil
	}

	data, err := json.Marshal(alert)
	if err != nil {
		return err
	}

	query := `
	INSERT OR REPLACE INTO alerts (
		id, seq_num, rule_id, title, severity, action,
		container_id, container_name, runtime, node_name, namespace, pod_name, pod_uid, tenant,
		tgid, filename, mitre_techniques,
		lineage, timestamp, raw_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`

	seqNum := uint64(0)
	cID := ""
	cName := ""
	rtName := ""
	nodeName := ""
	nsName := ""
	podName := ""
	podUID := ""
	tenant := ""
	tgid := uint32(0)
	filename := ""
	if alert.Event != nil {
		seqNum = alert.Event.SeqNum
		cID = alert.Event.ContainerID
		cName = alert.Event.ContainerName
		rtName = alert.Event.Runtime
		nodeName = alert.Event.NodeName
		nsName = alert.Event.Namespace
		podName = alert.Event.PodName
		podUID = alert.Event.PodUID
		tenant = alert.Event.Tenant
		tgid = alert.Event.TGID
		filename = alert.Event.Filename
	}

	mitreStr := strings.Join(alert.MitreTechniques, ",")

	s.mu.Lock()
	defer s.mu.Unlock()

	_, err = s.db.Exec(query,
		alert.ID,
		seqNum,
		alert.RuleID,
		alert.Title,
		string(alert.Severity),
		alert.MitigationAction,
		cID,
		cName,
		rtName,
		nodeName,
		nsName,
		podName,
		podUID,
		tenant,
		tgid,
		filename,
		mitreStr,
		alert.Lineage,
		alert.Timestamp.Format(time.RFC3339Nano),
		string(data),
	)
	return err
}

// WriteMitigation stores a containment record into SQLite.
func (s *SQLiteStorage) WriteMitigation(rec *mitigation.Record) error {
	if rec == nil {
		return nil
	}

	query := `
	INSERT OR REPLACE INTO mitigations (
		id, alert_id, rule_id, action_taken, mode,
		container_id, container_name, node_name, namespace, pod_name, tenant,
		tgid, success, message, timestamp
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
	`

	succInt := 0
	if rec.Success {
		succInt = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.Exec(query,
		rec.ID,
		rec.AlertID,
		rec.RuleID,
		string(rec.ActionTaken),
		rec.Mode,
		rec.ContainerID,
		rec.ContainerName,
		rec.NodeName,
		rec.Namespace,
		rec.PodName,
		rec.Tenant,
		rec.TGID,
		succInt,
		rec.Message,
		rec.Timestamp.Format(time.RFC3339Nano),
	)
	return err
}

// QueryEventsByContainer queries events for a given container ID.
func (s *SQLiteStorage) QueryEventsByContainer(containerID string, limit int) ([]*telemetry.SecurityEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query("SELECT raw_json FROM events WHERE container_id = ? ORDER BY seq_num ASC LIMIT ?", containerID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []*telemetry.SecurityEvent
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var ev telemetry.SecurityEvent
		if err := json.Unmarshal([]byte(raw), &ev); err == nil {
			events = append(events, &ev)
		}
	}
	return events, nil
}

// QueryAlertsBySeverity queries alerts matching a minimum severity.
func (s *SQLiteStorage) QueryAlertsBySeverity(severity string, limit int) ([]*detection.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query("SELECT raw_json FROM alerts WHERE severity = ? ORDER BY timestamp DESC LIMIT ?", severity, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []*detection.Alert
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			continue
		}
		var al detection.Alert
		if err := json.Unmarshal([]byte(raw), &al); err == nil {
			alerts = append(alerts, &al)
		}
	}
	return alerts, nil
}

// WriteResourceSample persists a Gate G2 cgroup v2 CPU/Memory/IO/PSI sample into resource_samples.
func (s *SQLiteStorage) WriteResourceSample(sample *resource.ResourceSample) error {
	if sample == nil {
		return nil
	}
	data, err := json.Marshal(sample)
	if err != nil {
		return err
	}

	var deltaInt int
	if sample.IsDeltaValid {
		deltaInt = 1
	}
	var memUnlimInt int
	if sample.Memory.UnlimitedMax {
		memUnlimInt = 1
	}

	nullableFloat := func(p *float64) any {
		if p == nil {
			return nil
		}
		return *p
	}
	psiFields := func(p resource.PSIMetrics) (someAvg10, someTotal, fullAvg10 any) {
		if p.Status == resource.StatusAvailable {
			if p.Some != nil {
				someAvg10 = p.Some.Avg10
				someTotal = p.Some.TotalUSec
			}
			if p.Full != nil {
				fullAvg10 = p.Full.Avg10
			}
		}
		return
	}

	cpuSomeAvg10, cpuSomeTotal, _ := psiFields(sample.CPUPressure)
	memSomeAvg10, memSomeTotal, memFullAvg10 := psiFields(sample.MemoryPressure)
	ioSomeAvg10, ioSomeTotal, ioFullAvg10 := psiFields(sample.IOPressure)

	query := `
	INSERT INTO resource_samples (
		sample_id, run_id, sequence, timestamp, interval_seconds,
		cluster_name, node_name, namespace, pod_name, pod_uid,
		container_id, container_name, runtime, cgroup_id, cgroup_path,
		tenant, tenant_source, attribution_confidence, generation, is_delta_valid,
		cpu_cores_consumed, cpu_percent_single, cpu_quota_util_pct, cpu_nr_throttled, cpu_throttled_usec, cpu_status,
		memory_current_bytes, memory_max_bytes, memory_unlimited, memory_limit_util_pct, memory_status,
		io_read_bps, io_write_bps, io_status,
		cpu_psi_some_avg10, cpu_psi_some_total_usec, cpu_psi_status,
		mem_psi_some_avg10, mem_psi_some_total_usec, mem_psi_full_avg10, mem_psi_status,
		io_psi_some_avg10, io_psi_some_total_usec, io_psi_full_avg10, io_psi_status,
		raw_json
	) VALUES (
		?, ?, ?, ?, ?,
		?, ?, ?, ?, ?,
		?, ?, ?, ?, ?,
		?, ?, ?, ?, ?,
		?, ?, ?, ?, ?, ?,
		?, ?, ?, ?, ?,
		?, ?, ?,
		?, ?, ?,
		?, ?, ?, ?,
		?, ?, ?, ?,
		?
	);`

	s.mu.Lock()
	defer s.mu.Unlock()

	_, err = s.db.Exec(query,
		sample.SampleID,
		sample.RunID,
		sample.Sequence,
		sample.Timestamp.Format(time.RFC3339Nano),
		sample.IntervalSeconds,
		sample.ClusterName,
		sample.NodeName,
		sample.Namespace,
		sample.PodName,
		sample.PodUID,
		sample.ContainerID,
		sample.ContainerName,
		sample.Runtime,
		sample.CgroupID,
		sample.CgroupPath,
		sample.Tenant,
		sample.TenantSource,
		sample.AttributionConfidence,
		sample.Generation,
		deltaInt,
		sample.CPU.CoresConsumed,
		sample.CPU.PercentSingleCPU,
		nullableFloat(sample.CPU.QuotaUtilizationPct),
		sample.CPU.NrThrottled,
		sample.CPU.ThrottledUSec,
		string(sample.CPU.Status),
		sample.Memory.CurrentBytes,
		sample.Memory.MaxBytes,
		memUnlimInt,
		nullableFloat(sample.Memory.LimitUtilizationPct),
		string(sample.Memory.Status),
		sample.IO.ReadBytesPerSec,
		sample.IO.WriteBytesPerSec,
		string(sample.IO.Status),
		cpuSomeAvg10, cpuSomeTotal, string(sample.CPUPressure.Status),
		memSomeAvg10, memSomeTotal, memFullAvg10, string(sample.MemoryPressure.Status),
		ioSomeAvg10, ioSomeTotal, ioFullAvg10, string(sample.IOPressure.Status),
		string(data),
	)
	return err
}

// HasResourceRunID reports whether the database already contains resource samples for runID.
func (s *SQLiteStorage) HasResourceRunID(runID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var hit int
	err := s.db.QueryRow("SELECT 1 FROM resource_samples WHERE run_id = ? LIMIT 1", runID).Scan(&hit)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// UpsertRunManifest records or updates the validity status of an experimental run.
func (s *SQLiteStorage) UpsertRunManifest(runID, status, reason string) error {
	if runID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO run_manifests (run_id, status, invalidation_reason, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(run_id) DO UPDATE SET
		   status = CASE WHEN run_manifests.status LIKE 'invalid%' THEN run_manifests.status ELSE excluded.status END,
		   invalidation_reason = CASE WHEN run_manifests.status LIKE 'invalid%' THEN run_manifests.invalidation_reason ELSE excluded.invalidation_reason END,
		   updated_at = excluded.updated_at;`,
		runID, status, reason, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

// GetRunManifest retrieves the recorded manifest status for runID.
func (s *SQLiteStorage) GetRunManifest(runID string) (status, reason string, found bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.db.QueryRow("SELECT status, invalidation_reason FROM run_manifests WHERE run_id = ?", runID).Scan(&status, &reason)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return status, reason, true, nil
}

// IsRunValidForResearch returns true only if runID has manifest status "valid".
func (s *SQLiteStorage) IsRunValidForResearch(runID string) (bool, string, error) {
	status, reason, found, err := s.GetRunManifest(runID)
	if err != nil {
		return false, err.Error(), err
	}
	if !found {
		return false, "run manifest not found", nil
	}
	if status != "valid" {
		if reason == "" {
			reason = "status=" + status
		}
		return false, reason, nil
	}
	return true, "", nil
}

// WriteCorrelation persists a Gate G3 cross-tenant correlation record into correlations table.
func (s *SQLiteStorage) WriteCorrelation(rec *correlation.CorrelationRecord) error {
	if rec == nil {
		return nil
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	boolInt := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(
		`INSERT INTO correlations (
			correlation_id, run_id, sequence, timestamp, classification, confidence, heuristic_impact_index,
			source_container_id, source_container_name, source_namespace, source_pod, source_node, source_tenant,
			affected_container_id, affected_container_name, affected_namespace, affected_pod, affected_node, affected_tenant,
			shared_node, source_precedes, recovery_observed, trigger_kind, trigger_rule_id, evidence_summary, raw_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		rec.CorrelationID, rec.RunID, rec.Sequence, rec.Timestamp.Format(time.RFC3339Nano),
		string(rec.Classification), string(rec.Confidence), rec.HeuristicImpactIndex,
		rec.Source.ContainerID, rec.Source.ContainerName, rec.Source.Namespace, rec.Source.PodName, rec.Source.NodeName, rec.Source.Tenant,
		rec.Affected.ContainerID, rec.Affected.ContainerName, rec.Affected.Namespace, rec.Affected.PodName, rec.Affected.NodeName, rec.Affected.Tenant,
		boolInt(rec.SharedNode), boolInt(rec.SourcePrecedesAffected), boolInt(rec.RecoveryObserved),
		rec.TriggerKind, rec.TriggerRuleID, rec.EvidenceSummary, string(data),
	)
	return err
}

// WriteContainmentAction persists a Gate G4 reversible containment or dry-run audit record.
func (s *SQLiteStorage) WriteContainmentAction(rec *containment.ContainmentRecord) error {
	if rec == nil {
		return nil
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(
		`INSERT INTO containment_actions (
			action_id, run_id, sequence, timestamp, mode, status, correlation_id,
			target_container_id, target_pod, target_tenant, action, proposed_cpu_max,
			orig_cpu_max, restored_cpu_max, rollback_reason, raw_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		rec.ActionID, rec.RunID, rec.Sequence, rec.Timestamp.Format(time.RFC3339Nano),
		string(rec.Mode), string(rec.Status), rec.CorrelationID,
		rec.TargetContainerID, rec.TargetPodName, rec.TargetTenant, string(rec.Action),
		rec.ProposedCPUMax, rec.OriginalSnapshot.CPUMaxRaw, rec.RestoredSnapshot.CPUMaxRaw,
		rec.RollbackReason, string(data),
	)
	return err
}

// HasCorrelationRunID reports whether SQLite already holds correlations for runID.
func (s *SQLiteStorage) HasCorrelationRunID(runID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var hit int
	err := s.db.QueryRow("SELECT 1 FROM correlations WHERE run_id = ? LIMIT 1", runID).Scan(&hit)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Close closes the SQLite database handle.
func (s *SQLiteStorage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
