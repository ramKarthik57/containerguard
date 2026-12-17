package export

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"context"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/telemetry"
)

type mockProv struct {
	snap telemetry.MetricsSnapshot
}

func (m *mockProv) Snapshot() telemetry.MetricsSnapshot {
	return m.snap
}

func TestMultiSinkExporter(t *testing.T) {
	tmpDir := t.TempDir()
	evLog := filepath.Join(tmpDir, "events.jsonl")
	alLog := filepath.Join(tmpDir, "alerts.jsonl")
	mtLog := filepath.Join(tmpDir, "mitigations.jsonl")

	prov := &mockProv{
		snap: telemetry.MetricsSnapshot{
			KernelHookInvocations:  100,
			KernelRingBufferSubmit: 90,
			KernelRingBufferDrops:  10,
			EventsProcessed:        90,
		},
	}

	cfg := policy.ExportConfig{
		JSONL: policy.JSONLExportConfig{
			EventsLog:      evLog,
			AlertsLog:      alLog,
			MitigationsLog: mtLog,
		},
		Prometheus: policy.PrometheusConfig{
			Enabled:    true,
			ListenAddr: "127.0.0.1:19115",
			Path:       "/metrics",
		},
	}

	exporter, err := NewMultiSinkExporter(cfg, prov)
	if err != nil {
		t.Fatalf("NewMultiSinkExporter failed: %v", err)
	}
	defer exporter.Close()

	// 1. Export Event
	ev := &telemetry.SecurityEvent{
		SeqNum:        1,
		Filename:      "/bin/ls",
		ContainerID:   "cont-1",
		ContainerName: "test-cont",
	}
	if err := exporter.ExportEvent(ev); err != nil {
		t.Errorf("ExportEvent failed: %v", err)
	}

	// 2. Export Alert
	al := &detection.Alert{
		ID:       "ALERT-1",
		RuleID:   "CG-RULE-001",
		Severity: detection.SeverityCritical,
		Title:    "Test Alert",
	}
	if err := exporter.ExportAlert(al); err != nil {
		t.Errorf("ExportAlert failed: %v", err)
	}

	// 3. Export Mitigation
	rec := &mitigation.Record{
		ID:          "MIT-1",
		ActionTaken: mitigation.ActionKill,
		Success:     true,
	}
	if err := exporter.ExportMitigation(rec); err != nil {
		t.Errorf("ExportMitigation failed: %v", err)
	}

	// 4. Verify Prometheus Handler
	req := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	exporter.handlePrometheusMetrics(w, req)

	resp := w.Result()
	body, _ := io.ReadAll(resp.Body)
	respStr := string(body)

	if !strings.Contains(respStr, "containerguard_hook_calls_total 100") {
		t.Errorf("Missing hook calls metric in prometheus output")
	}
	if !strings.Contains(respStr, "containerguard_loss_invariant_satisfied 1") {
		t.Errorf("Expected loss invariant satisfied 1, got:\n%s", respStr)
	}
	if !strings.Contains(respStr, `containerguard_alerts_total{rule_id="CG-RULE-001",severity="CRITICAL"} 1`) {
		t.Errorf("Missing alert counter in prometheus output:\n%s", respStr)
	}
	if !strings.Contains(respStr, `containerguard_mitigations_total{action="kill",success="true"} 1`) {
		t.Errorf("Missing mitigation counter in prometheus output:\n%s", respStr)
	}

	// 5. Verify JSONL files created and non-empty
	if evData, err := os.ReadFile(evLog); err != nil || len(evData) == 0 {
		t.Errorf("Events log not written properly")
	}
	if alData, err := os.ReadFile(alLog); err != nil || len(alData) == 0 {
		t.Errorf("Alerts log not written properly")
	}
	if mtData, err := os.ReadFile(mtLog); err != nil || len(mtData) == 0 {
		t.Errorf("Mitigations log not written properly")
	}
}

func TestWebhookDispatch(t *testing.T) {
	var received atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := policy.ExportConfig{
		Webhook: policy.WebhookConfig{
			Enabled: true,
			URL:     server.URL,
			Timeout: 1 * time.Second,
		},
	}

	exporter, err := NewMultiSinkExporter(cfg, nil)
	if err != nil {
		t.Fatalf("NewMultiSinkExporter failed: %v", err)
	}
	defer exporter.Close()

	al := &detection.Alert{
		ID:       "ALERT-WEBHOOK",
		RuleID:   "CG-RULE-002",
		Severity: detection.SeverityHigh,
	}
	_ = exporter.ExportAlert(al)

	// Wait up to 500ms for async webhook
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if received.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !received.Load() {
		t.Errorf("Webhook was not received by test server")
	}
}

func TestExportSingleWriterNoDuplicates(t *testing.T) {
	tmpDir := t.TempDir()
	evLog := filepath.Join(tmpDir, "events.jsonl")
	alLog := filepath.Join(tmpDir, "alerts.jsonl")
	mtLog := filepath.Join(tmpDir, "mitigations.jsonl")
	dbPath := filepath.Join(tmpDir, "evidence.db")

	acc := &telemetry.TelemetryAccounting{}
	cfg := policy.ExportConfig{
		JSONL: policy.JSONLExportConfig{
			EventsLog:      evLog,
			AlertsLog:      alLog,
			MitigationsLog: mtLog,
		},
		SQLite: policy.SQLiteExportConfig{
			Enabled: true,
			Path:    dbPath,
		},
	}

	exporter, err := NewMultiSinkExporter(cfg, acc)
	if err != nil {
		t.Fatalf("NewMultiSinkExporter failed: %v", err)
	}
	defer exporter.Close()

	const n = 5
	for i := 1; i <= n; i++ {
		ev := &telemetry.SecurityEvent{
			SeqNum:        uint64(i),
			Filename:      "/bin/date",
			Comm:          "date",
			ContainerID:   "cont-1",
			ContainerName: "cg-lab-1",
			CapturedAt:    time.Now(),
			State:         telemetry.AttributionResolved,
		}
		if err := exporter.ExportEvent(ev); err != nil {
			t.Fatalf("ExportEvent %d failed: %v", i, err)
		}
		al := &detection.Alert{
			ID:        "ALERT-" + string(rune('0'+i)),
			RuleID:    "CG-RULE-003",
			Severity:  detection.SeverityMedium,
			Title:     "Test",
			Timestamp: time.Now(),
			Event:     ev,
		}
		if err := exporter.ExportAlert(al); err != nil {
			t.Fatalf("ExportAlert %d failed: %v", i, err)
		}
		rec := &mitigation.Record{
			ID:          "MIT-" + string(rune('0'+i)),
			AlertID:     al.ID,
			RuleID:      al.RuleID,
			ActionTaken: mitigation.ActionAlert,
			Mode:        "audit",
			Success:     true,
			Message:     "Audit",
			Timestamp:   time.Now(),
		}
		if err := exporter.ExportMitigation(rec); err != nil {
			t.Fatalf("ExportMitigation %d failed: %v", i, err)
		}
	}

	for _, path := range []string{evLog, alLog, mtLog} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile %s failed: %v", path, err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) != n {
			t.Errorf("expected exactly %d non-duplicated lines in %s, got %d", n, path, len(lines))
		}
	}

	attempted, succeeded, failed := exporter.PersistenceStats()
	if attempted != 3*n || succeeded != 3*n || failed != 0 {
		t.Errorf("unexpected persistence stats: attempted=%d succeeded=%d failed=%d", attempted, succeeded, failed)
	}
	if acc.PersistenceAttempted.Load() != 3*n || acc.PersistenceFailed.Load() != 0 {
		t.Errorf("TelemetryAccounting persistence counters mismatch: %+v", acc.Snapshot())
	}
}

func TestExportSurfacesWriteErrorsAndCountsFailures(t *testing.T) {
	tmpDir := t.TempDir()
	evLog := filepath.Join(tmpDir, "events.jsonl")
	alLog := filepath.Join(tmpDir, "alerts.jsonl")
	mtLog := filepath.Join(tmpDir, "mitigations.jsonl")
	dbPath := filepath.Join(tmpDir, "evidence.db")

	acc := &telemetry.TelemetryAccounting{}
	exporter, err := NewMultiSinkExporter(policy.ExportConfig{
		JSONL: policy.JSONLExportConfig{
			EventsLog:      evLog,
			AlertsLog:      alLog,
			MitigationsLog: mtLog,
		},
		SQLite: policy.SQLiteExportConfig{
			Enabled: true,
			Path:    dbPath,
		},
	}, acc)
	if err != nil {
		t.Fatalf("NewMultiSinkExporter failed: %v", err)
	}

	// Close underlying sinks prematurely to force real I/O + SQLite write failures
	if err := exporter.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	ev := &telemetry.SecurityEvent{SeqNum: 1, Filename: "/bin/ls", CapturedAt: time.Now()}
	if err := exporter.ExportEvent(ev); err == nil {
		t.Errorf("expected ExportEvent on closed sink to return an error")
	}
	if err := exporter.ExportAlert(&detection.Alert{ID: "A1", RuleID: "CG-RULE-001", Severity: detection.SeverityCritical, Event: ev}); err == nil {
		t.Errorf("expected ExportAlert on closed sink to return an error")
	}
	if err := exporter.ExportMitigation(&mitigation.Record{ID: "M1", ActionTaken: mitigation.ActionAlert}); err == nil {
		t.Errorf("expected ExportMitigation on closed sink to return an error")
	}

	attempted, succeeded, failed := exporter.PersistenceStats()
	if attempted != 3 || succeeded != 0 || failed != 3 {
		t.Errorf("expected attempted=3 succeeded=0 failed=3, got %d/%d/%d", attempted, succeeded, failed)
	}

	req := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	exporter.handlePrometheusMetrics(w, req)
	body := w.Body.String()
	if !strings.Contains(body, "containerguard_persistence_failed_total 3") {
		t.Errorf("expected Prometheus metrics to expose persistence failure count, got:\n%s", body)
	}
}

func TestPrometheusNonLoopbackRejected(t *testing.T) {
	for _, addr := range []string{":9115", "0.0.0.0:9115", "192.168.1.10:9115"} {
		exp, err := NewMultiSinkExporter(policy.ExportConfig{
			Prometheus: policy.PrometheusConfig{
				Enabled:    true,
				ListenAddr: addr,
				Path:       "/metrics",
			},
		}, nil)
		if err != nil {
			t.Fatalf("NewMultiSinkExporter failed: %v", err)
		}
		if err := exp.StartPrometheusServer(context.Background()); err == nil {
			t.Errorf("expected StartPrometheusServer to reject non-loopback address %q", addr)
		}
		_ = exp.Close()
	}
}
