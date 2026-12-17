package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cg-smoke-test/internal/correlation"
	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/storage"
	"cg-smoke-test/internal/telemetry"
)

func TestValidateServerConfigEnforcesLoopbackOnlyAndAuth(t *testing.T) {
	// 1. Loopback read-only valid without token
	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		if err := ValidateServerConfig(Config{
			BindAddr: host,
			Port:     8080,
		}); err != nil {
			t.Fatalf("expected loopback %q read-only config to be valid, got: %v", host, err)
		}
	}

	// 2. Non-local bind MUST be rejected unconditionally in Gate G0 (even with strong token)
	for _, badHost := range []string{"0.0.0.0", "192.168.1.50", "::", "example.com"} {
		if err := ValidateServerConfig(Config{
			BindAddr:   badHost,
			Port:       8080,
			AdminToken: "0123456789abcdef0123",
		}); err == nil {
			t.Errorf("expected non-local bind %q to be rejected", badHost)
		}
	}

	// 3. EnableControls on loopback rejected without >=16 char AdminToken
	if err := ValidateServerConfig(Config{
		BindAddr:       "127.0.0.1",
		Port:           8080,
		EnableControls: true,
		AdminToken:     "",
	}); err == nil {
		t.Errorf("expected EnableControls without token to be rejected")
	}
}

func TestWebReadOnlyRejectsMutationsAndAllowsReads(t *testing.T) {
	srv := NewServer(Config{
		BindAddr:       "127.0.0.1",
		Port:           8080,
		EnableControls: false,
	})
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected GET /api/status 200, got %d", rec.Code)
	}
	var st StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("failed decoding status JSON: %v", err)
	}
	if !st.ReadOnly || st.ControlsEnabled || st.DaemonCtrlState != "disabled" {
		t.Errorf("expected ReadOnly=true ControlsEnabled=false DaemonCtrlState=disabled, got %+v", st)
	}

	for _, path := range []string{"/api/action/simulate", "/api/action/hot-reload", "/api/action/daemon?action=stop"} {
		mReq := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{"type":"benign"}`))
		mRec := httptest.NewRecorder()
		handler.ServeHTTP(mRec, mReq)
		if mRec.Code != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden for %s in read-only mode, got %d", path, mRec.Code)
		}
	}
}

func TestWebOperatorAuthCSRFAllowlistAndDisabledDaemonControls(t *testing.T) {
	const token = "test-operator-secret-token-123456"

	srv := NewServer(Config{
		BindAddr:       "127.0.0.1",
		Port:           8080,
		EnableControls: true,
		AdminToken:     token,
	})
	handler := srv.Handler()

	// 1. Daemon reload/stop endpoints MUST remain disabled (403) even with valid operator token!
	for _, daemonPath := range []string{"/api/action/hot-reload", "/api/action/daemon?action=stop"} {
		dReq := httptest.NewRequest(http.MethodPost, daemonPath, nil)
		dReq.Header.Set("X-CG-Token", token)
		dReq.Header.Set("Origin", "http://127.0.0.1:8080")
		dRec := httptest.NewRecorder()
		handler.ServeHTTP(dRec, dReq)
		if dRec.Code != http.StatusForbidden {
			t.Errorf("expected disabled daemon control %s to return 403 even with token, got %d", daemonPath, dRec.Code)
		}
	}

	// 2. Missing token on simulate -> 401
	req := httptest.NewRequest(http.MethodPost, "/api/action/simulate", bytes.NewBufferString(`{"type":"benign"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without token on simulate, got %d", rec.Code)
	}

	// 3. Cross-site CSRF header on simulate -> 403
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/action/simulate", bytes.NewBufferString(`{"type":"benign"}`))
	csrfReq.Header.Set("X-CG-Token", token)
	csrfReq.Header.Set("Origin", "https://attacker.example")
	csrfRec := httptest.NewRecorder()
	handler.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 on cross-origin POST simulate, got %d", csrfRec.Code)
	}

	// 4. Non-disposable container ID in simulate -> 403
	simReq := httptest.NewRequest(http.MethodPost, "/api/action/simulate", bytes.NewBufferString(`{"type":"benign","container_id":"cg-test-a"}`))
	simReq.Header.Set("Authorization", "Bearer "+token)
	simReq.Header.Set("Origin", "http://127.0.0.1:8080")
	simRec := httptest.NewRecorder()
	handler.ServeHTTP(simRec, simReq)
	if simRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 when targeting protected baseline container cg-test-a, got %d: %s", simRec.Code, simRec.Body.String())
	}
}

func TestWebSimulationCorrelationUsesContainerIDAndTimeWindow(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "evidence.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage failed: %v", err)
	}

	now := time.Now().UTC()
	windowStart := now.Add(-500 * time.Millisecond)

	// 1. Historical event with SAME container_name ("cg-lab-reused") but DIFFERENT container_id -> MUST BE IGNORED
	histOtherID := &telemetry.SecurityEvent{
		SeqNum: 1, KernelTimeNS: 100, CapturedAt: now.Add(-100 * time.Millisecond),
		CgroupID: 401, ContainerID: "old-container-id-111111", ContainerName: "cg-lab-reused",
		TGID: 101, StartTimeNS: 100, Comm: "nsenter", Filename: "/usr/bin/nsenter", State: telemetry.AttributionResolved,
	}
	_ = store.WriteEvent(histOtherID)
	_ = store.WriteAlert(&detection.Alert{
		ID: "ALERT-OLD-NAME", RuleID: "CG-RULE-001", Severity: detection.SeverityCritical,
		MitigationAction: "kill", Timestamp: now.Add(-100 * time.Millisecond), Event: histOtherID,
	})

	// 2. Stale event with SAME target container_id ("target-id-999999") but BEFORE windowStart -> MUST BE IGNORED
	staleSameID := &telemetry.SecurityEvent{
		SeqNum: 2, KernelTimeNS: 200, CapturedAt: windowStart.Add(-5 * time.Second),
		CgroupID: 402, ContainerID: "target-id-999999", ContainerName: "cg-lab-reused",
		TGID: 102, StartTimeNS: 200, Comm: "sh", Filename: "/bin/sh", State: telemetry.AttributionResolved,
	}
	_ = store.WriteEvent(staleSameID)
	_ = store.WriteAlert(&detection.Alert{
		ID: "ALERT-BEFORE-WINDOW", RuleID: "CG-RULE-003", Severity: detection.SeverityMedium,
		MitigationAction: "alert", Timestamp: windowStart.Add(-5 * time.Second), Event: staleSameID,
	})

	// 3. Fresh event matching exact immutable container_id AND inside windowStart (in AUDIT mode)
	freshMatch := &telemetry.SecurityEvent{
		SeqNum: 3, KernelTimeNS: 300, CapturedAt: now,
		CgroupID: 402, ContainerID: "target-id-999999", ContainerName: "cg-lab-reused",
		TGID: 103, StartTimeNS: 300, Comm: "dropper", Filename: "/tmp/malicious.sh", State: telemetry.AttributionResolved,
	}
	_ = store.WriteEvent(freshMatch)
	_ = store.WriteAlert(&detection.Alert{
		ID: "ALERT-FRESH", RuleID: "CG-RULE-002", Severity: detection.SeverityHigh,
		MitigationAction: "kill", Timestamp: now, Event: freshMatch,
	})
	_ = store.WriteMitigation(&mitigation.Record{
		ID: "MIT-FRESH", AlertID: "ALERT-FRESH", RuleID: "CG-RULE-002", ActionTaken: mitigation.ActionKill,
		Mode: "audit", ContainerID: "target-id-999999", ContainerName: "cg-lab-reused", TGID: 103,
		Success: true, Message: "Audit logged", Timestamp: now,
	})
	_ = store.Close()

	srv := NewServer(Config{BindAddr: "127.0.0.1", Port: 8080, DBPath: dbPath})
	srv.initDB()
	defer srv.db.Close()

	obsAlerts, obsMitigs := srv.queryObservedForContainerID("target-id-999999", windowStart)
	if len(obsAlerts) != 1 || obsAlerts[0].ID != "ALERT-FRESH" {
		t.Fatalf("expected strictly 1 alert ALERT-FRESH matched by ID+window, got %+v", obsAlerts)
	}
	if len(obsMitigs) != 1 || obsMitigs[0].ID != "MIT-FRESH" {
		t.Fatalf("expected strictly 1 mitigation MIT-FRESH, got %+v", obsMitigs)
	}

	// Verify audit alert sets ActivityDetected=true + RecommendedActions, while ContainmentSucceeded=false
	var resp AuditRespCheck
	var simResp SimulationResponse
	summarizeObservedSimulation(&simResp, obsAlerts, obsMitigs)
	_ = resp
	if !simResp.ActivityDetected || len(simResp.RecommendedActions) != 1 {
		t.Fatalf("expected ActivityDetected=true and 1 audit recommendation, got %+v", simResp)
	}
	if len(simResp.ExecutedMitigations) != 0 || simResp.ContainmentSucceeded {
		t.Fatalf("audit-only alert MUST NOT report ExecutedMitigations or ContainmentSucceeded=true; got %+v", simResp)
	}

	// Verify enforce + success=true DOES set ContainmentSucceeded=true
	var enfResp SimulationResponse
	summarizeObservedSimulation(&enfResp, obsAlerts, []ObservedMitigation{{
		ID: "MIT-ENF", AlertID: "ALERT-FRESH", RuleID: "CG-RULE-002", ActionTaken: "kill", Mode: "enforce", Success: true,
	}})
	if len(enfResp.ExecutedMitigations) != 1 || !enfResp.ContainmentSucceeded {
		t.Fatalf("expected enforce kill with success=true to set ContainmentSucceeded=true, got %+v", enfResp)
	}
}

type AuditRespCheck struct{}

func TestWebAllowlistedBoundedQuery(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "evidence.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage failed: %v", err)
	}
	ev := &telemetry.SecurityEvent{
		SeqNum:        1,
		KernelTimeNS:  1000,
		CapturedAt:    time.Now(),
		CgroupID:      400,
		ContainerID:   "cont-lab",
		ContainerName: "cg-lab-1",
		TGID:          123,
		StartTimeNS:   100,
		Comm:          "nsenter",
		Filename:      "/usr/bin/nsenter",
		State:         telemetry.AttributionResolved,
	}
	_ = store.WriteEvent(ev)
	_ = store.WriteAlert(&detection.Alert{
		ID: "ALERT-1", RuleID: "CG-RULE-001", Title: "Breakout", Severity: detection.SeverityCritical,
		MitigationAction: "alert", Timestamp: time.Now(), Event: ev,
	})
	_ = store.WriteMitigation(&mitigation.Record{
		ID: "MIT-1", AlertID: "ALERT-1", RuleID: "CG-RULE-001", ActionTaken: mitigation.ActionAlert,
		Mode: "audit", ContainerID: "cont-lab", ContainerName: "cg-lab-1", TGID: 123,
		Success: true, Message: "Audit logged", Timestamp: time.Now(),
	})
	_ = store.Close()

	srv := NewServer(Config{
		BindAddr: "127.0.0.1",
		Port:     8080,
		DBPath:   dbPath,
	})
	srv.initDB()
	defer srv.db.Close()
	handler := srv.Handler()

	rawReq := httptest.NewRequest(http.MethodGet, "/api/query?q=SELECT+1", nil)
	rawRec := httptest.NewRecorder()
	handler.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 for raw ?q= SQL, got %d", rawRec.Code)
	}

	limReq := httptest.NewRequest(http.MethodGet, "/api/query?preset=alerts&limit=500", nil)
	limRec := httptest.NewRecorder()
	handler.ServeHTTP(limRec, limReq)
	if limRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for limit=500, got %d", limRec.Code)
	}

	for _, preset := range []string{"alerts", "mitigations", "events", "summary", "k8s_tenants", "resources"} {
		pReq := httptest.NewRequest(http.MethodGet, "/api/query?preset="+preset+"&limit=5", nil)
		pRec := httptest.NewRecorder()
		handler.ServeHTTP(pRec, pReq)
		if pRec.Code != http.StatusOK {
			t.Errorf("expected 200 for preset=%s, got %d: %s", preset, pRec.Code, pRec.Body.String())
		}
	}
}

func TestWebKubernetesMetadataAndTenantPreset(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "k8s_evidence.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage failed: %v", err)
	}
	ev := &telemetry.SecurityEvent{
		SeqNum:        10,
		KernelTimeNS:  5000,
		CapturedAt:    time.Now(),
		CgroupID:      777,
		ContainerID:   "cid-k8s-1",
		ContainerName: "cg-tenant-alpha/alpha-api/api",
		Runtime:       "containerd",
		NodeName:      "containerguard-g1-worker",
		Namespace:     "cg-tenant-alpha",
		PodName:       "alpha-api",
		PodUID:        "aaaa-1111",
		Tenant:        "alpha-corp",
		TenantSource:  "pod_label:containerguard.io/tenant",
		TGID:          900,
		StartTimeNS:   100,
		Comm:          "sh",
		Filename:      "/tmp/mal.sh",
		State:         telemetry.AttributionResolved,
	}
	_ = store.WriteEvent(ev)
	_ = store.WriteAlert(&detection.Alert{
		ID: "ALERT-K8S-1", RuleID: "CG-RULE-002", Title: "Writable Exec", Severity: detection.SeverityHigh,
		MitigationAction: "alert", Timestamp: time.Now(), Event: ev,
	})
	_ = store.Close()

	srv := NewServer(Config{BindAddr: "127.0.0.1", Port: 8080, DBPath: dbPath})
	srv.initDB()
	defer srv.db.Close()
	handler := srv.Handler()

	for _, tc := range []struct {
		url      string
		expected string
	}{
		{"/api/events?limit=5", `"tenant":"alpha-corp"`},
		{"/api/alerts", `"namespace":"cg-tenant-alpha"`},
		{"/api/query?preset=k8s_tenants&limit=5", `"alpha-api"`},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.expected) {
			t.Fatalf("endpoint %s expected substring %q (code=%d): %s", tc.url, tc.expected, rec.Code, rec.Body.String())
		}
	}
}

func TestWebResourceTelemetryAndFilters(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "g2_res.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage: %v", err)
	}
	quotaUtil := 42.5
	memUtil := 60.0
	_ = store.WriteResourceSample(&resource.ResourceSample{
		SampleID:        "run1-000001-cid1",
		RunID:           "run1",
		Sequence:        1,
		Timestamp:       time.Now().UTC(),
		IntervalSeconds: 1.0,
		NodeName:        "containerguard-g1-worker",
		Namespace:       "cg-tenant-alpha",
		PodName:         "alpha-cpu-pod",
		PodUID:          "uid-a1",
		ContainerID:     "cid111",
		ContainerName:   "cg-tenant-alpha/alpha-cpu-pod/app",
		Runtime:         "containerd",
		CgroupID:        501,
		CgroupPath:      "/kubepods.slice/pod-a1/cri-containerd-cid111.scope",
		Tenant:          "alpha-corp",
		IsDeltaValid:    true,
		CPU: resource.CPUTelemetry{
			Status:              resource.StatusAvailable,
			CoresConsumed:       0.2125,
			PercentSingleCPU:    21.25,
			QuotaUtilizationPct: &quotaUtil,
		},
		Memory: resource.MemoryTelemetry{
			Status:              resource.StatusAvailable,
			CurrentBytes:        40265318,
			MaxBytes:            67108864,
			LimitUtilizationPct: &memUtil,
		},
		IO:             resource.IOTelemetry{Status: resource.StatusAvailable, WriteBytesPerSec: 8192},
		CPUPressure:    resource.PSIMetrics{Status: resource.StatusAvailable, Some: &resource.PSIWindow{Avg10: 1.25, TotalUSec: 12000}},
		MemoryPressure: resource.PSIMetrics{Status: resource.StatusUnsupported},
		IOPressure:     resource.PSIMetrics{Status: resource.StatusAvailable, Some: &resource.PSIWindow{Avg10: 0.0, TotalUSec: 0}},
	})
	_ = store.Close()

	srv := NewServer(Config{BindAddr: "127.0.0.1", Port: 8080, DBPath: dbPath})
	srv.initDB()
	defer srv.db.Close()
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/resources?tenant=alpha-corp&pod=alpha-cpu-pod&container_id=cid111", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"alpha-cpu-pod"`) || !strings.Contains(rec.Body.String(), `"unsupported"`) || !strings.Contains(rec.Body.String(), `"containers":[`) || !strings.Contains(rec.Body.String(), `"is_stale":false`) {
		t.Fatalf("unexpected /api/resources response (code=%d): %s", rec.Code, rec.Body.String())
	}

	// Verify expired historical sample is explicitly marked stale
	store2, err := storage.NewSQLiteStorage(filepath.Join(tmpDir, "stale_res.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store2.WriteResourceSample(&resource.ResourceSample{
		SampleID: "old-1", RunID: "old", Sequence: 1, Timestamp: time.Now().UTC().Add(-2 * time.Minute),
		IntervalSeconds: 1.0, ContainerID: "cid-old", ContainerName: "old-c", CgroupID: 99, CgroupPath: "/old",
		CPU: resource.CPUTelemetry{Status: resource.StatusAvailable}, Memory: resource.MemoryTelemetry{Status: resource.StatusAvailable}, IO: resource.IOTelemetry{Status: resource.StatusAvailable},
		CPUPressure: resource.PSIMetrics{Status: resource.StatusUnsupported}, MemoryPressure: resource.PSIMetrics{Status: resource.StatusAvailable}, IOPressure: resource.PSIMetrics{Status: resource.StatusAvailable},
	})
	_ = store2.Close()
	srvStale := NewServer(Config{BindAddr: "127.0.0.1", Port: 8080, DBPath: filepath.Join(tmpDir, "stale_res.db"), ResourceInterval: time.Second})
	srvStale.initDB()
	defer srvStale.db.Close()
	sReq := httptest.NewRequest(http.MethodGet, "/api/resources", nil)
	sRec := httptest.NewRecorder()
	srvStale.Handler().ServeHTTP(sRec, sReq)
	if !strings.Contains(sRec.Body.String(), `"all_stale":true`) || !strings.Contains(sRec.Body.String(), `"is_stale":true`) {
		t.Fatalf("expected stale historical indicator on old samples, got: %s", sRec.Body.String())
	}

	reqMiss := httptest.NewRequest(http.MethodGet, "/api/resources?tenant=nonexistent", nil)
	recMiss := httptest.NewRecorder()
	handler.ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusOK || !strings.Contains(recMiss.Body.String(), `"count":0`) {
		t.Fatalf("expected 0 matching samples for nonexistent tenant filter, got: %s", recMiss.Body.String())
	}
}

func TestWebCorrelationsEndpointAndPreset(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "g3_corr.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage: %v", err)
	}
	if err := store.WriteCorrelation(&correlation.CorrelationRecord{
		CorrelationID:          "run_g3-corr-000001-a-b",
		RunID:                  "run_g3",
		Sequence:               1,
		Timestamp:              time.Now().UTC(),
		Classification:         correlation.ClassPotentialResourceContention,
		Confidence:             correlation.ConfidenceHigh,
		HeuristicImpactIndex:   0.712,
		Source:                 correlation.WorkloadRef{ContainerID: "a1", PodName: "alpha-burst", NodeName: "w1", Tenant: "alpha-corp"},
		Affected:               correlation.WorkloadRef{ContainerID: "b1", PodName: "beta-victim", NodeName: "w1", Tenant: "beta-payments"},
		SharedNode:             true,
		SourcePrecedesAffected: true,
		RecoveryObserved:       true,
		TriggerKind:            "security_alert",
		TriggerRuleID:          "CG-RULE-002",
		EvidenceSummary:        "Potential same-node contention alpha-corp -> beta-payments",
		Mode:                   "audit",
	}); err != nil {
		t.Fatalf("WriteCorrelation: %v", err)
	}
	_ = store.Close()

	srv := NewServer(Config{BindAddr: "127.0.0.1", Port: 8080, DBPath: dbPath})
	srv.initDB()
	defer srv.db.Close()
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/correlations?classification=potential_resource_contention&tenant=beta-payments", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"alpha-burst"`) || !strings.Contains(rec.Body.String(), `"heuristic_impact_index":0.712`) {
		t.Fatalf("unexpected /api/correlations response (code=%d): %s", rec.Code, rec.Body.String())
	}

	pReq := httptest.NewRequest(http.MethodGet, "/api/query?preset=correlations&limit=5", nil)
	pRec := httptest.NewRecorder()
	handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK || !strings.Contains(pRec.Body.String(), `"potential_resource_contention"`) {
		t.Fatalf("unexpected ?preset=correlations response (code=%d): %s", pRec.Code, pRec.Body.String())
	}
}
