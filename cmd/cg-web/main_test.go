package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/storage"
	"cg-smoke-test/internal/telemetry"
)

func TestValidateServerConfigRejectsNonLocalAndUnauthenticatedControls(t *testing.T) {
	// 1. Default loopback read-only is valid without token
	if err := ValidateServerConfig(Config{
		BindAddr: "127.0.0.1",
		Port:     8080,
	}); err != nil {
		t.Fatalf("expected loopback read-only config to be valid, got: %v", err)
	}

	// 2. Non-local bind rejected without AllowNonLocal
	if err := ValidateServerConfig(Config{
		BindAddr:   "0.0.0.0",
		Port:       8080,
		AdminToken: "0123456789abcdef",
	}); err == nil {
		t.Errorf("expected non-local bind 0.0.0.0 without AllowNonLocal to be rejected")
	}

	// 3. Non-local bind with AllowNonLocal rejected without strong AdminToken
	if err := ValidateServerConfig(Config{
		BindAddr:      "0.0.0.0",
		Port:          8080,
		AllowNonLocal: true,
		AdminToken:    "short",
	}); err == nil {
		t.Errorf("expected non-local bind without >=16 char token to be rejected")
	}

	// 4. EnableControls on loopback rejected without >=16 char AdminToken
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
		EnableControls: false, // Read-only default
	})
	handler := srv.Handler()

	// 1. GET /api/status succeeds with read_only=true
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
	if !st.ReadOnly || st.ControlsEnabled {
		t.Errorf("expected ReadOnly=true ControlsEnabled=false, got %+v", st)
	}

	// 2. All mutating POST endpoints return 403 Forbidden in read-only mode
	for _, path := range []string{"/api/action/simulate", "/api/action/hot-reload", "/api/action/daemon?action=stop"} {
		mReq := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{"type":"benign"}`))
		mRec := httptest.NewRecorder()
		handler.ServeHTTP(mRec, mReq)
		if mRec.Code != http.StatusForbidden {
			t.Errorf("expected 403 Forbidden for %s in read-only mode, got %d", path, mRec.Code)
		}
	}
}

func TestWebOperatorAuthCSRFAndAllowlist(t *testing.T) {
	const token = "test-operator-secret-token-123456"

	t.Run("loopback_with_controls_enforces_token_csrf_and_allowlist", func(t *testing.T) {
		srv := NewServer(Config{
			BindAddr:       "127.0.0.1",
			Port:           8080,
			EnableControls: true,
			AdminToken:     token,
		})
		handler := srv.Handler()

		// Missing token -> 401
		req := httptest.NewRequest(http.MethodPost, "/api/action/hot-reload", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 without token, got %d", rec.Code)
		}

		// Cross-site CSRF header -> 403
		csrfReq := httptest.NewRequest(http.MethodPost, "/api/action/hot-reload", nil)
		csrfReq.Header.Set("X-CG-Token", token)
		csrfReq.Header.Set("Origin", "https://attacker.example")
		csrfRec := httptest.NewRecorder()
		handler.ServeHTTP(csrfRec, csrfReq)
		if csrfRec.Code != http.StatusForbidden {
			t.Errorf("expected 403 on cross-origin POST, got %d", csrfRec.Code)
		}

		// Non-disposable container ID in simulate -> 403
		simReq := httptest.NewRequest(http.MethodPost, "/api/action/simulate", bytes.NewBufferString(`{"type":"benign","container_id":"cg-test-a"}`))
		simReq.Header.Set("Authorization", "Bearer "+token)
		simReq.Header.Set("Origin", "http://127.0.0.1:8080")
		simRec := httptest.NewRecorder()
		handler.ServeHTTP(simRec, simReq)
		if simRec.Code != http.StatusForbidden {
			t.Errorf("expected 403 when targeting protected baseline container cg-test-a, got %d: %s", simRec.Code, simRec.Body.String())
		}
	})

	t.Run("non_local_requires_auth_for_reads_too", func(t *testing.T) {
		srv := NewServer(Config{
			BindAddr:       "0.0.0.0",
			Port:           8080,
			AllowNonLocal:  true,
			EnableControls: false,
			AdminToken:     token,
		})
		handler := srv.Handler()

		unauthReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, unauthReq)
		if unauthRec.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 on non-local unauthenticated /api/status, got %d", unauthRec.Code)
		}

		authReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		authReq.Header.Set("X-CG-Token", token)
		authRec := httptest.NewRecorder()
		handler.ServeHTTP(authRec, authReq)
		if authRec.Code != http.StatusOK {
			t.Errorf("expected 200 on non-local authenticated /api/status, got %d", authRec.Code)
		}
	})
}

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

	// 1. Raw SQL rejected -> 403
	rawReq := httptest.NewRequest(http.MethodGet, "/api/query?q=SELECT+1", nil)
	rawRec := httptest.NewRecorder()
	handler.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 for raw ?q= SQL, got %d", rawRec.Code)
	}

	// 2. Out-of-bounds limit rejected -> 400
	limReq := httptest.NewRequest(http.MethodGet, "/api/query?preset=alerts&limit=500", nil)
	limRec := httptest.NewRecorder()
	handler.ServeHTTP(limRec, limReq)
	if limRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for limit=500, got %d", limRec.Code)
	}

	// 3. Valid allowlisted presets succeed
	for _, preset := range []string{"alerts", "mitigations", "events", "summary"} {
		pReq := httptest.NewRequest(http.MethodGet, "/api/query?preset="+preset+"&limit=5", nil)
		pRec := httptest.NewRecorder()
		handler.ServeHTTP(pRec, pReq)
		if pRec.Code != http.StatusOK {
			t.Errorf("expected 200 for preset=%s, got %d: %s", preset, pRec.Code, pRec.Body.String())
		}
	}
}
