package containment_test

import (
	"path/filepath"
	"testing"
	"time"

	"cg-smoke-test/internal/containment"
	"cg-smoke-test/internal/correlation"
	"cg-smoke-test/internal/storage"
)

type mockIDProv struct{}

func (mockIDProv) VerifyContainerIdentity(string, string, uint64) error { return nil }

func TestContainmentSQLiteLifecycleWithoutPKCollisions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "g4_lifecycle.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage: %v", err)
	}
	defer store.Close()

	act := containment.NewMockActuator()
	cgPath := "/cg/cri-containerd-cid-alpha.scope"
	act.CurrentCPUMax[cgPath] = "100000 100000"

	pol := containment.Policy{
		Mode:                  containment.ModeBoundedEnforce,
		Enabled:               true,
		OperatorApproved:      true,
		ApprovedAction:        containment.ActionCPUThrottle,
		RunID:                 "run_sqlite_lc",
		MinImpactIndex:        0.55,
		MaxCorrelationAge:     60 * time.Second,
		ActionTTL:             2 * time.Second,
		Cooldown:              0,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
		ApprovedWorkloads: []containment.WorkloadBinding{{
			ContainerID: "cid-alpha",
			PodUID:      "uid-alpha",
			Namespace:   "cg-tenant-alpha",
			NodeName:    "worker1",
			Tenant:      "alpha-corp",
			CgroupPath:  cgPath,
			CgroupID:    101,
		}},
	}

	mgr := containment.NewManager(pol, act, mockIDProv{}, store)
	corr := &correlation.CorrelationRecord{
		CorrelationID:             "run_sqlite_lc-corr-000001",
		RunID:                     "run_sqlite_lc",
		Timestamp:                 time.Now().UTC(),
		Classification:            correlation.ClassPotentialResourceContention,
		Confidence:                correlation.ConfidenceHigh,
		HeuristicImpactIndex:      0.90,
		WindowState:               correlation.WindowFinalized,
		RecoveryStatus:            correlation.RecoveryObserved,
		SourceHypothesis:          "demand_expander",
		TargetAttributionEligible: true,
		SourcePrecedesAffected:    true,
		SharedNode:                true,
		SharedAxes:                []string{"cpu"},
		Source: correlation.WorkloadRef{
			ContainerID:           "cid-alpha",
			PodName:               "g4-disposable-noisy",
			PodUID:                "uid-alpha",
			Namespace:             "cg-tenant-alpha",
			NodeName:              "worker1",
			Tenant:                "alpha-corp",
			TenantSource:          "admin_namespace_map:cg-tenant-alpha",
			AttributionConfidence: "exact",
		},
	}

	// 1. intent_pending -> active -> rolled_back in actual SQLite (no PK collision!)
	actRec := mgr.Execute(corr, cgPath, 101)
	if actRec.Status != containment.StatusActive {
		t.Fatalf("expected StatusActive, got %+v", actRec)
	}
	rbs := mgr.RollbackAll("ttl_expired")
	if len(rbs) != 1 || rbs[0].Status != containment.StatusRolledBack {
		t.Fatalf("expected StatusRolledBack, got %+v", rbs)
	}

	// 2. apply_failed lifecycle
	act.FailApply = true
	failRec := mgr.Execute(corr, cgPath, 101)
	if failRec.Status != containment.StatusApplyFailed {
		t.Fatalf("expected StatusApplyFailed, got %+v", failRec)
	}
	act.FailApply = false

	// 3. rollback_failed -> retry -> rolled_back
	actRec2 := mgr.Execute(corr, cgPath, 101)
	if actRec2.Status != containment.StatusActive {
		t.Fatalf("expected second StatusActive, got %+v", actRec2)
	}
	act.SetFailRestore(true)
	rbFail := mgr.RollbackAll("shutdown")
	if len(rbFail) != 1 || rbFail[0].Status != containment.StatusRollbackFailed {
		t.Fatalf("expected StatusRollbackFailed, got %+v", rbFail)
	}
	act.SetFailRestore(false)
	rbRetry := mgr.ExpireAndRollback()
	if len(rbRetry) != 1 || rbRetry[0].Status != containment.StatusRolledBack {
		t.Fatalf("expected retry StatusRolledBack, got %+v", rbRetry)
	}
}
