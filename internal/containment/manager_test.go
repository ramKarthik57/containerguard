package containment

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"cg-smoke-test/internal/correlation"
)

type memContainmentSink struct {
	mu      sync.Mutex
	fail    bool
	records []ContainmentRecord
}

func (m *memContainmentSink) WriteContainmentAction(rec *ContainmentRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("simulated sink write failure")
	}
	m.records = append(m.records, *rec)
	return nil
}

type mockIdentityProvider struct {
	fail bool
}

func (p *mockIdentityProvider) VerifyContainerIdentity(containerID, expectedCgroupPath string, expectedCgroupID uint64) error {
	if p.fail {
		return fmt.Errorf("container recreated or stale inode")
	}
	return nil
}

func validContentionCorrelation() *correlation.CorrelationRecord {
	return &correlation.CorrelationRecord{
		CorrelationID:             "run_g4-corr-000001",
		RunID:                     "run_g4",
		Timestamp:                 time.Now().UTC(),
		Classification:            correlation.ClassPotentialResourceContention,
		Confidence:                correlation.ConfidenceHigh,
		HeuristicImpactIndex:      0.882,
		WindowState:               correlation.WindowFinalized,
		RecoveryStatus:            correlation.RecoveryObserved,
		SourceHypothesis:          "demand_expander",
		TargetAttributionEligible: true,
		SourcePrecedesAffected:    true,
		SharedNode:                true,
		SharedAxes:                []string{"cpu", "cpu_psi"},
		Source: correlation.WorkloadRef{
			ContainerID:           "cid-alpha-noisy",
			ContainerName:         "cg-tenant-alpha/g4-disposable-noisy/source",
			PodName:               "g4-disposable-noisy",
			PodUID:                "uid-alpha-noisy",
			Namespace:             "cg-tenant-alpha",
			NodeName:              "worker1",
			Tenant:                "alpha-corp",
			TenantSource:          "admin_namespace_map:cg-tenant-alpha",
			AttributionConfidence: "exact",
		},
		Affected: correlation.WorkloadRef{
			ContainerID:           "cid-beta-victim",
			PodName:               "g4-beta-victim",
			Tenant:                "beta-payments",
			TenantSource:          "admin_namespace_map:cg-tenant-beta",
			AttributionConfidence: "exact",
		},
	}
}

func approvedBinding() WorkloadBinding {
	return WorkloadBinding{
		ContainerID: "cid-alpha-noisy",
		PodUID:      "uid-alpha-noisy",
		Namespace:   "cg-tenant-alpha",
		NodeName:    "worker1",
		Tenant:      "alpha-corp",
		CgroupPath:  "/cg/cri-containerd-cid-alpha-noisy.scope",
		CgroupID:    101,
	}
}

func TestContainmentAllSafetyPrerequisitesAndRejectionCases(t *testing.T) {
	act := NewMockActuator()
	sink := &memContainmentSink{}
	idProv := &mockIdentityProvider{}
	cgPath := "/cg/cri-containerd-cid-alpha-noisy.scope"

	basePol := Policy{
		Mode:                  ModeBoundedEnforce,
		Enabled:               true,
		OperatorApproved:      true,
		ApprovedAction:        ActionCPUThrottle,
		RunID:                 "run_g4",
		ApprovedWorkloads:     []WorkloadBinding{approvedBinding()},
		MinImpactIndex:        0.55,
		MaxCorrelationAge:     60 * time.Second,
		ActionTTL:             5 * time.Second,
		Cooldown:              10 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
	}

	// 1. Audit-only default blocks execution
	auditMgr := NewManager(DefaultPolicy(), act, idProv, sink)
	if r := auditMgr.Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected || act.AppliedCount != 0 {
		t.Fatalf("expected audit-only mode to reject containment, got %+v", r)
	}

	// 2. Unsupported mode & out-of-bounds TTL/quota rejected
	badMode := basePol
	badMode.Mode = "kill_everything"
	if r := NewManager(badMode, act, idProv, sink).Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected unsupported mode rejected")
	}
	badTTL := basePol
	badTTL.ActionTTL = 500 * time.Millisecond
	if r := NewManager(badTTL, act, idProv, sink).Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected out-of-bounds TTL rejected")
	}

	// 3. Nil RuntimeIdentityProvider rejected in bounded_enforce
	if r := NewManager(basePol, act, nil, sink).Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected nil RuntimeIdentityProvider rejected in bounded_enforce")
	}

	// 4. Pressure-only / affected workload NEVER selected
	mgr := NewManager(basePol, act, idProv, sink)
	rev := validContentionCorrelation()
	rev.SourceHypothesis = "pressure_only_victim"
	rev.TargetAttributionEligible = false
	if r := mgr.Execute(rev, cgPath, 101); r.Status != StatusRejected || !strings.Contains(strings.Join(r.RejectionReasons, ";"), "pressure_only_victim") {
		t.Fatalf("expected pressure-only victim rejected, got %+v", r)
	}

	// 5. Missing / simultaneous source onset, missing axis, incomplete window, stale correlation, untrusted tenant
	noOnset := validContentionCorrelation()
	noOnset.SourcePrecedesAffected = false
	if r := mgr.Execute(noOnset, cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected missing/simultaneous onset rejected")
	}
	noAxes := validContentionCorrelation()
	noAxes.SharedAxes = nil
	if r := mgr.Execute(noAxes, cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected missing shared axes rejected")
	}
	incomp := validContentionCorrelation()
	incomp.WindowState = correlation.WindowObservationComplete
	if r := mgr.Execute(incomp, cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected incomplete window rejected")
	}
	staleCorr := validContentionCorrelation()
	staleCorr.Timestamp = time.Now().UTC().Add(-5 * time.Minute)
	if r := mgr.Execute(staleCorr, cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected stale correlation rejected")
	}
	untrusted := validContentionCorrelation()
	untrusted.Source.TenantSource = "untrusted"
	if r := mgr.Execute(untrusted, cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected untrusted tenant provenance rejected")
	}

	// 6. Non-bound / non-allowlisted workload rejected
	nonBound := validContentionCorrelation()
	nonBound.Source.ContainerID = "cid-other"
	if r := mgr.Execute(nonBound, cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected unbound container_id rejected")
	}

	// 7. Pre-existing stricter CPU quota (5000 < 10000) NEVER relaxed
	act.CurrentCPUMax[cgPath] = "5000 100000"
	if r := mgr.Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected || act.AppliedCount != 0 {
		t.Fatalf("expected stricter pre-existing quota 5000 not to be relaxed to 10000, got %+v", r)
	}
	act.CurrentCPUMax[cgPath] = "max 100000"

	// 8. Stale/recreated container identity revalidation failure rejected
	idProv.fail = true
	if r := mgr.Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected || act.AppliedCount != 0 {
		t.Fatalf("expected stale identity revalidation failure rejected")
	}
	idProv.fail = false

	// 9. Audit persistence failure aborts BEFORE mutation and blocks subsequent actions
	sink.fail = true
	if r := mgr.Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusApplyFailed || act.AppliedCount != 0 {
		t.Fatalf("expected sink failure to abort before ApplyCPUMax, got %+v (applied=%d)", r, act.AppliedCount)
	}
	sink.fail = false
	if r := mgr.Execute(validContentionCorrelation(), cgPath, 101); r.Status != StatusRejected {
		t.Fatalf("expected unresolved persistence failure to block subsequent actions, got %+v", r)
	}
}

func TestContainmentConcurrentRequestsDryRunRollbackWatchdogAndReconcile(t *testing.T) {
	act := NewMockActuator()
	cgPath := "/cg/cri-containerd-cid-alpha-noisy.scope"
	act.CurrentCPUMax[cgPath] = "50000 100000"
	idProv := &mockIdentityProvider{}

	// 1. Dry-run plans without mutating cgroup
	dryPol := Policy{
		Mode:                  ModeDryRun,
		Enabled:               true,
		RunID:                 "run_g4",
		AllowedWorkloads:      []string{"g4-disposable-"},
		MinImpactIndex:        0.55,
		ActionTTL:             5 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
	}
	dryMgr := NewManager(dryPol, act, idProv, &memContainmentSink{})
	dryRec := dryMgr.Execute(validContentionCorrelation(), cgPath, 101)
	if dryRec.Status != StatusDryRunPlanned || act.AppliedCount != 0 || act.CurrentCPUMax[cgPath] != "50000 100000" {
		t.Fatalf("expected dry_run_planned with zero cgroup mutation, got %+v", dryRec)
	}

	// 2. Genuinely concurrent requests (10 goroutines) -> strictly 1 active, 9 rejected
	enfPol := dryPol
	enfPol.Mode = ModeBoundedEnforce
	enfPol.OperatorApproved = true
	enfPol.ApprovedAction = ActionCPUThrottle
	enfPol.ApprovedWorkloads = []WorkloadBinding{approvedBinding()}
	enfPol.Cooldown = 20 * time.Second
	sink := &memContainmentSink{}
	mgr := NewManager(enfPol, act, idProv, sink)

	var wg sync.WaitGroup
	results := make([]ContainmentRecord, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = mgr.Execute(validContentionCorrelation(), cgPath, 101)
		}(i)
	}
	wg.Wait()

	activeCnt, rejCnt := 0, 0
	for _, r := range results {
		if r.Status == StatusActive {
			activeCnt++
		} else if r.Status == StatusRejected {
			rejCnt++
		}
	}
	if activeCnt != 1 || rejCnt != 9 || act.AppliedCount != 1 {
		t.Fatalf("expected strictly 1 active and 9 rejected under concurrent Execute, got active=%d rej=%d applied=%d", activeCnt, rejCnt, act.AppliedCount)
	}

	// 3. Watchdog + Rollback failure preservation & retry
	act.SetFailRestore(true)
	ctx, cancel := context.WithCancel(context.Background())
	mgr.StartWatchdog(ctx, 20*time.Millisecond)
	rbs := mgr.RollbackAll("shutdown")
	if len(rbs) != 1 || rbs[0].Status != StatusRollbackFailed {
		t.Fatalf("expected StatusRollbackFailed preserved for retry, got %+v", rbs)
	}
	act.SetFailRestore(false)
	time.Sleep(50 * time.Millisecond)
	cancel()
	time.Sleep(10 * time.Millisecond)
	if cur, _ := act.ReadCPUMax(cgPath, 101); cur != "50000 100000" {
		t.Fatalf("expected watchdog retry to restore 50000 100000, got %s", cur)
	}

	// 4. Restart-time reconciliation skips intervening external change without overwriting
	act.CurrentCPUMax[cgPath] = "25000 100000"
	recMgr := NewManager(enfPol, act, idProv, sink)
	reconciled := recMgr.ReconcilePendingRollbacks([]ContainmentRecord{{
		ActionID:          "crash-1",
		TargetContainerID: "cid-alpha-noisy",
		TargetCgroupPath:  cgPath,
		TargetCgroupID:    101,
		Status:            StatusActive,
		ProposedCPUMax:    "10000 100000",
		OriginalSnapshot:  CgroupSnapshot{CgroupPath: cgPath, CgroupID: 101, CPUMaxRaw: "50000 100000"},
	}})
	if len(reconciled) != 1 || reconciled[0].RollbackReason != "skipped_intervening_change" || act.CurrentCPUMax[cgPath] != "25000 100000" {
		t.Fatalf("expected restart reconciliation to preserve intervening 25000 100000, got %+v (cur=%s)", reconciled, act.CurrentCPUMax[cgPath])
	}
}
