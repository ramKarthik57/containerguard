package containment

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"cg-smoke-test/internal/correlation"
)

type memContainmentSink struct {
	mu      sync.Mutex
	records []ContainmentRecord
}

func (m *memContainmentSink) WriteContainmentAction(rec *ContainmentRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
			Namespace:             "cg-tenant-alpha",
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

func TestContainmentAllSafetyPrerequisitesAndRejectionCases(t *testing.T) {
	act := NewMockActuator()
	sink := &memContainmentSink{}
	idProv := &mockIdentityProvider{}

	basePol := Policy{
		Mode:                  ModeBoundedEnforce,
		Enabled:               true,
		OperatorApproved:      true,
		RunID:                 "run_g4",
		AllowedWorkloads:      []string{"g4-disposable-"},
		MinImpactIndex:        0.55,
		ActionTTL:             5 * time.Second,
		Cooldown:              10 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
	}

	// 1. Audit-only default blocks execution
	auditMgr := NewManager(DefaultPolicy(), act, idProv, sink)
	if r := auditMgr.Execute(validContentionCorrelation(), "/cg/a", 101); r.Status != StatusRejected || act.AppliedCount != 0 {
		t.Fatalf("expected audit-only mode to reject containment, got %+v", r)
	}

	// 2. Pressure-only / affected workload NEVER selected
	mgr := NewManager(basePol, act, idProv, sink)
	rev := validContentionCorrelation()
	rev.SourceHypothesis = "pressure_only_victim"
	rev.TargetAttributionEligible = false
	if r := mgr.Execute(rev, "/cg/b", 102); r.Status != StatusRejected || !strings.Contains(strings.Join(r.RejectionReasons, ";"), "pressure_only_victim") {
		t.Fatalf("expected pressure-only victim rejected, got %+v", r)
	}

	// 3. Missing / simultaneous source onset rejected
	noOnset := validContentionCorrelation()
	noOnset.SourcePrecedesAffected = false
	if r := mgr.Execute(noOnset, "/cg/a", 101); r.Status != StatusRejected {
		t.Fatalf("expected missing/simultaneous onset rejected, got %+v", r)
	}

	// 4. Missing resource-axis evidence rejected
	noAxes := validContentionCorrelation()
	noAxes.SharedAxes = nil
	if r := mgr.Execute(noAxes, "/cg/a", 101); r.Status != StatusRejected {
		t.Fatalf("expected missing shared axes rejected, got %+v", r)
	}

	// 5. Incomplete window rejected
	incomp := validContentionCorrelation()
	incomp.WindowState = correlation.WindowObservationComplete
	if r := mgr.Execute(incomp, "/cg/a", 101); r.Status != StatusRejected {
		t.Fatalf("expected incomplete window rejected, got %+v", r)
	}

	// 6. Untrusted tenant attribution rejected
	untrusted := validContentionCorrelation()
	untrusted.Source.TenantSource = "untrusted"
	if r := mgr.Execute(untrusted, "/cg/a", 101); r.Status != StatusRejected {
		t.Fatalf("expected untrusted tenant provenance rejected, got %+v", r)
	}

	// 7. Non-allowlisted workload rejected
	nonAllow := validContentionCorrelation()
	nonAllow.Source.PodName = "prod-db-0"
	nonAllow.Source.ContainerName = "prod-db-0/db"
	if r := mgr.Execute(nonAllow, "/cg/prod", 103); r.Status != StatusRejected {
		t.Fatalf("expected non-allowlisted workload rejected, got %+v", r)
	}

	// 8. Operator approval missing in bounded_enforce rejected
	noOpPol := basePol
	noOpPol.OperatorApproved = false
	noOpMgr := NewManager(noOpPol, act, idProv, sink)
	if r := noOpMgr.Execute(validContentionCorrelation(), "/cg/a", 101); r.Status != StatusRejected {
		t.Fatalf("expected missing operator approval rejected, got %+v", r)
	}

	// 9. Stale/recreated container identity revalidation failure rejected
	idProv.fail = true
	if r := mgr.Execute(validContentionCorrelation(), "/cg/a", 101); r.Status != StatusRejected || act.AppliedCount != 0 {
		t.Fatalf("expected stale identity revalidation failure rejected, got %+v", r)
	}
	idProv.fail = false

	// 10. Invalidated run rejected
	mgr.MarkRunInvalidated("invalid_split_write")
	if r := mgr.Execute(validContentionCorrelation(), "/cg/a", 101); r.Status != StatusRejected {
		t.Fatalf("expected invalidated run rejected, got %+v", r)
	}
}

func TestContainmentDryRunApplyExpirationRollbackAndFailure(t *testing.T) {
	act := NewMockActuator()
	act.CurrentCPUMax["/cg/a"] = "50000 100000" // pre-existing non-default resource config
	sink := &memContainmentSink{}
	idProv := &mockIdentityProvider{}

	// 1. Dry-run plans without mutating cgroup
	dryPol := Policy{
		Mode:                  ModeDryRun,
		Enabled:               true,
		RunID:                 "run_g4_dry",
		AllowedWorkloads:      []string{"g4-disposable-"},
		MinImpactIndex:        0.55,
		ActionTTL:             5 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
	}
	dryMgr := NewManager(dryPol, act, idProv, &memContainmentSink{})
	dryRec := dryMgr.Execute(validContentionCorrelation(), "/cg/a", 101)
	if dryRec.Status != StatusDryRunPlanned || act.AppliedCount != 0 || act.CurrentCPUMax["/cg/a"] != "50000 100000" {
		t.Fatalf("expected dry_run_planned with zero cgroup mutation, got %+v", dryRec)
	}

	// 2. Bounded enforce applies, blocks duplicate/concurrent, expires, and restores exact original snapshot ("50000 100000")
	enfPol := dryPol
	enfPol.Mode = ModeBoundedEnforce
	enfPol.OperatorApproved = true
	enfPol.Cooldown = 20 * time.Second
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(enfPol, act, idProv, sink)
	mgr.nowFn = func() time.Time { return now }

	actRec := mgr.Execute(validContentionCorrelation(), "/cg/a", 101)
	if actRec.Status != StatusActive || act.CurrentCPUMax["/cg/a"] != "10000 100000" || actRec.OriginalSnapshot.CPUMaxRaw != "50000 100000" {
		t.Fatalf("expected active bounded throttle preserving original snapshot, got %+v (cpu.max=%s)", actRec, act.CurrentCPUMax["/cg/a"])
	}

	// Duplicate/concurrent action rejected
	dupRec := mgr.Execute(validContentionCorrelation(), "/cg/a", 101)
	if dupRec.Status != StatusRejected || act.AppliedCount != 1 {
		t.Fatalf("expected duplicate concurrent action rejected, got %+v", dupRec)
	}

	// Advance clock past TTL -> ExpireAndRollback restores exact "50000 100000"
	now = now.Add(6 * time.Second)
	rbs := mgr.ExpireAndRollback()
	if len(rbs) != 1 || rbs[0].Status != StatusRolledBack || act.CurrentCPUMax["/cg/a"] != "50000 100000" || rbs[0].RestoredSnapshot.CPUMaxRaw != "50000 100000" {
		t.Fatalf("expected successful TTL rollback restoring 50000 100000, got %+v (cpu.max=%s)", rbs, act.CurrentCPUMax["/cg/a"])
	}

	// 3. Rollback failure handling + daemon shutdown RollbackAll
	now = now.Add(30 * time.Second)
	mgr.Execute(validContentionCorrelation(), "/cg/a", 101)
	act.FailRestore = true
	failRbs := mgr.RollbackAll("daemon_shutdown")
	if len(failRbs) != 1 || failRbs[0].Status != StatusRollbackFailed || !strings.Contains(failRbs[0].Error, "simulated rollback failure") {
		t.Fatalf("expected StatusRollbackFailed recorded on restore error, got %+v", failRbs)
	}
	if len(sink.records) == 0 || len(mgr.History()) != len(sink.records) {
		t.Fatalf("expected audit sink parity with manager history")
	}
}
