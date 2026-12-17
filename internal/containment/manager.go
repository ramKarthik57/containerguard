package containment

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"cg-smoke-test/internal/correlation"
)

// Manager orchestrates strict Gate G4 eligibility checks, dry-run planning,
// bounded reversible enforcement, and automatic/shutdown rollback.
type Manager struct {
	mu          sync.Mutex
	policy      Policy
	actuator    Actuator
	idProvider  RuntimeIdentityProvider
	sink        Sink
	seq         uint64
	runInval    bool
	invalReason string
	active      map[string]*ContainmentRecord // containerID -> active record
	lastAction  map[string]time.Time          // containerID -> last action time
	history     []ContainmentRecord
	nowFn       func() time.Time
}

// NewManager constructs a Gate G4 containment manager (defaults to audit-only).
func NewManager(pol Policy, act Actuator, idProv RuntimeIdentityProvider, sink Sink) *Manager {
	if pol.Mode == "" {
		pol.Mode = ModeAudit
	}
	if pol.ActionTTL <= 0 {
		pol.ActionTTL = 6 * time.Second
	}
	if pol.CPUThrottlePeriodUSec == 0 {
		pol.CPUThrottlePeriodUSec = 100000
	}
	if pol.CPUThrottleQuotaUSec <= 0 {
		pol.CPUThrottleQuotaUSec = 10000
	}
	return &Manager{
		policy:     pol,
		actuator:   act,
		idProvider: idProv,
		sink:       sink,
		active:     make(map[string]*ContainmentRecord),
		lastAction: make(map[string]time.Time),
		nowFn:      time.Now,
	}
}

// MarkRunInvalidated halts all containment eligibility for the remainder of the run.
func (m *Manager) MarkRunInvalidated(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runInval = true
	m.invalReason = reason
}

// EvaluateAndPlan checks all mandatory safety prerequisites without mutating any cgroup.
func (m *Manager) EvaluateAndPlan(rec *correlation.CorrelationRecord, cgroupPath string, cgroupID uint64) (EligibilityDecision, *ActionPlan) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var reasons []string
	if rec == nil {
		return EligibilityDecision{Eligible: false, Reasons: []string{"nil correlation record"}}, nil
	}
	if m.runInval {
		reasons = append(reasons, "run invalidated: "+m.invalReason)
	}
	if !m.policy.Enabled || m.policy.Mode == ModeAudit {
		reasons = append(reasons, fmt.Sprintf("containment disabled or mode=%s (audit-only)", m.policy.Mode))
	}
	if rec.WindowState != correlation.WindowFinalized {
		reasons = append(reasons, fmt.Sprintf("incomplete correlation window_state=%s (must be finalized)", rec.WindowState))
	}
	if rec.Classification != correlation.ClassPotentialResourceContention {
		reasons = append(reasons, fmt.Sprintf("classification=%s (requires potential_resource_contention)", rec.Classification))
	}
	if rec.SourceHypothesis != "demand_expander" {
		reasons = append(reasons, fmt.Sprintf("source_hypothesis=%s (pressure-only or ambiguous workload cannot be targeted)", rec.SourceHypothesis))
	}
	if !rec.TargetAttributionEligible {
		reasons = append(reasons, "target_attribution_eligible=false")
	}
	if !rec.SourcePrecedesAffected {
		reasons = append(reasons, "source_precedes_affected=false (missing or late source onset)")
	}
	if len(rec.SharedAxes) == 0 {
		reasons = append(reasons, "no shared resource axes")
	}
	if rec.HeuristicImpactIndex < m.policy.MinImpactIndex {
		reasons = append(reasons, fmt.Sprintf("heuristic_impact_index=%.3f < min=%.3f", rec.HeuristicImpactIndex, m.policy.MinImpactIndex))
	}
	if rec.Source.Tenant == "" || strings.EqualFold(rec.Source.Tenant, "UNMAPPED") || strings.HasPrefix(rec.Source.Tenant, "cluster-") {
		reasons = append(reasons, fmt.Sprintf("untrusted or cluster tenant=%q", rec.Source.Tenant))
	}
	if rec.Source.TenantSource == "" || strings.EqualFold(rec.Source.TenantSource, "untrusted") || strings.EqualFold(rec.Source.AttributionConfidence, "low") {
		reasons = append(reasons, fmt.Sprintf("untrusted provenance source=%q confidence=%q", rec.Source.TenantSource, rec.Source.AttributionConfidence))
	}
	if !m.isWorkloadAllowlisted(rec.Source.PodName, rec.Source.ContainerName) {
		reasons = append(reasons, fmt.Sprintf("workload pod=%q container=%q not in explicit disposable allowlist", rec.Source.PodName, rec.Source.ContainerName))
	}
	if cgroupPath == "" || cgroupID == 0 {
		reasons = append(reasons, "missing target cgroup path or inode")
	}
	if _, exists := m.active[rec.Source.ContainerID]; exists {
		reasons = append(reasons, "duplicate/concurrent containment already active for container")
	}
	if last, ok := m.lastAction[rec.Source.ContainerID]; ok && m.nowFn().Sub(last) < m.policy.Cooldown {
		reasons = append(reasons, "containment cooldown active")
	}
	if m.policy.Mode == ModeBoundedEnforce && !m.policy.OperatorApproved {
		reasons = append(reasons, "bounded_enforce requires explicit operator_approved=true")
	}

	if len(reasons) > 0 {
		return EligibilityDecision{Eligible: false, Reasons: reasons}, nil
	}

	m.seq++
	plan := &ActionPlan{
		PlanID:            fmt.Sprintf("%s-plan-%06d", m.policy.RunID, m.seq),
		CorrelationID:     rec.CorrelationID,
		TargetContainerID: rec.Source.ContainerID,
		TargetPodName:     rec.Source.PodName,
		TargetNamespace:   rec.Source.Namespace,
		TargetTenant:      rec.Source.Tenant,
		TargetCgroupPath:  cgroupPath,
		TargetCgroupID:    cgroupID,
		Action:            ActionCPUThrottle,
		ProposedCPUMax:    fmt.Sprintf("%d %d", m.policy.CPUThrottleQuotaUSec, m.policy.CPUThrottlePeriodUSec),
		Duration:          m.policy.ActionTTL,
		DryRun:            m.policy.Mode == ModeDryRun,
	}
	if plan.DryRun {
		plan.Action = ActionDryRun
	}
	return EligibilityDecision{Eligible: true}, plan
}

// Execute evaluates a correlation record, records rejections/dry-run plans, or applies bounded reversible throttling.
func (m *Manager) Execute(rec *correlation.CorrelationRecord, cgroupPath string, cgroupID uint64) ContainmentRecord {
	dec, plan := m.EvaluateAndPlan(rec, cgroupPath, cgroupID)

	m.mu.Lock()
	m.seq++
	seq := m.seq
	now := m.nowFn().UTC()
	out := ContainmentRecord{
		ActionID:         fmt.Sprintf("%s-act-%06d", m.policy.RunID, seq),
		RunID:            m.policy.RunID,
		Sequence:         seq,
		Timestamp:        now,
		Mode:             m.policy.Mode,
		TargetCgroupID:   cgroupID,
		TargetCgroupPath: cgroupPath,
	}
	if rec != nil {
		out.CorrelationID = rec.CorrelationID
		out.TargetContainerID = rec.Source.ContainerID
		out.TargetPodName = rec.Source.PodName
		out.TargetNamespace = rec.Source.Namespace
		out.TargetTenant = rec.Source.Tenant
	}
	m.mu.Unlock()

	if !dec.Eligible || plan == nil {
		out.Status = StatusRejected
		out.Action = ActionDryRun
		out.RejectionReasons = dec.Reasons
		m.persist(out)
		return out
	}

	out.Action = plan.Action
	out.ProposedCPUMax = plan.ProposedCPUMax

	// Revalidate runtime identity before touching actuator
	if m.idProvider != nil {
		if err := m.idProvider.VerifyContainerIdentity(plan.TargetContainerID, plan.TargetCgroupPath, plan.TargetCgroupID); err != nil {
			out.Status = StatusRejected
			out.RejectionReasons = []string{"runtime identity revalidation failed: " + err.Error()}
			m.persist(out)
			return out
		}
	}

	// Capture original cgroup configuration snapshot even in dry-run (read-only)
	if m.actuator != nil {
		snap, err := m.actuator.Snapshot(plan.TargetCgroupPath, plan.TargetCgroupID)
		if err != nil {
			out.Status = StatusApplyFailed
			out.Error = "snapshot failed: " + err.Error()
			m.persist(out)
			return out
		}
		out.OriginalSnapshot = snap
	}

	if plan.DryRun {
		out.Status = StatusDryRunPlanned
		m.persist(out)
		return out
	}

	if err := m.actuator.ApplyCPUMax(plan.TargetCgroupPath, plan.TargetCgroupID, plan.ProposedCPUMax); err != nil {
		out.Status = StatusApplyFailed
		out.Error = err.Error()
		m.persist(out)
		return out
	}

	exp := now.Add(plan.Duration)
	out.Status = StatusActive
	out.AppliedAt = &now
	out.ExpiresAt = &exp

	m.mu.Lock()
	cp := out
	m.active[plan.TargetContainerID] = &cp
	m.lastAction[plan.TargetContainerID] = now
	m.mu.Unlock()

	m.persist(out)
	return out
}

// ExpireAndRollback rolls back any active containment whose TTL has elapsed.
func (m *Manager) ExpireAndRollback() []ContainmentRecord {
	m.mu.Lock()
	now := m.nowFn().UTC()
	var due []*ContainmentRecord
	for _, r := range m.active {
		if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			due = append(due, r)
		}
	}
	m.mu.Unlock()

	var results []ContainmentRecord
	for _, r := range due {
		results = append(results, m.rollbackRecord(r, "ttl_expired"))
	}
	return results
}

// RollbackAll rolls back all active containments immediately (used on daemon shutdown).
func (m *Manager) RollbackAll(reason string) []ContainmentRecord {
	m.mu.Lock()
	var all []*ContainmentRecord
	for _, r := range m.active {
		all = append(all, r)
	}
	m.mu.Unlock()

	var results []ContainmentRecord
	for _, r := range all {
		results = append(results, m.rollbackRecord(r, reason))
	}
	return results
}

func (m *Manager) rollbackRecord(r *ContainmentRecord, reason string) ContainmentRecord {
	now := m.nowFn().UTC()
	m.mu.Lock()
	m.seq++
	seq := m.seq
	delete(m.active, r.TargetContainerID)
	m.mu.Unlock()

	rb := *r
	rb.ActionID = fmt.Sprintf("%s-rb-%06d", m.policy.RunID, seq)
	rb.Sequence = seq
	rb.Timestamp = now
	rb.RolledBackAt = &now
	rb.RollbackReason = reason

	if m.actuator != nil {
		if err := m.actuator.Restore(r.OriginalSnapshot); err != nil {
			rb.Status = StatusRollbackFailed
			rb.Error = err.Error()
			m.persist(rb)
			return rb
		}
		if snap, err := m.actuator.Snapshot(r.TargetCgroupPath, r.TargetCgroupID); err == nil {
			rb.RestoredSnapshot = snap
		}
	}
	rb.Status = StatusRolledBack
	m.persist(rb)
	return rb
}

func (m *Manager) persist(rec ContainmentRecord) {
	m.mu.Lock()
	m.history = append(m.history, rec)
	m.mu.Unlock()
	if m.sink != nil {
		_ = m.sink.WriteContainmentAction(&rec)
	}
}

// History returns a copy of all recorded containment evaluations, actions, and rollbacks.
func (m *Manager) History() []ContainmentRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ContainmentRecord, len(m.history))
	copy(out, m.history)
	return out
}

func (m *Manager) isWorkloadAllowlisted(podName, containerName string) bool {
	for _, allowed := range m.policy.AllowedWorkloads {
		a := strings.TrimSpace(allowed)
		if a == "" || a == "*" {
			continue
		}
		if strings.HasPrefix(podName, a) || strings.HasPrefix(containerName, a) {
			return true
		}
	}
	return false
}
