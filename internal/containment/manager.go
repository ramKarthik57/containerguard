package containment

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"cg-smoke-test/internal/correlation"
)

const (
	MinActionTTL        = 1 * time.Second
	MaxActionTTL        = 60 * time.Second
	MinCPUThrottleQuota = int64(1000)
	MaxCPUThrottleQuota = int64(500000)
	DefaultMaxCorrAge   = 60 * time.Second
)

// Manager orchestrates strict Gate G4 eligibility checks, atomic reservation,
// durable intent logging, bounded reversible enforcement, and crash-safe rollback.
type Manager struct {
	mu           sync.Mutex
	policy       Policy
	actuator     Actuator
	idProvider   RuntimeIdentityProvider
	sink         Sink
	seq          uint64
	runInval     bool
	invalReason  string
	persistInval bool
	active       map[string]*ContainmentRecord // containerID -> active/pending record
	lastAction   map[string]time.Time          // containerID -> last action time
	history      []ContainmentRecord
	nowFn        func() time.Time
}

// NewManager constructs a Gate G4 containment manager (defaults to audit-only).
func NewManager(pol Policy, act Actuator, idProv RuntimeIdentityProvider, sink Sink) *Manager {
	if pol.Mode == "" {
		pol.Mode = ModeAudit
	}
	if pol.MaxCorrelationAge <= 0 {
		pol.MaxCorrelationAge = DefaultMaxCorrAge
	}
	if pol.CPUThrottlePeriodUSec == 0 {
		pol.CPUThrottlePeriodUSec = 100000
	}
	if pol.ApprovedAction == "" {
		pol.ApprovedAction = ActionCPUThrottle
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

// StartWatchdog runs an independent periodic expiration & rollback loop until ctx cancels.
func (m *Manager) StartWatchdog(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.ExpireAndRollback()
			}
		}
	}()
}

// ReconcilePendingRollbacks restores any un-rolled-back active/intent_pending records recovered after restart.
func (m *Manager) ReconcilePendingRollbacks(pending []ContainmentRecord) []ContainmentRecord {
	var out []ContainmentRecord
	for i := range pending {
		r := pending[i]
		if r.Status != StatusActive && r.Status != StatusIntentPending && r.Status != StatusRollbackFailed {
			continue
		}
		if r.OriginalSnapshot.CgroupPath == "" || r.OriginalSnapshot.CPUMaxRaw == "" {
			continue
		}
		out = append(out, m.rollbackRecord(&r, "restart_reconciliation"))
	}
	return out
}

func (m *Manager) evaluateLocked(rec *correlation.CorrelationRecord, cgroupPath string, cgroupID uint64) (EligibilityDecision, *ActionPlan) {
	var reasons []string
	if rec == nil {
		return EligibilityDecision{Eligible: false, Reasons: []string{"nil correlation record"}}, nil
	}
	if m.runInval {
		reasons = append(reasons, "run invalidated: "+m.invalReason)
	}
	if m.persistInval {
		reasons = append(reasons, "audit persistence invalidated: refusing new containment actions")
	}
	switch m.policy.Mode {
	case ModeAudit:
		reasons = append(reasons, "containment mode=audit (audit-only)")
	case ModeDryRun, ModeBoundedEnforce:
	default:
		reasons = append(reasons, fmt.Sprintf("unsupported containment mode=%q", m.policy.Mode))
	}
	if !m.policy.Enabled {
		reasons = append(reasons, "containment disabled")
	}
	if m.policy.ActionTTL < MinActionTTL || m.policy.ActionTTL > MaxActionTTL {
		reasons = append(reasons, fmt.Sprintf("action_ttl=%s out of bounds [%s, %s]", m.policy.ActionTTL, MinActionTTL, MaxActionTTL))
	}
	if m.policy.CPUThrottleQuotaUSec < MinCPUThrottleQuota || m.policy.CPUThrottleQuotaUSec > MaxCPUThrottleQuota {
		reasons = append(reasons, fmt.Sprintf("cpu_throttle_quota_usec=%d out of bounds [%d, %d]", m.policy.CPUThrottleQuotaUSec, MinCPUThrottleQuota, MaxCPUThrottleQuota))
	}
	if m.policy.RunID != "" && rec.RunID != "" && rec.RunID != m.policy.RunID {
		reasons = append(reasons, fmt.Sprintf("run_id mismatch (corr=%q != policy=%q)", rec.RunID, m.policy.RunID))
	}
	if m.policy.MaxCorrelationAge > 0 {
		if rec.Timestamp.IsZero() {
			reasons = append(reasons, "missing correlation timestamp")
		} else if rec.Timestamp.After(m.nowFn().Add(5 * time.Second)) {
			reasons = append(reasons, fmt.Sprintf("future-dated correlation timestamp %s", rec.Timestamp.Format(time.RFC3339)))
		} else if m.nowFn().Sub(rec.Timestamp) > m.policy.MaxCorrelationAge {
			reasons = append(reasons, fmt.Sprintf("stale correlation (age=%s > max=%s)", m.nowFn().Sub(rec.Timestamp).Round(time.Millisecond), m.policy.MaxCorrelationAge))
		}
	}
	if rec.RunID == "" {
		reasons = append(reasons, "missing correlation run_id")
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
		reasons = append(reasons, "source_precedes_affected=false (missing or simultaneous source onset)")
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
	if !strings.HasPrefix(rec.Source.TenantSource, "admin_namespace_map:") && !strings.HasPrefix(rec.Source.TenantSource, "namespace_label:") {
		reasons = append(reasons, fmt.Sprintf("untrusted tenant_source=%q", rec.Source.TenantSource))
	}
	if strings.EqualFold(rec.Source.AttributionConfidence, "low") || rec.Source.AttributionConfidence == "" {
		reasons = append(reasons, fmt.Sprintf("insufficient attribution_confidence=%q", rec.Source.AttributionConfidence))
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

	if m.policy.Mode == ModeBoundedEnforce {
		if !m.policy.OperatorApproved {
			reasons = append(reasons, "bounded_enforce requires explicit operator_approved=true")
		}
		if m.policy.ApprovedAction != ActionCPUThrottle {
			reasons = append(reasons, fmt.Sprintf("approved_action=%q does not authorize cpu_throttle", m.policy.ApprovedAction))
		}
		if m.idProvider == nil {
			reasons = append(reasons, "mandatory runtime identity provider is nil")
		}
		if m.sink == nil {
			reasons = append(reasons, "mandatory audit persistence sink is nil")
		}
		if !m.matchesApprovedBinding(rec.Source, cgroupPath, cgroupID) {
			reasons = append(reasons, "workload does not match immutable approved_workloads binding")
		}
	} else if !m.isWorkloadAllowlisted(rec.Source.PodName, rec.Source.ContainerName) && !m.matchesApprovedBinding(rec.Source, cgroupPath, cgroupID) {
		reasons = append(reasons, fmt.Sprintf("workload pod=%q container=%q not in explicit disposable allowlist", rec.Source.PodName, rec.Source.ContainerName))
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

// EvaluateAndPlan checks all mandatory safety prerequisites without mutating any cgroup.
func (m *Manager) EvaluateAndPlan(rec *correlation.CorrelationRecord, cgroupPath string, cgroupID uint64) (EligibilityDecision, *ActionPlan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.evaluateLocked(rec, cgroupPath, cgroupID)
}

// Execute atomically reserves the target container, persists durable intent before any mutation,
// revalidates runtime identity, enforces reversible cpu.max, and fails closed on persistence errors.
func (m *Manager) Execute(rec *correlation.CorrelationRecord, cgroupPath string, cgroupID uint64) ContainmentRecord {
	m.mu.Lock()
	dec, plan := m.evaluateLocked(rec, cgroupPath, cgroupID)
	m.seq++
	seq := m.seq
	now := m.nowFn().UTC()
	out := ContainmentRecord{
		ActionID:         fmt.Sprintf("%s-act-%06d", m.policy.RunID, seq),
		LifecycleID:      fmt.Sprintf("%s-lc-%06d", m.policy.RunID, seq),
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
	if !dec.Eligible || plan == nil {
		out.Status = StatusRejected
		out.Action = ActionDryRun
		out.RejectionReasons = dec.Reasons
		m.mu.Unlock()
		_ = m.persist(out)
		return out
	}

	// Atomic reservation before releasing lock so concurrent callers cannot race
	reserved := out
	reserved.Status = StatusIntentPending
	m.active[plan.TargetContainerID] = &reserved
	m.mu.Unlock()

	releaseReservation := func() {
		m.mu.Lock()
		delete(m.active, plan.TargetContainerID)
		m.mu.Unlock()
	}

	out.Action = plan.Action
	out.ProposedCPUMax = plan.ProposedCPUMax

	if m.idProvider != nil {
		if err := m.idProvider.VerifyContainerIdentity(plan.TargetContainerID, plan.TargetCgroupPath, plan.TargetCgroupID); err != nil {
			releaseReservation()
			out.Status = StatusRejected
			out.RejectionReasons = []string{"runtime identity revalidation failed: " + err.Error()}
			_ = m.persist(out)
			return out
		}
	}

	if m.actuator != nil {
		snap, err := m.actuator.Snapshot(plan.TargetCgroupPath, plan.TargetCgroupID)
		if err != nil {
			releaseReservation()
			out.Status = StatusApplyFailed
			out.Error = "snapshot failed: " + err.Error()
			_ = m.persist(out)
			return out
		}
		out.OriginalSnapshot = snap
		// G4-005: Compare CPU quota-to-period ratios; never relax an existing stricter CPU restriction
		if origQ, origP, ok := parseCPUMaxRatio(snap.CPUMaxRaw); ok {
			origRatio := float64(origQ) / float64(origP)
			propRatio := float64(m.policy.CPUThrottleQuotaUSec) / float64(m.policy.CPUThrottlePeriodUSec)
			if origRatio <= propRatio {
				releaseReservation()
				out.Status = StatusRejected
				out.RejectionReasons = []string{fmt.Sprintf("existing cpu.max ratio (%.4f) is already <= proposed (%.4f); refusing to relax restriction", origRatio, propRatio)}
				_ = m.persist(out)
				return out
			}
		}
	}

	if plan.DryRun {
		releaseReservation()
		out.Status = StatusDryRunPlanned
		_ = m.persist(out)
		return out
	}

	// G4-006: Persist durable intent BEFORE mutating cgroup; abort if audit persistence fails
	intentRec := out
	intentRec.ActionID = out.LifecycleID + "-intent"
	intentRec.Status = StatusIntentPending
	if err := m.persist(intentRec); err != nil {
		releaseReservation()
		m.mu.Lock()
		m.persistInval = true
		m.mu.Unlock()
		out.Status = StatusApplyFailed
		out.Error = "audit intent persistence failed: " + err.Error()
		return out
	}

	if err := m.actuator.ApplyCPUMax(plan.TargetCgroupPath, plan.TargetCgroupID, plan.ProposedCPUMax); err != nil {
		releaseReservation()
		m.mu.Lock()
		m.seq++
		out.Sequence = m.seq
		m.mu.Unlock()
		out.ActionID = out.LifecycleID + "-apply-failed"
		out.Status = StatusApplyFailed
		out.Error = err.Error()
		_ = m.persist(out)
		return out
	}

	exp := now.Add(plan.Duration)
	m.mu.Lock()
	m.seq++
	out.Sequence = m.seq
	m.mu.Unlock()
	out.ActionID = out.LifecycleID + "-active"
	out.Status = StatusActive
	out.AppliedAt = &now
	out.ExpiresAt = &exp

	m.mu.Lock()
	cp := out
	m.active[plan.TargetContainerID] = &cp
	m.lastAction[plan.TargetContainerID] = now
	m.mu.Unlock()

	if err := m.persist(out); err != nil {
		m.mu.Lock()
		m.persistInval = true
		m.mu.Unlock()
	}
	return out
}

// ExpireAndRollback rolls back any active containment whose TTL has elapsed (or retries failed rollbacks).
func (m *Manager) ExpireAndRollback() []ContainmentRecord {
	m.mu.Lock()
	now := m.nowFn().UTC()
	var due []*ContainmentRecord
	for _, r := range m.active {
		if r.Status == StatusRollbackFailed || (r.ExpiresAt != nil && !now.Before(*r.ExpiresAt)) {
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
	m.mu.Unlock()

	rb := *r
	rb.ActionID = fmt.Sprintf("%s-rb-%06d", m.policy.RunID, seq)
	rb.Sequence = seq
	rb.Timestamp = now
	rb.RolledBackAt = &now
	rb.RollbackReason = reason

	if m.actuator != nil {
		// G4-003: Check for legitimate intervening configuration changes before restoring
		if cur, err := m.actuator.ReadCPUMax(r.TargetCgroupPath, r.TargetCgroupID); err == nil && r.ProposedCPUMax != "" && cur != r.ProposedCPUMax {
			m.mu.Lock()
			delete(m.active, r.TargetContainerID)
			m.mu.Unlock()
			rb.Status = StatusRolledBack
			rb.RollbackReason = "skipped_intervening_change"
			rb.RestoredSnapshot = CgroupSnapshot{CgroupPath: r.TargetCgroupPath, CgroupID: r.TargetCgroupID, CPUMaxRaw: cur}
			_ = m.persist(rb)
			return rb
		}

		if err := m.actuator.Restore(r.OriginalSnapshot); err != nil {
			// Preserve pending rollback state in m.active so retry/reconciliation can recover
			rb.Status = StatusRollbackFailed
			rb.Error = err.Error()
			m.mu.Lock()
			cp := rb
			m.active[r.TargetContainerID] = &cp
			m.mu.Unlock()
			_ = m.persist(rb)
			return rb
		}
		// Part A.7: Require successful restoration readback before reporting rollback success
		readback, rbErr := m.actuator.ReadCPUMax(r.TargetCgroupPath, r.TargetCgroupID)
		if rbErr != nil || readback != r.OriginalSnapshot.CPUMaxRaw {
			rb.Status = StatusRollbackFailed
			rb.Error = fmt.Sprintf("restoration readback mismatch: got=%q expected=%q err=%v", readback, r.OriginalSnapshot.CPUMaxRaw, rbErr)
			m.mu.Lock()
			cp := rb
			m.active[r.TargetContainerID] = &cp
			m.mu.Unlock()
			_ = m.persist(rb)
			return rb
		}
		rb.RestoredSnapshot = CgroupSnapshot{CgroupPath: r.TargetCgroupPath, CgroupID: r.TargetCgroupID, CPUMaxRaw: readback}
	}

	m.mu.Lock()
	delete(m.active, r.TargetContainerID)
	m.mu.Unlock()

	rb.Status = StatusRolledBack
	_ = m.persist(rb)
	return rb
}

func (m *Manager) persist(rec ContainmentRecord) error {
	m.mu.Lock()
	m.history = append(m.history, rec)
	m.mu.Unlock()
	if m.sink != nil {
		return m.sink.WriteContainmentAction(&rec)
	}
	return nil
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

func (m *Manager) matchesApprovedBinding(ref correlation.WorkloadRef, cgPath string, cgID uint64) bool {
	for _, b := range m.policy.ApprovedWorkloads {
		if b.ContainerID == "" || b.PodUID == "" || b.Namespace == "" || b.NodeName == "" || b.Tenant == "" || b.CgroupPath == "" || b.CgroupID == 0 {
			continue // require all mandatory immutable binding fields
		}
		if b.ContainerID != ref.ContainerID || b.PodUID != ref.PodUID || b.Namespace != ref.Namespace ||
			b.NodeName != ref.NodeName || b.Tenant != ref.Tenant || b.CgroupPath != cgPath || b.CgroupID != cgID {
			continue
		}
		return true
	}
	return false
}

func parseCPUMaxRatio(raw string) (int64, uint64, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) < 2 || fields[0] == "max" {
		return 0, 0, false
	}
	q, err1 := strconv.ParseInt(fields[0], 10, 64)
	p, err2 := strconv.ParseUint(fields[1], 10, 64)
	if err1 != nil || err2 != nil || q <= 0 || p == 0 {
		return 0, 0, false
	}
	return q, p, true
}
