package containment

import (
	"time"
)

// Mode controls whether containment is audit-only, dry-run planning, or bounded reversible enforcement.
type Mode string

const (
	ModeAudit          Mode = "audit"
	ModeDryRun         Mode = "dry_run"
	ModeBoundedEnforce Mode = "bounded_enforce"
)

// ActionType defines reversible cgroup v2 resource-control actions (never process kill or node-wide changes).
type ActionType string

const (
	ActionCPUThrottle ActionType = "cpu_throttle"
	ActionIOThrottle  ActionType = "io_throttle"
	ActionDryRun      ActionType = "dry_run"
)

// ActionStatus tracks the lifecycle of a containment action.
type ActionStatus string

const (
	StatusRejected       ActionStatus = "rejected"
	StatusIntentPending  ActionStatus = "intent_pending"
	StatusDryRunPlanned  ActionStatus = "dry_run_planned"
	StatusActive         ActionStatus = "active"
	StatusRolledBack     ActionStatus = "rolled_back"
	StatusRollbackFailed ActionStatus = "rollback_failed"
	StatusApplyFailed    ActionStatus = "apply_failed"
)

// WorkloadBinding binds an approved disposable workload to its immutable runtime and Kubernetes identity.
type WorkloadBinding struct {
	ContainerID string `json:"container_id"`
	PodUID      string `json:"pod_uid,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	NodeName    string `json:"node_name,omitempty"`
	Tenant      string `json:"tenant"`
	CgroupPath  string `json:"cgroup_path,omitempty"`
	CgroupID    uint64 `json:"cgroup_id,omitempty"`
}

// Policy configures strict safety prerequisites for Gate G4 reversible containment.
type Policy struct {
	Mode                  Mode
	Enabled               bool
	OperatorApproved      bool // explicit operator authorization required for bounded_enforce
	ApprovedAction        ActionType
	RunID                 string
	AllowedWorkloads      []string          // explicit allowlist of disposable pod/container prefixes for dry-run
	ApprovedWorkloads     []WorkloadBinding // immutable identity bindings required for bounded_enforce
	MinImpactIndex        float64
	MaxCorrelationAge     time.Duration
	ActionTTL             time.Duration
	Cooldown              time.Duration
	CPUThrottleQuotaUSec  int64  // [1000, 500000]
	CPUThrottlePeriodUSec uint64 // e.g. 100000
	CgroupRoot            string
}

// DefaultPolicy returns safe audit-only defaults.
func DefaultPolicy() Policy {
	return Policy{
		Mode:                  ModeAudit,
		Enabled:               false,
		OperatorApproved:      false,
		ApprovedAction:        ActionCPUThrottle,
		MinImpactIndex:        0.55,
		MaxCorrelationAge:     60 * time.Second,
		ActionTTL:             6 * time.Second,
		Cooldown:              10 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
		CgroupRoot:            "/sys/fs/cgroup",
	}
}

// CgroupSnapshot captures original cgroup v2 configuration before any reversible modification.
type CgroupSnapshot struct {
	CgroupPath string `json:"cgroup_path"`
	CgroupID   uint64 `json:"cgroup_id"`
	CPUMaxRaw  string `json:"cpu_max_raw,omitempty"`
	IOMaxRaw   string `json:"io_max_raw,omitempty"`
}

// EligibilityDecision records why a correlation was accepted or rejected for containment.
type EligibilityDecision struct {
	Eligible bool     `json:"eligible"`
	Reasons  []string `json:"reasons,omitempty"`
}

// ActionPlan describes a bounded, reversible containment plan prior to execution.
type ActionPlan struct {
	PlanID            string        `json:"plan_id"`
	CorrelationID     string        `json:"correlation_id"`
	TargetContainerID string        `json:"target_container_id"`
	TargetPodName     string        `json:"target_pod_name"`
	TargetNamespace   string        `json:"target_namespace"`
	TargetTenant      string        `json:"target_tenant"`
	TargetCgroupPath  string        `json:"target_cgroup_path"`
	TargetCgroupID    uint64        `json:"target_cgroup_id"`
	Action            ActionType    `json:"action"`
	ProposedCPUMax    string        `json:"proposed_cpu_max,omitempty"`
	Duration          time.Duration `json:"duration"`
	DryRun            bool          `json:"dry_run"`
}

// ContainmentRecord is the structured, immutable audit trail for every containment evaluation, action, and rollback.
type ContainmentRecord struct {
	ActionID          string         `json:"action_id"`
	LifecycleID       string         `json:"lifecycle_id"`
	RunID             string         `json:"run_id"`
	Sequence          uint64         `json:"sequence"`
	Timestamp         time.Time      `json:"timestamp"`
	Mode              Mode           `json:"mode"`
	Status            ActionStatus   `json:"status"`
	CorrelationID     string         `json:"correlation_id"`
	TargetContainerID string         `json:"target_container_id"`
	TargetPodName     string         `json:"target_pod_name"`
	TargetNamespace   string         `json:"target_namespace"`
	TargetTenant      string         `json:"target_tenant"`
	TargetCgroupID    uint64         `json:"target_cgroup_id"`
	TargetCgroupPath  string         `json:"target_cgroup_path"`
	Action            ActionType     `json:"action"`
	ProposedCPUMax    string         `json:"proposed_cpu_max,omitempty"`
	OriginalSnapshot  CgroupSnapshot `json:"original_snapshot"`
	RestoredSnapshot  CgroupSnapshot `json:"restored_snapshot,omitempty"`
	RejectionReasons  []string       `json:"rejection_reasons,omitempty"`
	AppliedAt         *time.Time     `json:"applied_at,omitempty"`
	ExpiresAt         *time.Time     `json:"expires_at,omitempty"`
	RolledBackAt      *time.Time     `json:"rolled_back_at,omitempty"`
	RollbackReason    string         `json:"rollback_reason,omitempty"`
	Error             string         `json:"error,omitempty"`
}

// RuntimeIdentityProvider revalidates live container/cgroup identity immediately before acting.
type RuntimeIdentityProvider interface {
	VerifyContainerIdentity(containerID, expectedCgroupPath string, expectedCgroupID uint64) error
}

// Sink persists ContainmentRecords to SQLite / JSONL.
type Sink interface {
	WriteContainmentAction(rec *ContainmentRecord) error
}
