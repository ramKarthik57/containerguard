package resource

import "time"

// AvailabilityStatus classifies kernel/cgroup metric availability honestly without fabricating zero values.
type AvailabilityStatus string

const (
	StatusAvailable        AvailabilityStatus = "available"
	StatusUnavailable      AvailabilityStatus = "unavailable"
	StatusUnsupported      AvailabilityStatus = "unsupported"
	StatusPermissionDenied AvailabilityStatus = "permission_denied"
	StatusError            AvailabilityStatus = "error"
	StatusStale            AvailabilityStatus = "stale"
)

// CPUTelemetry captures cgroup v2 CPU usage, quota limits, shares, throttling, and derived rates.
type CPUTelemetry struct {
	Status              AvailabilityStatus `json:"status"`
	MaxStatus           AvailabilityStatus `json:"max_status"`
	WeightStatus        AvailabilityStatus `json:"weight_status"`
	ErrorNote           string             `json:"error_note,omitempty"`
	UsageUSec           uint64             `json:"usage_usec"`
	UserUSec            uint64             `json:"user_usec"`
	SystemUSec          uint64             `json:"system_usec"`
	NiceUSec            uint64             `json:"nice_usec,omitempty"`
	NrPeriods           uint64             `json:"nr_periods"`
	NrThrottled         uint64             `json:"nr_throttled"`
	ThrottledUSec       uint64             `json:"throttled_usec"`
	QuotaUSec           int64              `json:"quota_usec"` // -1 when unlimited ("max")
	PeriodUSec          uint64             `json:"period_usec"`
	UnlimitedQuota      bool               `json:"unlimited_quota"`
	EffectiveCoresLimit float64            `json:"effective_cores_limit,omitempty"`
	Weight              uint64             `json:"weight"`

	HasValidDelta       bool     `json:"has_valid_delta"`
	DeltaNote           string   `json:"delta_note,omitempty"`
	CoresConsumed       float64  `json:"cores_consumed"`        // logical CPU cores (e.g. 0.50 = 50% of 1 core)
	PercentSingleCPU    float64  `json:"percent_single_cpu"`    // % of 1 logical CPU (can exceed 100% if multi-core)
	QuotaUtilizationPct *float64 `json:"quota_utilization_pct"` // nil when quota is unlimited or delta invalid
	DeltaNrPeriods      uint64   `json:"delta_nr_periods"`
	DeltaNrThrottled    uint64   `json:"delta_nr_throttled"`
	DeltaThrottledUSec  uint64   `json:"delta_throttled_usec"`
	ThrottledPeriodPct  float64  `json:"throttled_period_pct"`
}

// MemoryEvents captures cumulative kernel cgroup v2 memory.events counters and per-interval deltas.
type MemoryEvents struct {
	Status        AvailabilityStatus `json:"status"`
	HasValidDelta bool               `json:"has_valid_delta"`
	ErrorNote     string             `json:"error_note,omitempty"`
	Low           uint64             `json:"low"`
	High          uint64             `json:"high"`
	Max           uint64             `json:"max"`
	OOM           uint64             `json:"oom"`
	OOMKill       uint64             `json:"oom_kill"`
	OOMGroupKill  uint64             `json:"oom_group_kill"`
	DeltaHigh     uint64             `json:"delta_high"`
	DeltaMax      uint64             `json:"delta_max"`
	DeltaOOM      uint64             `json:"delta_oom"`
	DeltaOOMKill  uint64             `json:"delta_oom_kill"`
}

// MemoryTelemetry captures instantaneous memory gauges, limits, breakdown, and cumulative memory events.
type MemoryTelemetry struct {
	Status              AvailabilityStatus `json:"status"`
	MaxStatus           AvailabilityStatus `json:"max_status"`
	HighStatus          AvailabilityStatus `json:"high_status"`
	StatStatus          AvailabilityStatus `json:"stat_status"`
	ErrorNote           string             `json:"error_note,omitempty"`
	CurrentBytes        uint64             `json:"current_bytes"`
	MaxBytes            uint64             `json:"max_bytes"`
	UnlimitedMax        bool               `json:"unlimited_max"`
	HighBytes           uint64             `json:"high_bytes"`
	UnlimitedHigh       bool               `json:"unlimited_high"`
	LimitUtilizationPct *float64           `json:"limit_utilization_pct"` // nil if UnlimitedMax is true or CurrentBytes unavailable
	AnonBytes           uint64             `json:"anon_bytes"`
	FileBytes           uint64             `json:"file_bytes"`
	KernelBytes         uint64             `json:"kernel_bytes"`
	SlabBytes           uint64             `json:"slab_bytes"`
	PageTablesBytes     uint64             `json:"pagetables_bytes"`
	ShmemBytes          uint64             `json:"shmem_bytes"`
	SockBytes           uint64             `json:"sock_bytes"`
	Events              MemoryEvents       `json:"events"`
}

// IODeviceStat captures cumulative block counters and interval throughput per major:minor device.
type IODeviceStat struct {
	Device           string  `json:"device"`
	RBytes           uint64  `json:"rbytes"`
	WBytes           uint64  `json:"wbytes"`
	RIOs             uint64  `json:"rios"`
	WIOS             uint64  `json:"wios"`
	DBytes           uint64  `json:"dbytes,omitempty"`
	DIOS             uint64  `json:"dios,omitempty"`
	HasValidDelta    bool    `json:"has_valid_delta"`
	ReadBytesPerSec  float64 `json:"read_bytes_per_sec"`
	WriteBytesPerSec float64 `json:"write_bytes_per_sec"`
	ReadIOsPerSec    float64 `json:"read_ios_per_sec"`
	WriteIOsPerSec   float64 `json:"write_ios_per_sec"`
}

// IODeviceLimit captures configured io.max limits per block device.
type IODeviceLimit struct {
	Device        string `json:"device"`
	RBps          uint64 `json:"rbps,omitempty"`
	WBps          uint64 `json:"wbps,omitempty"`
	RIOPs         uint64 `json:"riops,omitempty"`
	WIOPs         uint64 `json:"wiops,omitempty"`
	UnlimitedRBps bool   `json:"unlimited_rbps,omitempty"`
	UnlimitedWBps bool   `json:"unlimited_wbps,omitempty"`
}

// IOTelemetry captures cgroup v2 block I/O statistics and configured device limits.
type IOTelemetry struct {
	Status           AvailabilityStatus `json:"status"`
	MaxStatus        AvailabilityStatus `json:"max_status"`
	ErrorNote        string             `json:"error_note,omitempty"`
	Devices          []IODeviceStat     `json:"devices,omitempty"`
	Limits           []IODeviceLimit    `json:"limits,omitempty"`
	HasValidDelta    bool               `json:"has_valid_delta"`
	TotalReadBytes   uint64             `json:"total_read_bytes"`
	TotalWriteBytes  uint64             `json:"total_write_bytes"`
	TotalRIOs        uint64             `json:"total_rios"`
	TotalWIOS        uint64             `json:"total_wios"`
	ReadBytesPerSec  float64            `json:"read_bytes_per_sec"`
	WriteBytesPerSec float64            `json:"write_bytes_per_sec"`
}

// PSIWindow represents one Pressure Stall Information line (some or full).
type PSIWindow struct {
	Avg10               float64 `json:"avg10"`                 // % over 10s
	Avg60               float64 `json:"avg60"`                 // % over 60s
	Avg300              float64 `json:"avg300"`                // % over 300s
	TotalUSec           uint64  `json:"total_usec"`            // cumulative stall microseconds
	HasValidDelta       bool    `json:"has_valid_delta"`       // true only when delta was computed against a valid prior sample
	DeltaTotalUSec      uint64  `json:"delta_total_usec"`      // interval delta stall microseconds
	IntervalPressurePct float64 `json:"interval_pressure_pct"` // (delta_total_usec / (interval_sec*1e6)) * 100
}

// PSIMetrics captures CPU, Memory, or I/O pressure from cgroup v2 *.pressure.
type PSIMetrics struct {
	Status    AvailabilityStatus `json:"status"`
	ErrorNote string             `json:"error_note,omitempty"`
	Some      *PSIWindow         `json:"some,omitempty"`
	Full      *PSIWindow         `json:"full,omitempty"`
}

// ResourceSample is one timestamped resource + PSI telemetry observation for one canonical container cgroup.
type ResourceSample struct {
	SampleID              string          `json:"sample_id"`
	RunID                 string          `json:"run_id"`
	Sequence              uint64          `json:"sequence"`
	Timestamp             time.Time       `json:"timestamp"`
	IntervalSeconds       float64         `json:"interval_seconds"`
	ClusterName           string          `json:"cluster_name,omitempty"`
	NodeName              string          `json:"node_name,omitempty"`
	Namespace             string          `json:"namespace,omitempty"`
	PodName               string          `json:"pod_name,omitempty"`
	PodUID                string          `json:"pod_uid,omitempty"`
	ContainerID           string          `json:"container_id"`
	ContainerName         string          `json:"container_name"`
	Runtime               string          `json:"runtime"`
	CgroupID              uint64          `json:"cgroup_id"`
	CgroupPath            string          `json:"cgroup_path"`
	Tenant                string          `json:"tenant,omitempty"`
	TenantSource          string          `json:"tenant_source,omitempty"`
	AttributionConfidence string          `json:"attribution_confidence,omitempty"`
	Generation            int             `json:"generation"`
	IsDeltaValid          bool            `json:"is_delta_valid"`
	DeltaStatus           string          `json:"delta_status"` // "baseline", "valid", "reset", "recovered", "partial"
	DeltaNote             string          `json:"delta_note,omitempty"`
	SampleDurationUSec    int64           `json:"sample_duration_usec"`
	CPU                   CPUTelemetry    `json:"cpu"`
	Memory                MemoryTelemetry `json:"memory"`
	IO                    IOTelemetry     `json:"io"`
	CPUPressure           PSIMetrics      `json:"cpu_pressure"`
	MemoryPressure        PSIMetrics      `json:"memory_pressure"`
	IOPressure            PSIMetrics      `json:"io_pressure"`
}

// SamplerAccounting tracks non-intrusive sampling metrics, duplicate rejections, persistence timing bounds,
// and Gate G3 preflight run-validity flags.
type SamplerAccounting struct {
	TicksExecuted         uint64 `json:"ticks_executed"`
	SamplesCollected      uint64 `json:"samples_collected"`
	SampleErrors          uint64 `json:"sample_errors"`
	CounterResets         uint64 `json:"counter_resets"`
	DuplicateCollisions   uint64 `json:"duplicate_collisions"`
	PersistenceFailures   uint64 `json:"persistence_failures"`
	SplitWriteInvalidated bool   `json:"split_write_invalidated"`
	ShutdownTimedOut      bool   `json:"shutdown_timed_out"`
	RunInvalidated        bool   `json:"run_invalidated"`
	InvalidationReason    string `json:"invalidation_reason,omitempty"`
	StoppedBySampleLimit  bool   `json:"stopped_by_sample_limit"`
	LastTickDurationUSec  int64  `json:"last_tick_duration_usec"`
	AvgSampleDurationUS   int64  `json:"avg_sample_duration_usec"`
	LastPersistWaitUSec   int64  `json:"last_persist_wait_usec"`
	MaxPersistWaitUSec    int64  `json:"max_persist_wait_usec"`
}
