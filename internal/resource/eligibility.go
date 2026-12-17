package resource

import (
	"fmt"
	"math"
	"time"
)

// MetricDomain identifies an independent telemetry domain on a ResourceSample.
type MetricDomain string

const (
	DomainCPU          MetricDomain = "cpu"
	DomainMemory       MetricDomain = "memory"
	DomainMemoryEvents MetricDomain = "memory_events"
	DomainIO           MetricDomain = "io"
	DomainCPUPSI       MetricDomain = "cpu_psi"
	DomainCPUPSIFull   MetricDomain = "cpu_psi_full"
	DomainMemPSI       MetricDomain = "memory_psi"
	DomainMemPSIFull   MetricDomain = "memory_psi_full"
	DomainIOPSI        MetricDomain = "io_psi"
	DomainIOPSIFull    MetricDomain = "io_psi_full"
)

// EligibilityPolicy configures per-domain admissibility criteria.
type EligibilityPolicy struct {
	Now                  time.Time
	MaxAge               time.Duration // 0 disables age cutoff (windowed offline batch mode)
	RequireValidInterval bool
	MinIntervalSec       float64
	ExpectedGeneration   int // if > 0, enforces matching generation continuity
	ExpectedContainerID  string
	RunInvalidated       bool
	InvalidationReason   string
}

// EligibilityResult records whether a sample is mathematically admissible for a specific domain.
type EligibilityResult struct {
	Domain   MetricDomain `json:"domain"`
	Eligible bool         `json:"eligible"`
	Reason   string       `json:"reason,omitempty"`
}

// ValidateEligibility evaluates per-domain availability, delta validity, freshness,
// generation continuity, identity continuity, actual sampling interval, and run validity.
// It intentionally does NOT treat the aggregate ResourceSample.IsDeltaValid flag as proof
// that every telemetry domain is valid.
func ValidateEligibility(sample *ResourceSample, domain MetricDomain, pol EligibilityPolicy) EligibilityResult {
	res := EligibilityResult{Domain: domain}
	if sample == nil {
		res.Reason = "nil sample"
		return res
	}
	if pol.RunInvalidated {
		res.Reason = fmt.Sprintf("run invalidated: %s", pol.InvalidationReason)
		return res
	}
	if sample.ContainerID == "" || sample.CgroupID == 0 {
		res.Reason = "missing container or cgroup identity"
		return res
	}
	if pol.ExpectedContainerID != "" && sample.ContainerID != pol.ExpectedContainerID {
		res.Reason = "container identity discontinuity"
		return res
	}
	if sample.Generation <= 0 {
		res.Reason = "invalid counter generation <= 0"
		return res
	}
	if pol.ExpectedGeneration > 0 && sample.Generation != pol.ExpectedGeneration {
		res.Reason = fmt.Sprintf("counter generation transition (%d != %d)", sample.Generation, pol.ExpectedGeneration)
		return res
	}
	if sample.DeltaStatus == "reset" || sample.DeltaStatus == "error" {
		res.Reason = fmt.Sprintf("sample marked %s", sample.DeltaStatus)
		return res
	}
	if sample.Timestamp.IsZero() {
		res.Reason = "missing sample timestamp"
		return res
	}
	if pol.MaxAge > 0 {
		ref := pol.Now
		if ref.IsZero() {
			ref = time.Now().UTC()
		}
		age := ref.Sub(sample.Timestamp)
		if age > pol.MaxAge {
			res.Reason = fmt.Sprintf("stale sample (age=%s > max=%s)", age.Round(time.Millisecond), pol.MaxAge)
			return res
		}
	}

	minInt := pol.MinIntervalSec
	if minInt <= 0 {
		minInt = MinSamplingInterval.Seconds() * 0.5 // allow minor timer jitter below nominal bound
	}
	checkInterval := func() bool {
		if !pol.RequireValidInterval {
			return true
		}
		return !math.IsNaN(sample.IntervalSeconds) && !math.IsInf(sample.IntervalSeconds, 0) && sample.IntervalSeconds >= minInt
	}

	switch domain {
	case DomainCPU:
		if sample.CPU.Status != StatusAvailable {
			res.Reason = fmt.Sprintf("cpu status=%s", sample.CPU.Status)
			return res
		}
		if !sample.CPU.HasValidDelta {
			res.Reason = "cpu delta invalid or baseline"
			return res
		}
		if !checkInterval() {
			res.Reason = fmt.Sprintf("invalid sampling interval %.4fs", sample.IntervalSeconds)
			return res
		}
		if math.IsNaN(sample.CPU.CoresConsumed) || math.IsInf(sample.CPU.CoresConsumed, 0) || sample.CPU.CoresConsumed < 0 {
			res.Reason = "non-finite or negative cpu rate"
			return res
		}
		res.Eligible = true
		return res

	case DomainMemory:
		if sample.Memory.Status != StatusAvailable {
			res.Reason = fmt.Sprintf("memory status=%s", sample.Memory.Status)
			return res
		}
		res.Eligible = true
		return res

	case DomainMemoryEvents:
		if sample.Memory.Events.Status != StatusAvailable {
			res.Reason = fmt.Sprintf("memory.events status=%s", sample.Memory.Events.Status)
			return res
		}
		if !sample.Memory.Events.HasValidDelta {
			res.Reason = "memory.events delta invalid or baseline"
			return res
		}
		if !checkInterval() {
			res.Reason = fmt.Sprintf("invalid sampling interval %.4fs", sample.IntervalSeconds)
			return res
		}
		res.Eligible = true
		return res

	case DomainIO:
		if sample.IO.Status != StatusAvailable {
			res.Reason = fmt.Sprintf("io status=%s", sample.IO.Status)
			return res
		}
		if !sample.IO.HasValidDelta {
			res.Reason = "io delta invalid or baseline"
			return res
		}
		if !checkInterval() {
			res.Reason = fmt.Sprintf("invalid sampling interval %.4fs", sample.IntervalSeconds)
			return res
		}
		if math.IsNaN(sample.IO.WriteBytesPerSec) || math.IsNaN(sample.IO.ReadBytesPerSec) ||
			math.IsInf(sample.IO.WriteBytesPerSec, 0) || math.IsInf(sample.IO.ReadBytesPerSec, 0) {
			res.Reason = "non-finite io rate"
			return res
		}
		res.Eligible = true
		return res

	case DomainCPUPSI:
		return validatePSIWindow(domain, sample.CPUPressure, false, checkInterval())
	case DomainCPUPSIFull:
		return validatePSIWindow(domain, sample.CPUPressure, true, checkInterval())
	case DomainMemPSI:
		return validatePSIWindow(domain, sample.MemoryPressure, false, checkInterval())
	case DomainMemPSIFull:
		return validatePSIWindow(domain, sample.MemoryPressure, true, checkInterval())
	case DomainIOPSI:
		return validatePSIWindow(domain, sample.IOPressure, false, checkInterval())
	case DomainIOPSIFull:
		return validatePSIWindow(domain, sample.IOPressure, true, checkInterval())
	default:
		res.Reason = fmt.Sprintf("unknown metric domain %q", domain)
		return res
	}
}

func validatePSIWindow(domain MetricDomain, p PSIMetrics, full, intervalOK bool) EligibilityResult {
	res := EligibilityResult{Domain: domain}
	if p.Status != StatusAvailable {
		res.Reason = fmt.Sprintf("%s status=%s", domain, p.Status)
		return res
	}
	win := p.Some
	if full {
		win = p.Full
	}
	if win == nil {
		res.Reason = fmt.Sprintf("%s window missing", domain)
		return res
	}
	if !win.HasValidDelta {
		res.Reason = fmt.Sprintf("%s delta invalid or baseline", domain)
		return res
	}
	if !intervalOK {
		res.Reason = "invalid sampling interval"
		return res
	}
	if math.IsNaN(win.IntervalPressurePct) || math.IsInf(win.IntervalPressurePct, 0) || win.IntervalPressurePct < 0 {
		res.Reason = "non-finite or negative psi pressure"
		return res
	}
	res.Eligible = true
	return res
}
