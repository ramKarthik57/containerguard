package resource

import (
	"testing"
	"time"
)

func TestValidateEligibilityPerDomainIndependentOfGlobalFlag(t *testing.T) {
	now := time.Now().UTC()
	base := &ResourceSample{
		SampleID:        "run1-000001-abc",
		RunID:           "run1",
		Timestamp:       now.Add(-500 * time.Millisecond),
		IntervalSeconds: 1.0,
		ContainerID:     "abc123",
		CgroupID:        101,
		Generation:      2,
		// Aggregate flag says true, yet individual domains below are mixed!
		IsDeltaValid: true,
		DeltaStatus:  "partial",
		CPU: CPUTelemetry{
			Status:        StatusAvailable,
			HasValidDelta: true,
			CoresConsumed: 0.25,
		},
		Memory: MemoryTelemetry{
			Status:       StatusAvailable,
			CurrentBytes: 1024 * 1024,
			Events: MemoryEvents{
				Status:        StatusAvailable,
				HasValidDelta: false, // recovered baseline only
			},
		},
		IO: IOTelemetry{
			Status:        StatusUnavailable,
			HasValidDelta: false,
		},
		CPUPressure: PSIMetrics{
			Status: StatusAvailable,
			Some:   &PSIWindow{TotalUSec: 1000, HasValidDelta: true, IntervalPressurePct: 5.0},
			Full:   &PSIWindow{TotalUSec: 0, HasValidDelta: false},
		},
		MemoryPressure: PSIMetrics{Status: StatusUnsupported},
	}

	pol := EligibilityPolicy{
		Now:                  now,
		MaxAge:               3 * time.Second,
		RequireValidInterval: true,
		ExpectedGeneration:   2,
		ExpectedContainerID:  "abc123",
	}

	if r := ValidateEligibility(base, DomainCPU, pol); !r.Eligible {
		t.Fatalf("expected CPU eligible, got reason=%s", r.Reason)
	}
	if r := ValidateEligibility(base, DomainMemory, pol); !r.Eligible {
		t.Fatalf("expected Memory instantaneous gauge eligible, got reason=%s", r.Reason)
	}
	if r := ValidateEligibility(base, DomainMemoryEvents, pol); r.Eligible {
		t.Fatalf("expected MemoryEvents rejected when HasValidDelta=false despite IsDeltaValid=true")
	}
	if r := ValidateEligibility(base, DomainIO, pol); r.Eligible {
		t.Fatalf("expected IO rejected when StatusUnavailable")
	}
	if r := ValidateEligibility(base, DomainCPUPSI, pol); !r.Eligible {
		t.Fatalf("expected CPU PSI some eligible, got reason=%s", r.Reason)
	}
	if r := ValidateEligibility(base, DomainCPUPSIFull, pol); r.Eligible {
		t.Fatalf("expected CPU PSI full rejected when HasValidDelta=false")
	}
	if r := ValidateEligibility(base, DomainMemPSI, pol); r.Eligible {
		t.Fatalf("expected Memory PSI rejected when StatusUnsupported")
	}

	// Stale sample rejection
	stale := *base
	stale.Timestamp = now.Add(-10 * time.Second)
	if r := ValidateEligibility(&stale, DomainCPU, pol); r.Eligible {
		t.Fatalf("expected stale sample rejected")
	}

	// Generation mismatch rejection
	genBad := pol
	genBad.ExpectedGeneration = 3
	if r := ValidateEligibility(base, DomainCPU, genBad); r.Eligible {
		t.Fatalf("expected generation mismatch rejected")
	}

	// Run invalidated rejection
	invPol := pol
	invPol.RunInvalidated = true
	invPol.InvalidationReason = "invalid_split_write"
	if r := ValidateEligibility(base, DomainCPU, invPol); r.Eligible {
		t.Fatalf("expected invalidated run rejected")
	}

	// Instantaneous memory gauge eligible even on initial baseline if freshness & identity pass
	baselineOnly := *base
	baselineOnly.IsDeltaValid = false
	baselineOnly.DeltaStatus = "baseline"
	if r := ValidateEligibility(&baselineOnly, DomainMemory, pol); !r.Eligible {
		t.Fatalf("expected instantaneous Memory gauge eligible on baseline, got %s", r.Reason)
	}
	if r := ValidateEligibility(&baselineOnly, DomainCPU, pol); !r.Eligible {
		// CPU here still has HasValidDelta=true; check with false
	}
	baselineOnly.CPU.HasValidDelta = false
	if r := ValidateEligibility(&baselineOnly, DomainCPU, pol); r.Eligible {
		t.Fatalf("expected CPU rejected when CPU.HasValidDelta=false")
	}
}
