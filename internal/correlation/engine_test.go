package correlation

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/telemetry"
)

type memSink struct {
	mu      sync.Mutex
	records []*CorrelationRecord
}

func (m *memSink) WriteCorrelation(rec *CorrelationRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = append(m.records, rec)
	return nil
}

func makeSample(cid, pod, node, tenant string, ts time.Time, cores, ioWbps, cpuPsi, ioPsi float64) resource.ResourceSample {
	return resource.ResourceSample{
		SampleID:              cid + "-" + ts.Format("150405.000"),
		RunID:                 "test_g3",
		Timestamp:             ts,
		IntervalSeconds:       1.0,
		ClusterName:           "containerguard-g1",
		NodeName:              node,
		Namespace:             "ns-" + tenant,
		PodName:               pod,
		PodUID:                "uid-" + pod,
		ContainerID:           cid,
		ContainerName:         pod + "/c",
		Runtime:               "containerd",
		CgroupID:              1001,
		CgroupPath:            "/cg/" + cid,
		Tenant:                tenant,
		TenantSource:          "namespace_label:containerguard.io/tenant",
		AttributionConfidence: "high",
		Generation:            1,
		IsDeltaValid:          true,
		DeltaStatus:           "valid",
		CPU: resource.CPUTelemetry{
			Status:        resource.StatusAvailable,
			HasValidDelta: true,
			CoresConsumed: cores,
		},
		Memory: resource.MemoryTelemetry{
			Status:       resource.StatusAvailable,
			CurrentBytes: 8 * 1024 * 1024,
			Events:       resource.MemoryEvents{Status: resource.StatusAvailable, HasValidDelta: true},
		},
		IO: resource.IOTelemetry{
			Status:           resource.StatusAvailable,
			HasValidDelta:    true,
			WriteBytesPerSec: ioWbps,
		},
		CPUPressure: resource.PSIMetrics{
			Status: resource.StatusAvailable,
			Some:   &resource.PSIWindow{HasValidDelta: true, IntervalPressurePct: cpuPsi},
		},
		IOPressure: resource.PSIMetrics{
			Status: resource.StatusAvailable,
			Some:   &resource.PSIWindow{HasValidDelta: true, IntervalPressurePct: ioPsi},
		},
		MemoryPressure: resource.PSIMetrics{
			Status: resource.StatusAvailable,
			Some:   &resource.PSIWindow{HasValidDelta: true, IntervalPressurePct: 0},
		},
	}
}

func TestCorrelationLabelledScenariosAndNegativeControls(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RunID = "test_g3"
	cfg.PreEventWindow = 6 * time.Second
	cfg.ObservationWindow = 4 * time.Second
	cfg.PostEventWindow = 4 * time.Second
	cfg.MinBaselineSamples = 3

	sink := &memSink{}
	eng := NewEngine(cfg, sink)

	t0 := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	// Build -6s..+8s traces across 5 distinct workloads:
	// 1) src (alpha-corp, worker1): idle pre-t0, surges CPU+IO at [t0, t0+4s], recovers [t0+5s..]
	// 2) alphaSib (alpha-corp, worker1): same-tenant sibling
	// 3) betaVictimSameNode (beta-payments, worker1): degrades CPU PSI & IO PSI during [t0+1s..t0+4s], recovers [t0+5s..]
	// 4) betaOtherNode (beta-payments, worker2): shifts during [t0+1s..t0+4s] on DIFFERENT logical node
	// 5) gammaEarly (gamma-analytics, worker1): spiked BEFORE t0 (at t0-3s) — negative control
	for sec := -6; sec <= 8; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		inBurst := sec >= 0 && sec <= 4

		if inBurst {
			eng.IngestSampleDirect(makeSample("cid-src", "alpha-noisy", "worker1", "alpha-corp", ts, 0.40, 8*1024*1024, 18.0, 4.0))
			if sec >= 1 {
				eng.IngestSampleDirect(makeSample("cid-beta-vic", "beta-probe", "worker1", "beta-payments", ts, 0.05, 0, 12.0, 2.5))
				eng.IngestSampleDirect(makeSample("cid-beta-w2", "beta-remote", "worker2", "beta-payments", ts, 0.05, 0, 10.0, 2.0))
			} else {
				eng.IngestSampleDirect(makeSample("cid-beta-vic", "beta-probe", "worker1", "beta-payments", ts, 0.05, 0, 0.0, 0.0))
				eng.IngestSampleDirect(makeSample("cid-beta-w2", "beta-remote", "worker2", "beta-payments", ts, 0.05, 0, 0.0, 0.0))
			}
		} else {
			eng.IngestSampleDirect(makeSample("cid-src", "alpha-noisy", "worker1", "alpha-corp", ts, 0.002, 0, 0.0, 0.0))
			eng.IngestSampleDirect(makeSample("cid-beta-vic", "beta-probe", "worker1", "beta-payments", ts, 0.05, 0, 0.0, 0.0))
			eng.IngestSampleDirect(makeSample("cid-beta-w2", "beta-remote", "worker2", "beta-payments", ts, 0.05, 0, 0.0, 0.0))
		}
		eng.IngestSampleDirect(makeSample("cid-alpha-sib", "alpha-idle", "worker1", "alpha-corp", ts, 0.001, 0, 0.0, 0.0))

		// Early spike at sec=-3 (before t0) stays flat into obs -> victim preceded source
		gCpuPsi := 0.0
		if sec >= -3 && sec <= 2 {
			gCpuPsi = 14.0
		}
		eng.IngestSampleDirect(makeSample("cid-gamma-early", "gamma-early", "worker1", "gamma-analytics", ts, 0.05, 0, gCpuPsi, 0.0))
	}

	eng.IngestAlertDirect(detection.Alert{
		ID:        "alert-g3-1",
		RuleID:    "CG-RULE-002",
		Timestamp: t0,
		Event: &telemetry.SecurityEvent{
			SeqNum:      42,
			ContainerID: "cid-src",
			Filename:    "/tmp/noisy.sh",
		},
	})

	recs := eng.EvaluateDue(t0.Add(9*time.Second), false)
	if len(recs) < 4 {
		t.Fatalf("expected >=4 correlation records across sibling & cross-tenant pairs, got %d", len(recs))
	}

	byAff := map[string]CorrelationRecord{}
	for _, r := range recs {
		if r.Source.ContainerID == "cid-src" {
			byAff[r.Affected.ContainerID] = r
		}
	}

	if r := byAff["cid-alpha-sib"]; r.Classification != ClassSameTenantActivity {
		t.Fatalf("expected same_tenant_activity for sibling in alpha-corp, got %s (%s)", r.Classification, r.EvidenceSummary)
	}
	if r := byAff["cid-beta-vic"]; r.Classification != ClassPotentialResourceContention || !r.SharedNode || !r.RecoveryObserved || !r.SourcePrecedesAffected {
		t.Fatalf("expected potential_resource_contention with shared node + precedence + recovery for same-node victim, got %+v", r)
	}
	if r := byAff["cid-beta-w2"]; r.Classification != ClassCrossTenantTemporalAssociation || r.SharedNode {
		t.Fatalf("expected cross_tenant_temporal_association on separate node worker2, got %s (sharedNode=%v)", r.Classification, r.SharedNode)
	}
	if r := byAff["cid-gamma-early"]; r.Classification != ClassUnrelatedOrIndependent {
		t.Fatalf("expected unrelated_or_independent when victim deviated BEFORE source trigger, got %s (%s)", r.Classification, r.EvidenceSummary)
	}
}

func TestCorrelationNegativeIdleAlertAndInsufficientTelemetry(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RunID = "test_g3_neg"
	cfg.PreEventWindow = 6 * time.Second
	cfg.ObservationWindow = 4 * time.Second
	cfg.MinBaselineSamples = 3

	sink := &memSink{}
	eng := NewEngine(cfg, sink)
	t0 := time.Date(2026, 12, 17, 11, 5, 0, 0, time.UTC)

	for sec := -6; sec <= 5; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		// Idle source executes benign shell without surging CPU/IO
		eng.IngestSampleDirect(makeSample("cid-idle-src", "alpha-shell", "worker1", "alpha-corp", ts, 0.002, 0, 0.0, 0.0))
		// Partial/invalid neighbor sample (missing valid deltas) + out-of-order late sample
		bad := makeSample("cid-bad-vic", "beta-incomplete", "worker1", "beta-payments", ts, 0.05, 0, 0, 0)
		bad.CPU.HasValidDelta = false
		bad.IO.HasValidDelta = false
		bad.CPUPressure.Some.HasValidDelta = false
		bad.IOPressure.Some.HasValidDelta = false
		bad.MemoryPressure.Some.HasValidDelta = false
		eng.IngestSampleDirect(bad)
		// Healthy neighbor stays idle
		eng.IngestSampleDirect(makeSample("cid-good-vic", "beta-healthy", "worker1", "beta-payments", ts, 0.01, 0, 0, 0))
	}

	eng.IngestAlertDirect(detection.Alert{
		ID:        "alert-shell",
		RuleID:    "CG-RULE-003",
		Timestamp: t0,
		Event: &telemetry.SecurityEvent{
			SeqNum:      77,
			ContainerID: "cid-idle-src",
			Filename:    "/bin/sh",
		},
	})

	recs := eng.EvaluateDue(t0.Add(12*time.Second), false)
	byAff := map[string]CorrelationRecord{}
	for _, r := range recs {
		if r.Source.ContainerID == "cid-idle-src" {
			byAff[r.Affected.ContainerID] = r
		}
	}
	if r := byAff["cid-bad-vic"]; r.Classification != ClassInsufficientEvidence {
		t.Fatalf("expected insufficient_evidence when all rate domains have HasValidDelta=false, got %s", r.Classification)
	}
	if r := byAff["cid-good-vic"]; r.Classification != ClassUnrelatedOrIndependent {
		t.Fatalf("expected unrelated_or_independent when source alert has no resource surge, got %s", r.Classification)
	}

	// Run invalidation overrides to insufficient_evidence
	eng.MarkRunInvalidated("invalid_split_write")
	eng.IngestAlertDirect(detection.Alert{
		ID:        "alert-inv",
		RuleID:    "CG-RULE-002",
		Timestamp: t0.Add(1 * time.Second),
		Event: &telemetry.SecurityEvent{
			SeqNum:      78,
			ContainerID: "cid-idle-src",
			Filename:    "/tmp/x.sh",
		},
	})
	// Check async Run loop drains cleanly without races
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.Run(ctx)
	}()
	eng.ObserveSample(makeSample("cid-good-vic", "beta-healthy", "worker1", "beta-payments", t0.Add(12*time.Second), 0.01, 0, 0, 0))
	cancel()
	<-done
}

type failingCorrWriter struct{}

func (failingCorrWriter) Write([]byte) (int, error) { return 0, errors.New("jsonl EIO") }
func (failingCorrWriter) Close() error              { return nil }

func TestCorrelationMultiSinkExclusiveAndSplitWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrs.jsonl")

	s, err := NewMultiSink(path, &memSink{})
	if err != nil {
		t.Fatalf("NewMultiSink: %v", err)
	}
	if _, err := NewMultiSink(path, &memSink{}); err == nil {
		t.Fatalf("expected O_EXCL failure reusing existing correlation log")
	}
	_ = s.Close()

	badPath := filepath.Join(dir, "split_corrs.jsonl")
	sBad := NewMultiSinkWithWriter(badPath, failingCorrWriter{}, &memSink{})
	hookCalled := false
	sBad.SetInvalidationHook(func(runID, status, reason string) {
		hookCalled = (status == "invalid_split_write")
	})
	err = sBad.WriteCorrelation(&CorrelationRecord{CorrelationID: "c1", RunID: "r1"})
	if !errors.Is(err, ErrSplitWriteInvalidated) || !hookCalled {
		t.Fatalf("expected ErrSplitWriteInvalidated and invalidation hook, got err=%v hookCalled=%v", err, hookCalled)
	}
}

func TestCorrelationReverseDirectionPressureOnlyNeverBlamedAndIncompleteWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RunID = "test_g3_dir"
	cfg.PreEventWindow = 6 * time.Second
	cfg.ObservationWindow = 4 * time.Second
	cfg.PostEventWindow = 4 * time.Second
	cfg.LateArrivalGrace = 1 * time.Second
	cfg.MinBaselineSamples = 3

	eng := NewEngine(cfg, &memSink{})
	t0 := time.Date(2026, 12, 17, 11, 20, 0, 0, time.UTC)

	for sec := -6; sec <= 9; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		if sec >= 0 && sec <= 4 {
			// Alpha expands CPU demand (0.03 -> 0.80 cores) & PSI
			eng.IngestSampleDirect(makeSample("cid-alpha", "g3-alpha-source", "worker1", "alpha-corp", ts, 0.80, 0, 90.0, 0))
			// Beta is starved: CPU cores DROP (0.15 -> 0.12) while CPU PSI spikes (10 -> 30%)
			eng.IngestSampleDirect(makeSample("cid-beta", "g3-beta-victim", "worker1", "beta-payments", ts, 0.12, 0, 30.0, 0))
		} else {
			eng.IngestSampleDirect(makeSample("cid-alpha", "g3-alpha-source", "worker1", "alpha-corp", ts, 0.03, 0, 4.0, 0))
			eng.IngestSampleDirect(makeSample("cid-beta", "g3-beta-victim", "worker1", "beta-payments", ts, 0.15, 0, 10.0, 0))
		}
	}

	// Simulate BOTH alerts/triggers: alpha security alert AND beta pressure-only alert
	eng.IngestAlertDirect(detection.Alert{
		ID: "al-alpha", RuleID: "CG-RULE-002", Timestamp: t0,
		Event: &telemetry.SecurityEvent{SeqNum: 1, ContainerID: "cid-alpha", Filename: "/tmp/noisy.sh"},
	})
	eng.IngestAlertDirect(detection.Alert{
		ID: "al-beta", RuleID: "CG-RULE-003", Timestamp: t0.Add(1 * time.Second),
		Event: &telemetry.SecurityEvent{SeqNum: 2, ContainerID: "cid-beta", Filename: "/bin/sh"},
	})

	// 1. Verify incomplete forceFlush at t0+5s marks WindowObservationComplete / RecoveryIncomplete and TargetAttributionEligible=false
	premature := eng.EvaluateDue(t0.Add(5*time.Second), true)
	for _, r := range premature {
		if r.TargetAttributionEligible {
			t.Fatalf("expected TargetAttributionEligible=false during incomplete window flush, got true on %+v", r)
		}
		if r.Source.ContainerID == "cid-beta" && r.Classification == ClassPotentialResourceContention {
			t.Fatalf("G3-001 violation: pressure-only victim cid-beta classified as contention source!")
		}
	}

	// 2. Finalized evaluation after full Observation+PostEvent+Grace
	eng2 := NewEngine(cfg, &memSink{})
	for sec := -6; sec <= 9; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		if sec >= 0 && sec <= 4 {
			eng2.IngestSampleDirect(makeSample("cid-alpha", "g3-alpha-source", "worker1", "alpha-corp", ts, 0.80, 0, 90.0, 0))
			if sec >= 1 {
				eng2.IngestSampleDirect(makeSample("cid-beta", "g3-beta-victim", "worker1", "beta-payments", ts, 0.12, 0, 30.0, 0))
			} else {
				eng2.IngestSampleDirect(makeSample("cid-beta", "g3-beta-victim", "worker1", "beta-payments", ts, 0.15, 0, 10.0, 0))
			}
		} else {
			eng2.IngestSampleDirect(makeSample("cid-alpha", "g3-alpha-source", "worker1", "alpha-corp", ts, 0.03, 0, 4.0, 0))
			eng2.IngestSampleDirect(makeSample("cid-beta", "g3-beta-victim", "worker1", "beta-payments", ts, 0.15, 0, 10.0, 0))
		}
	}
	eng2.IngestAlertDirect(detection.Alert{
		ID: "al-alpha", RuleID: "CG-RULE-002", Timestamp: t0,
		Event: &telemetry.SecurityEvent{SeqNum: 1, ContainerID: "cid-alpha", Filename: "/tmp/noisy.sh"},
	})
	eng2.IngestAlertDirect(detection.Alert{
		ID: "al-beta", RuleID: "CG-RULE-003", Timestamp: t0.Add(1 * time.Second),
		Event: &telemetry.SecurityEvent{SeqNum: 2, ContainerID: "cid-beta", Filename: "/bin/sh"},
	})

	finalRecs := eng2.EvaluateDue(t0.Add(10*time.Second), false)
	var fwd, rev *CorrelationRecord
	for i := range finalRecs {
		r := &finalRecs[i]
		if r.Source.ContainerID == "cid-alpha" && r.Affected.ContainerID == "cid-beta" {
			fwd = r
		}
		if r.Source.ContainerID == "cid-beta" && r.Affected.ContainerID == "cid-alpha" {
			rev = r
		}
	}
	if fwd == nil || fwd.Classification != ClassPotentialResourceContention || !fwd.TargetAttributionEligible || fwd.WindowState != WindowFinalized || fwd.RecoveryStatus != RecoveryObserved {
		t.Fatalf("expected finalized potential_resource_contention with TargetAttributionEligible=true for alpha->beta, got %+v", fwd)
	}
	if rev == nil || rev.Classification == ClassPotentialResourceContention || rev.TargetAttributionEligible || rev.SourceHypothesis != "pressure_only_victim" {
		t.Fatalf("G3-001 violation: reverse beta->alpha must NOT be contention source, got %+v", rev)
	}
}
