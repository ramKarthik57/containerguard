package correlation

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/telemetry"
)

type triggerEvent struct {
	Kind      string // "security_alert", "exec_event", "resource_anomaly"
	Timestamp time.Time
	CID       string
	EventSeq  uint64
	AlertID   string
	RuleID    string
	ExecPath  string
	Evaluated bool
}

// Engine executes read-only, asynchronous Gate G3 baseline modeling, time-window alignment,
// and explainable cross-tenant impact correlation without interfering with data ingestion or containment.
type Engine struct {
	cfg  Config
	sink Sink

	sampleCh chan resource.ResourceSample
	eventCh  chan telemetry.SecurityEvent
	alertCh  chan detection.Alert

	mu              sync.Mutex
	histories       map[string]*containerHistory
	triggers        []triggerEvent
	lastTriggerByID map[string]time.Time
	emittedKeys     map[string]bool
	recent          []CorrelationRecord
	seq             uint64
	totalEvalUSec   int64
	watermark       time.Time
	runInvalidated  bool
	invalReason     string
	accounting      EngineAccounting
	onCorrelation   func(CorrelationRecord)
}

// SetCorrelationObserver registers a non-blocking callback invoked when a correlation record is persisted.
func (e *Engine) SetCorrelationObserver(fn func(CorrelationRecord)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCorrelation = fn
}

// NewEngine creates a bounded asynchronous Gate G3 correlation engine.
func NewEngine(cfg Config, sink Sink) *Engine {
	def := DefaultConfig()
	if cfg.PreEventWindow <= 0 {
		cfg.PreEventWindow = def.PreEventWindow
	}
	if cfg.ObservationWindow <= 0 {
		cfg.ObservationWindow = def.ObservationWindow
	}
	if cfg.PostEventWindow < 0 {
		cfg.PostEventWindow = def.PostEventWindow
	}
	if cfg.MinBaselineSamples < 2 {
		cfg.MinBaselineSamples = def.MinBaselineSamples
	}
	if cfg.MinObservationSamples <= 0 {
		cfg.MinObservationSamples = def.MinObservationSamples
	}
	if cfg.MinRecoverySamples <= 0 {
		cfg.MinRecoverySamples = def.MinRecoverySamples
	}
	if cfg.LateArrivalGrace < 0 {
		cfg.LateArrivalGrace = def.LateArrivalGrace
	}
	if cfg.BaselineHistoryLimit <= 0 {
		cfg.BaselineHistoryLimit = def.BaselineHistoryLimit
	}
	if cfg.MaxSampleAge <= 0 {
		cfg.MaxSampleAge = def.MaxSampleAge
	}
	if cfg.EvalInterval <= 0 {
		cfg.EvalInterval = def.EvalInterval
	}
	if cfg.ZScoreThreshold <= 0 {
		cfg.ZScoreThreshold = def.ZScoreThreshold
	}
	if cfg.IORatioThreshold <= 1 {
		cfg.IORatioThreshold = def.IORatioThreshold
	}
	if cfg.PSIThresholdPct <= 0 {
		cfg.PSIThresholdPct = def.PSIThresholdPct
	}
	if cfg.ScoreThreshold <= 0 {
		cfg.ScoreThreshold = def.ScoreThreshold
	}
	return &Engine{
		cfg:             cfg,
		sink:            sink,
		sampleCh:        make(chan resource.ResourceSample, 1024),
		eventCh:         make(chan telemetry.SecurityEvent, 1024),
		alertCh:         make(chan detection.Alert, 512),
		histories:       make(map[string]*containerHistory),
		lastTriggerByID: make(map[string]time.Time),
		emittedKeys:     make(map[string]bool),
		recent:          make([]CorrelationRecord, 0, 256),
	}
}

// ObserveSample enqueues a resource telemetry sample non-blockingly for baseline & correlation updates.
func (e *Engine) ObserveSample(sample resource.ResourceSample) {
	if !e.cfg.Enabled {
		return
	}
	select {
	case e.sampleCh <- sample:
	default:
		e.mu.Lock()
		e.accounting.QueueDrops++
		e.mu.Unlock()
	}
}

// ObserveEvent enqueues a committed security event non-blockingly.
func (e *Engine) ObserveEvent(ev *telemetry.SecurityEvent) {
	if !e.cfg.Enabled || ev == nil {
		return
	}
	select {
	case e.eventCh <- *ev:
	default:
		e.mu.Lock()
		e.accounting.QueueDrops++
		e.mu.Unlock()
	}
}

// ObserveAlert enqueues a triggered security alert non-blockingly as an explicit correlation trigger.
func (e *Engine) ObserveAlert(al *detection.Alert) {
	if !e.cfg.Enabled || al == nil {
		return
	}
	select {
	case e.alertCh <- *al:
	default:
		e.mu.Lock()
		e.accounting.QueueDrops++
		e.mu.Unlock()
	}
}

// MarkRunInvalidated halts research classification validity when preflight invariants break.
func (e *Engine) MarkRunInvalidated(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.runInvalidated = true
	e.invalReason = reason
}

// Run processes queued events/alerts/samples and periodically evaluates time-aligned correlation windows until ctx cancels.
// Before returning on shutdown, it drains queued items and performs a final evaluation pass.
func (e *Engine) Run(ctx context.Context) {
	if !e.cfg.Enabled {
		return
	}
	ticker := time.NewTicker(e.cfg.EvalInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.drainQueues()
			e.mu.Lock()
			wm := e.watermark
			e.mu.Unlock()
			if !wm.IsZero() {
				e.EvaluateDue(wm, true)
			}
			return
		case s := <-e.sampleCh:
			e.ingestSample(s)
		case ev := <-e.eventCh:
			e.ingestEvent(ev)
		case al := <-e.alertCh:
			e.ingestAlert(al)
		case <-ticker.C:
			e.drainQueues()
			e.mu.Lock()
			wm := e.watermark
			e.mu.Unlock()
			if !wm.IsZero() {
				e.EvaluateDue(wm, false)
			}
		}
	}
}

func (e *Engine) drainQueues() {
	for {
		select {
		case s := <-e.sampleCh:
			e.ingestSample(s)
		case ev := <-e.eventCh:
			e.ingestEvent(ev)
		case al := <-e.alertCh:
			e.ingestAlert(al)
		default:
			return
		}
	}
}

// IngestDirect synchronously ingests records (useful in deterministic unit/replay tests).
func (e *Engine) IngestSampleDirect(s resource.ResourceSample) { e.ingestSample(s) }
func (e *Engine) IngestAlertDirect(al detection.Alert)         { e.ingestAlert(al) }
func (e *Engine) IngestEventDirect(ev telemetry.SecurityEvent) { e.ingestEvent(ev) }

func (e *Engine) ingestSample(s resource.ResourceSample) {
	if s.ContainerID == "" || s.Timestamp.IsZero() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	e.accounting.SamplesIngested++
	if s.Timestamp.After(e.watermark) {
		e.watermark = s.Timestamp
	}

	hist, ok := e.histories[s.ContainerID]
	if !ok {
		if len(e.histories) >= 2048 {
			// Bounded memory eviction of oldest inactive containers
			for id := range e.histories {
				delete(e.histories, id)
				if len(e.histories) < 1024 {
					break
				}
			}
		}
		hist = newContainerHistory(e.cfg.BaselineHistoryLimit)
		e.histories[s.ContainerID] = hist
	}
	hist.add(s)

	// Detect autonomous resource anomaly onset for verified non-system tenant workloads
	if !isEvaluatedTenant(s.Tenant) || !s.IsDeltaValid {
		return
	}
	lastTrig := e.lastTriggerByID[s.ContainerID]
	if !lastTrig.IsZero() && s.Timestamp.Sub(lastTrig) <= e.cfg.ObservationWindow {
		return
	}

	// Quick rising-edge pre-trigger check against prior recent eligible samples of same container.
	// G3-001: Only resource DEMAND expansion (CPU cores or IO write throughput) can trigger an autonomous
	// resource_anomaly; PSI/throttling alone is deprivation, NEVER a contention source trigger.
	priorPre := computeWindowStats(hist.samples, resource.DomainCPU,
		s.Timestamp.Add(-e.cfg.PreEventWindow), s.Timestamp.Add(-time.Millisecond),
		s.Timestamp, e.cfg.MaxSampleAge,
		s.Generation, s.ContainerID, true, false,
		func(rs *resource.ResourceSample) float64 { return rs.CPU.CoresConsumed })
	priorIO := computeWindowStats(hist.samples, resource.DomainIO,
		s.Timestamp.Add(-e.cfg.PreEventWindow), s.Timestamp.Add(-time.Millisecond),
		s.Timestamp, e.cfg.MaxSampleAge,
		s.Generation, s.ContainerID, true, false,
		func(rs *resource.ResourceSample) float64 { return rs.IO.WriteBytesPerSec })

	cpuDemandSpike := s.CPU.Status == resource.StatusAvailable && s.CPU.HasValidDelta &&
		priorPre.Eligible >= 2 && s.CPU.CoresConsumed >= 0.08 &&
		s.CPU.CoresConsumed >= math.Max(priorPre.Mean*2.5, priorPre.Mean+0.06)
	ioDemandSpike := s.IO.Status == resource.StatusAvailable && s.IO.HasValidDelta &&
		priorIO.Eligible >= 2 && s.IO.WriteBytesPerSec >= 1024*1024 &&
		s.IO.WriteBytesPerSec >= math.Max(priorIO.Mean*e.cfg.IORatioThreshold, 1024*1024)

	if cpuDemandSpike || ioDemandSpike {
		e.lastTriggerByID[s.ContainerID] = s.Timestamp
		e.appendTriggerLocked(triggerEvent{
			Kind:      "resource_anomaly",
			Timestamp: s.Timestamp,
			CID:       s.ContainerID,
		})
	}
}

func (e *Engine) ingestEvent(ev telemetry.SecurityEvent) {
	if ev.ContainerID == "" || ev.ContainerID == "host" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.accounting.EventsIngested++
}

func (e *Engine) ingestAlert(al detection.Alert) {
	if al.Event == nil || al.Event.ContainerID == "" || al.Event.ContainerID == "host" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.accounting.AlertsIngested++
	ts := al.Timestamp
	if ts.IsZero() {
		ts = al.Event.CapturedAt
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	// Supersede closely spaced synthetic anomaly triggers on the same container if an explicit alert arrived
	e.lastTriggerByID[al.Event.ContainerID] = ts
	e.appendTriggerLocked(triggerEvent{
		Kind:      "security_alert",
		Timestamp: ts,
		CID:       al.Event.ContainerID,
		EventSeq:  al.Event.SeqNum,
		AlertID:   al.ID,
		RuleID:    al.RuleID,
		ExecPath:  al.Event.Filename,
	})
}

func (e *Engine) appendTriggerLocked(tr triggerEvent) {
	if len(e.triggers) >= 1024 {
		copy(e.triggers, e.triggers[1:])
		e.triggers = e.triggers[:len(e.triggers)-1]
	}
	e.triggers = append(e.triggers, tr)
}

// EvaluateDue evaluates any queued triggers whose full measurement horizon (ObservationWindow + PostEventWindow + LateArrivalGrace)
// has matured against watermark now, OR all un-evaluated triggers when forceFlush=true during controlled shutdown.
func (e *Engine) EvaluateDue(now time.Time, forceFlush bool) []CorrelationRecord {
	e.mu.Lock()
	var dueIdx []int
	for i := range e.triggers {
		if e.triggers[i].Evaluated {
			continue
		}
		finalizeDeadline := e.triggers[i].Timestamp.Add(e.cfg.ObservationWindow + e.cfg.PostEventWindow + e.cfg.LateArrivalGrace)
		if forceFlush || !now.Before(finalizeDeadline) {
			dueIdx = append(dueIdx, i)
		}
	}
	if len(dueIdx) == 0 {
		e.mu.Unlock()
		return nil
	}

	// Copy snapshots of due triggers and current histories to keep locks short
	dueTriggers := make([]triggerEvent, 0, len(dueIdx))
	for _, idx := range dueIdx {
		e.triggers[idx].Evaluated = true
		dueTriggers = append(dueTriggers, e.triggers[idx])
	}
	histSnap := make(map[string]*containerHistory, len(e.histories))
	for cid, h := range e.histories {
		cp := &containerHistory{
			ref:     h.ref,
			limit:   h.limit,
			samples: append([]resource.ResourceSample(nil), h.samples...),
		}
		histSnap[cid] = cp
	}
	inv := e.runInvalidated
	invR := e.invalReason
	e.mu.Unlock()

	var emitted []CorrelationRecord
	for _, tr := range dueTriggers {
		recs := e.evaluateTrigger(tr, histSnap, now, forceFlush, inv, invR)
		for _, rec := range recs {
			if e.persistAndRecord(rec) {
				emitted = append(emitted, rec)
			}
		}
	}
	return emitted
}

func (e *Engine) evaluateTrigger(
	tr triggerEvent,
	histSnap map[string]*containerHistory,
	now time.Time,
	forceFlush bool,
	runInv bool,
	invReason string,
) []CorrelationRecord {
	evalStart := time.Now()
	srcHist, ok := histSnap[tr.CID]
	if !ok || len(srcHist.samples) == 0 {
		return nil
	}

	t0 := tr.Timestamp
	w := MeasurementWindow{
		PreEventStart:    t0.Add(-e.cfg.PreEventWindow),
		PreEventEnd:      t0.Add(-time.Millisecond),
		ObservationStart: t0,
		ObservationEnd:   t0.Add(e.cfg.ObservationWindow),
		RecoveryStart:    t0.Add(e.cfg.ObservationWindow).Add(time.Millisecond),
		RecoveryEnd:      t0.Add(e.cfg.ObservationWindow + e.cfg.PostEventWindow),
	}

	srcSample, srcFound := pickReferenceSample(srcHist.samples, t0, w.ObservationEnd)
	srcRef := srcHist.ref
	if srcFound {
		srcRef = WorkloadRef{
			ContainerID:           srcSample.ContainerID,
			ContainerName:         srcSample.ContainerName,
			Namespace:             srcSample.Namespace,
			PodName:               srcSample.PodName,
			PodUID:                srcSample.PodUID,
			NodeName:              srcSample.NodeName,
			Tenant:                srcSample.Tenant,
			TenantSource:          srcSample.TenantSource,
			AttributionConfidence: srcSample.AttributionConfidence,
			Generation:            srcSample.Generation,
		}
	}

	// Skip cluster infrastructure containers as primary trigger noise unless explicitly unmapped/tenant
	if strings.HasPrefix(srcRef.Tenant, "cluster-") {
		return nil
	}

	srcDevs, srcPreCnt, srcObsCnt, srcRecCnt, srcIDs := e.computeSubjectDeviations("source", srcHist.samples, srcRef, w, now)
	w.EffectivePreSamples = srcPreCnt
	w.EffectiveObsSamples = srcObsCnt
	w.EffectiveRecSamples = srcRecCnt

	// Evaluate against every other tracked verified tenant container (and keep deterministic order)
	var candidateIDs []string
	for cid, h := range histSnap {
		if cid == tr.CID || len(h.samples) == 0 {
			continue
		}
		if strings.HasPrefix(h.ref.Tenant, "cluster-") {
			continue
		}
		candidateIDs = append(candidateIDs, cid)
	}
	sort.Strings(candidateIDs)

	var results []CorrelationRecord
	for _, vcid := range candidateIDs {
		pairStart := time.Now()
		vicHist := histSnap[vcid]
		vicSample, vicFound := pickReferenceSample(vicHist.samples, t0, w.ObservationEnd)
		vicRef := vicHist.ref
		if vicFound {
			vicRef = WorkloadRef{
				ContainerID:           vicSample.ContainerID,
				ContainerName:         vicSample.ContainerName,
				Namespace:             vicSample.Namespace,
				PodName:               vicSample.PodName,
				PodUID:                vicSample.PodUID,
				NodeName:              vicSample.NodeName,
				Tenant:                vicSample.Tenant,
				TenantSource:          vicSample.TenantSource,
				AttributionConfidence: vicSample.AttributionConfidence,
				Generation:            vicSample.Generation,
			}
		}

		// Filter candidates lacking any samples overlapping [PreEventStart, ObservationEnd]
		if !hasSamplesInWindow(vicHist.samples, w.PreEventStart, w.ObservationEnd) {
			continue
		}

		vicDevs, vPre, vObs, vRec, vicIDs := e.computeSubjectDeviations("affected", vicHist.samples, vicRef, w, now)
		pairWin := w
		pairWin.EffectivePreSamples = minInt(srcPreCnt, vPre)
		pairWin.EffectiveObsSamples = minInt(srcObsCnt, vObs)
		pairWin.EffectiveRecSamples = minInt(srcRecCnt, vRec)

		rec := e.assessPair(tr, srcRef, srcHist.samples, srcDevs, srcIDs, vicRef, vicHist.samples, vicDevs, vicIDs, pairWin, now, forceFlush, runInv, invReason)
		rec.EvalDurationUSec = time.Since(pairStart).Microseconds()
		results = append(results, rec)
	}

	e.mu.Lock()
	e.accounting.TriggersEvaluated++
	dur := time.Since(evalStart).Microseconds()
	e.accounting.LastEvalDurationUSec = dur
	e.totalEvalUSec += dur
	if e.accounting.TriggersEvaluated > 0 {
		e.accounting.AvgEvalDurationUSec = e.totalEvalUSec / int64(e.accounting.TriggersEvaluated)
	}
	e.mu.Unlock()

	return results
}

func (e *Engine) computeSubjectDeviations(subject string, samples []resource.ResourceSample, ref WorkloadRef, w MeasurementWindow, now time.Time) ([]MetricDeviation, int, int, int, []string) {
	// G3-004: Enforce MaxSampleAge relative to evaluation reference time `now` (bounded so historical windows
	// within PreEventWindow + ObservationWindow + PostEventWindow + LateArrivalGrace + MaxSampleAge are admissible).
	maxAge := e.cfg.PreEventWindow + e.cfg.ObservationWindow + e.cfg.PostEventWindow + e.cfg.LateArrivalGrace + e.cfg.MaxSampleAge

	cpuDev := buildDeviation(subject, samples, resource.DomainCPU, "cpu_cores", "cores", e.cfg.MinBaselineSamples, 0.005, now, maxAge, ref.Generation, ref.ContainerID, true, false, w,
		func(s *resource.ResourceSample) float64 { return s.CPU.CoresConsumed })
	throtDev := buildDeviation(subject, samples, resource.DomainCPU, "cpu_throttled", "periods/tick", e.cfg.MinBaselineSamples, 0.5, now, maxAge, ref.Generation, ref.ContainerID, true, false, w,
		func(s *resource.ResourceSample) float64 { return float64(s.CPU.DeltaNrThrottled) })
	ioDev := buildDeviation(subject, samples, resource.DomainIO, "io_write_bps", "bytes/s", e.cfg.MinBaselineSamples, 256*1024, now, maxAge, ref.Generation, ref.ContainerID, true, false, w,
		func(s *resource.ResourceSample) float64 { return s.IO.WriteBytesPerSec })
	cpuPSIDev := buildDeviation(subject, samples, resource.DomainCPUPSI, "cpu_psi_some", "%", e.cfg.MinBaselineSamples, 1.0, now, maxAge, ref.Generation, ref.ContainerID, true, false, w,
		func(s *resource.ResourceSample) float64 { return s.CPUPressure.Some.IntervalPressurePct })
	ioPSIDev := buildDeviation(subject, samples, resource.DomainIOPSI, "io_psi_some", "%", e.cfg.MinBaselineSamples, 0.25, now, maxAge, ref.Generation, ref.ContainerID, true, false, w,
		func(s *resource.ResourceSample) float64 { return s.IOPressure.Some.IntervalPressurePct })
	memDev := buildDeviation(subject, samples, resource.DomainMemory, "memory_current", "bytes", e.cfg.MinBaselineSamples, 1024*1024, now, maxAge, ref.Generation, ref.ContainerID, false, true, w,
		func(s *resource.ResourceSample) float64 { return float64(s.Memory.CurrentBytes) })
	memPSIDev := buildDeviation(subject, samples, resource.DomainMemPSI, "memory_psi_some", "%", e.cfg.MinBaselineSamples, 0.5, now, maxAge, ref.Generation, ref.ContainerID, true, false, w,
		func(s *resource.ResourceSample) float64 { return s.MemoryPressure.Some.IntervalPressurePct })

	devs := []MetricDeviation{cpuDev, throtDev, ioDev, cpuPSIDev, ioPSIDev, memDev, memPSIDev}

	// G3-004: Effective sample coverage & reproducible sample IDs measured from primary CPU rate domain (not memory gauge)
	preCPU := computeWindowStats(samples, resource.DomainCPU, w.PreEventStart, w.PreEventEnd, now, maxAge, ref.Generation, ref.ContainerID, true, false,
		func(s *resource.ResourceSample) float64 { return s.CPU.CoresConsumed })
	obsCPU := computeWindowStats(samples, resource.DomainCPU, w.ObservationStart, w.ObservationEnd, now, maxAge, ref.Generation, ref.ContainerID, true, false,
		func(s *resource.ResourceSample) float64 { return s.CPU.CoresConsumed })
	recCPU := computeWindowStats(samples, resource.DomainCPU, w.RecoveryStart, w.RecoveryEnd, now, maxAge, ref.Generation, ref.ContainerID, true, false,
		func(s *resource.ResourceSample) float64 { return s.CPU.CoresConsumed })

	var idList []string
	idList = append(idList, preCPU.SampleIDs...)
	idList = append(idList, obsCPU.SampleIDs...)
	idList = append(idList, recCPU.SampleIDs...)
	return devs, preCPU.Eligible, obsCPU.Eligible, recCPU.Eligible, sortStrings(idList)
}

func (e *Engine) assessPair(
	tr triggerEvent,
	srcRef WorkloadRef, srcSamples []resource.ResourceSample, srcDevs []MetricDeviation, srcSampleIDs []string,
	vicRef WorkloadRef, vicSamples []resource.ResourceSample, vicDevs []MetricDeviation, vicSampleIDs []string,
	w MeasurementWindow,
	now time.Time,
	forceFlush bool,
	runInv bool, invReason string,
) CorrelationRecord {
	expectedPre := maxInt(e.cfg.MinBaselineSamples, int(e.cfg.PreEventWindow.Seconds()*0.5))
	expectedObs := maxInt(e.cfg.MinObservationSamples, int(e.cfg.ObservationWindow.Seconds()*0.5))
	completeness := math.Min(1.0, float64(w.EffectivePreSamples+w.EffectiveObsSamples)/float64(expectedPre+expectedObs))
	w.CompletenessRatio = math.Round(completeness*1000) / 1000

	// G3-002: Explicit window maturity state
	winState := WindowFinalized
	if forceFlush && now.Before(w.RecoveryEnd) {
		if now.Before(w.ObservationEnd) {
			winState = WindowIncompleteShutdown
		} else {
			winState = WindowObservationComplete
		}
	}

	allDevs := append(append([]MetricDeviation(nil), srcDevs...), vicDevs...)
	sharedNode := srcRef.NodeName != "" && srcRef.NodeName == vicRef.NodeName

	rec := CorrelationRecord{
		RunID:             e.cfg.RunID,
		Timestamp:         now.UTC(),
		Source:            srcRef,
		Affected:          vicRef,
		SharedNode:        sharedNode,
		SharedHostKernel:  e.cfg.SharedHostKernel,
		SharedBlockDevice: e.cfg.SharedBlockDevice,
		WindowState:       winState,
		RecoveryStatus:    RecoveryUnknown,
		SourceHypothesis:  "insufficient_evidence",
		TriggerKind:       tr.Kind,
		TriggerEventSeq:   tr.EventSeq,
		TriggerAlertID:    tr.AlertID,
		TriggerRuleID:     tr.RuleID,
		TriggerExecPath:   tr.ExecPath,
		TriggerTimestamp:  tr.Timestamp,
		Window:            w,
		Deviations:        allDevs,
		SourceSampleIDs:   srcSampleIDs,
		AffectedSampleIDs: vicSampleIDs,
		Mode:              "audit",
		ScoreFormulaNote:  "HeuristicImpactIndex = clip((0.35*S_src_demand + 0.35*S_vic_deprivation + 0.20*T_align + 0.10*P_prox) * Completeness); heuristic score only, NOT a calibrated probability.",
		ScoreBreakdown:    map[string]float64{},
		Limitations: []string{
			"Observational temporal/resource correlation in audit-only mode; temporal alignment does not establish causal proof.",
			"Shared WSL2 single-kernel & virtual block device (8:48) means host-level kernel/disk contention may cross logical kind node boundaries.",
		},
	}

	// Preflight / Identity / Completeness Gate
	if runInv {
		rec.Classification = ClassInsufficientEvidence
		rec.Confidence = ConfidenceLow
		rec.EvidenceSummary = fmt.Sprintf("Run invalidated by preflight invariant (%s); telemetry excluded.", invReason)
		rec.AlternativeExplanations = []string{"Run preflight invariant violation invalidated persistence or completeness guarantees."}
		return rec
	}
	if !isTrustedTenantProvenance(srcRef) || !isTrustedTenantProvenance(vicRef) {
		rec.Classification = ClassInsufficientEvidence
		rec.Confidence = ConfidenceLow
		rec.EvidenceSummary = fmt.Sprintf("Unverified or untrusted tenant provenance (source=%q/%q, affected=%q/%q).",
			srcRef.Tenant, srcRef.TenantSource, vicRef.Tenant, vicRef.TenantSource)
		rec.AlternativeExplanations = []string{"Missing administrator-controlled tenant mapping or low-confidence provenance."}
		return rec
	}

	// Count valid rate metrics on both sides
	srcValid := countValidRateDomains(srcDevs)
	vicValid := countValidRateDomains(vicDevs)
	if w.EffectivePreSamples < e.cfg.MinBaselineSamples || w.EffectiveObsSamples < e.cfg.MinObservationSamples || srcValid == 0 || vicValid == 0 {
		rec.Classification = ClassInsufficientEvidence
		rec.Confidence = ConfidenceLow
		rec.EvidenceSummary = fmt.Sprintf("Insufficient eligible baseline/observation samples (pre=%d obs=%d, src_valid_domains=%d, vic_valid_domains=%d).",
			w.EffectivePreSamples, w.EffectiveObsSamples, srcValid, vicValid)
		rec.AlternativeExplanations = []string{"Container restart, stale metadata, missing sysfs counters, or short sampling window."}
		return rec
	}

	// G3-001: Independently classify Demand Expansion vs Resource Deprivation/Pressure
	srcDemandScore, srcDemandExpanded, srcDemandAxes := summarizeDemandExpansion(srcDevs, e.cfg)
	_, srcDeprived, _ := summarizeDeprivation(srcDevs, e.cfg)

	vicDemandScore, vicDemandExpanded, _ := summarizeDemandExpansion(vicDevs, e.cfg)
	vicDeprScore, vicDeprived, vicDeprAxes := summarizeDeprivation(vicDevs, e.cfg)
	_ = vicDemandScore

	rec.SharedAxes = intersectAxes(srcDemandAxes, vicDeprAxes)

	// Determine whether affected workload ALREADY degraded before t0 ONLY when affected actually degraded
	t0 := tr.Timestamp
	srcOnset := findFirstAnomalyTime(srcSamples, srcRef, t0.Add(-1500*time.Millisecond), w.ObservationEnd, srcDevs, e.cfg)
	vicOnset := findFirstAnomalyTime(vicSamples, vicRef, w.PreEventStart, w.ObservationEnd, vicDevs, e.cfg)

	vicStartedBeforeSource := vicDeprived && !vicOnset.IsZero() && vicOnset.Before(t0.Add(-1*time.Second))
	// G4-005 prerequisite: Require strictly established source-before-victim precedence (reject simultaneous onset).
	if !vicStartedBeforeSource && vicDeprived && !srcOnset.IsZero() && !vicOnset.IsZero() && vicOnset.After(srcOnset) {
		rec.SourcePrecedesAffected = true
	}

	// G3-002: Only evaluate recovery when window is finalized AND minimum recovery samples exist
	if winState != WindowFinalized || w.EffectiveRecSamples < e.cfg.MinRecoverySamples {
		rec.RecoveryStatus = RecoveryIncomplete
		rec.RecoveryObserved = false
	} else if checkRecovery(vicDevs) {
		rec.RecoveryStatus = RecoveryObserved
		rec.RecoveryObserved = true
	} else {
		rec.RecoveryStatus = RecoveryNotObserved
		rec.RecoveryObserved = false
	}

	tAlign := 0.0
	if vicDeprived && rec.SourcePrecedesAffected {
		if rec.RecoveryStatus == RecoveryObserved {
			tAlign = 1.0
		} else {
			tAlign = 0.75
		}
	} else if vicDeprived && !vicStartedBeforeSource {
		tAlign = 0.5
	}

	pProx := 0.25
	if sharedNode {
		pProx = 1.0
	}

	rawScore := (0.35*srcDemandScore + 0.35*vicDeprScore + 0.20*tAlign + 0.10*pProx) * completeness
	if rawScore > 1.0 {
		rawScore = 1.0
	} else if rawScore < 0.0 {
		rawScore = 0.0
	}
	rec.HeuristicImpactIndex = math.Round(rawScore*1000) / 1000
	rec.ScoreBreakdown = map[string]float64{
		"s_source_demand":   math.Round(srcDemandScore*1000) / 1000,
		"s_affected_depriv": math.Round(vicDeprScore*1000) / 1000,
		"t_alignment":       tAlign,
		"p_proximity":       pProx,
		"completeness":      math.Round(completeness*1000) / 1000,
	}

	// G3-001: Source hypothesis classification
	switch {
	case !srcDemandExpanded && srcDeprived:
		rec.SourceHypothesis = "pressure_only_victim"
	case !srcDemandExpanded:
		rec.SourceHypothesis = "no_demand_expansion"
	case srcDemandExpanded && vicDemandExpanded:
		rec.SourceHypothesis = "ambiguous_bidirectional"
	default:
		rec.SourceHypothesis = "demand_expander"
	}

	// Same-tenant handling
	if srcRef.Tenant == vicRef.Tenant {
		if srcDemandExpanded || tr.Kind == "security_alert" {
			rec.Classification = ClassSameTenantActivity
			rec.Confidence = qualitativeConfidence(completeness, srcDemandScore >= 0.5 && winState == WindowFinalized)
			rec.EvidenceSummary = fmt.Sprintf("Same-tenant activity within %s (%s -> %s, source_demand=%.2f, sibling_deprivation=%.2f).",
				srcRef.Tenant, srcRef.PodName, vicRef.PodName, srcDemandScore, vicDeprScore)
			rec.AlternativeExplanations = []string{"Intra-tenant workload concurrency; excluded from cross-tenant impact."}
		} else {
			rec.Classification = ClassUnrelatedOrIndependent
			rec.Confidence = ConfidenceLow
			rec.EvidenceSummary = fmt.Sprintf("Same-tenant observation without resource demand expansion in %s.", srcRef.Tenant)
			rec.AlternativeExplanations = []string{"Normal baseline fluctuation."}
		}
		return rec
	}

	// G3-001: Pressure/throttling/CPU-drop alone on source CANNOT establish contention responsibility
	if !srcDemandExpanded {
		rec.Classification = ClassUnrelatedOrIndependent
		rec.Confidence = qualitativeConfidence(completeness, winState == WindowFinalized)
		if srcDeprived {
			rec.EvidenceSummary = fmt.Sprintf("Source candidate (%s) exhibited resource pressure/deprivation WITHOUT demand expansion (hypothesis=%s); cannot attribute contention responsibility.",
				srcRef.PodName, rec.SourceHypothesis)
			rec.AlternativeExplanations = []string{"Candidate is itself experiencing CPU pressure/throttling rather than generating harmful resource demand."}
		} else {
			rec.EvidenceSummary = fmt.Sprintf("Source trigger (%s, %s) produced no significant resource demand expansion (s_src_demand=%.2f).",
				srcRef.PodName, tr.Kind, srcDemandScore)
			rec.AlternativeExplanations = []string{"Benign or low-resource execution event unrelated to neighbor metrics."}
		}
		return rec
	}

	if vicStartedBeforeSource || !vicDeprived {
		rec.Classification = ClassUnrelatedOrIndependent
		rec.Confidence = qualitativeConfidence(completeness, winState == WindowFinalized)
		if vicStartedBeforeSource {
			rec.EvidenceSummary = fmt.Sprintf("Affected workload (%s) degraded at %s BEFORE source trigger %s.",
				vicRef.PodName, vicOnset.Format(time.RFC3339), t0.Format(time.RFC3339))
			rec.AlternativeExplanations = []string{"Pre-existing workload fluctuation on affected tenant independent of source trigger."}
		} else {
			rec.EvidenceSummary = fmt.Sprintf("Source (%s) expanded demand (s_src_demand=%.2f) while neighbor (%s) showed no measurable deprivation (s_vic_depriv=%.2f).",
				srcRef.PodName, srcDemandScore, vicRef.PodName, vicDeprScore)
			rec.AlternativeExplanations = []string{"Effective cgroup quota isolation prevented measurable degradation on neighbor."}
		}
		return rec
	}

	// Cross-tenant & source expanded demand & neighbor experienced deprivation:
	if sharedNode && rec.HeuristicImpactIndex >= e.cfg.ScoreThreshold && completeness >= 0.6 {
		rec.Classification = ClassPotentialResourceContention
		rec.Confidence = qualitativeConfidence(completeness, len(rec.SharedAxes) > 0 && rec.SourcePrecedesAffected && winState == WindowFinalized)
		rec.TargetAttributionEligible = (rec.SourceHypothesis == "demand_expander" && winState == WindowFinalized && rec.SourcePrecedesAffected)
		rec.EvidenceSummary = fmt.Sprintf("Potential same-node contention (%s -> %s, node=%s, axes=%v, index=%.3f, window=%s).",
			srcRef.Tenant, vicRef.Tenant, srcRef.NodeName, rec.SharedAxes, rec.HeuristicImpactIndex, winState)
		rec.AlternativeExplanations = []string{
			"Coincidental traffic burst or cron activity inside affected workload.",
			"Shared host WSL2 background I/O or host CPU scheduling unrelated to tenant container.",
		}
		return rec
	}

	rec.Classification = ClassCrossTenantTemporalAssociation
	rec.Confidence = ConfidenceLow
	if !sharedNode {
		rec.EvidenceSummary = fmt.Sprintf("Cross-node temporal association (%s@%s vs %s@%s, index=%.3f); separated logical Kubernetes nodes.",
			srcRef.PodName, srcRef.NodeName, vicRef.PodName, vicRef.NodeName, rec.HeuristicImpactIndex)
		rec.AlternativeExplanations = []string{
			"Workloads run on separate logical Kubernetes nodes (independent pod cgroups).",
			"Any simultaneous shift reflects either coincidental client load or shared underlying WSL2 host/block layer (8:48).",
		}
	} else {
		rec.EvidenceSummary = fmt.Sprintf("Weak same-node temporal association (%s -> %s, index=%.3f < threshold=%.2f).",
			srcRef.PodName, vicRef.PodName, rec.HeuristicImpactIndex, e.cfg.ScoreThreshold)
		rec.AlternativeExplanations = []string{"Moderate sub-threshold resource variation or coincidental timing."}
	}
	return rec
}

func (e *Engine) persistAndRecord(rec CorrelationRecord) bool {
	// Include trigger kind/sec bucket + container pair to deduplicate repeated triggers cleanly
	bucket := rec.TriggerTimestamp.UTC().Truncate(2 * time.Second).Unix()
	key := fmt.Sprintf("%s|%s|%s|%d", e.cfg.RunID, rec.Source.ContainerID, rec.Affected.ContainerID, bucket)

	e.mu.Lock()
	if e.emittedKeys[key] {
		e.mu.Unlock()
		return false
	}
	e.emittedKeys[key] = true
	e.seq++
	rec.Sequence = e.seq
	rec.CorrelationID = fmt.Sprintf("%s-corr-%06d-%s-%s",
		e.cfg.RunID, rec.Sequence, shortCID(rec.Source.ContainerID), shortCID(rec.Affected.ContainerID))
	e.mu.Unlock()

	if e.sink != nil {
		if err := e.sink.WriteCorrelation(&rec); err != nil {
			e.mu.Lock()
			e.accounting.PersistenceFailures++
			if errors.Is(err, ErrSplitWriteInvalidated) {
				e.accounting.SplitWriteInvalidated = true
				e.runInvalidated = true
				e.invalReason = err.Error()
			}
			if strings.Contains(strings.ToLower(err.Error()), "duplicate") || strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
				e.accounting.DuplicateCollisions++
			}
			e.mu.Unlock()
			log.Printf("[correlation] persistence error: %v", err)
			return false
		}
	}

	e.mu.Lock()
	e.accounting.CorrelationsEmitted++
	if len(e.recent) >= 256 {
		copy(e.recent, e.recent[1:])
		e.recent[len(e.recent)-1] = rec
	} else {
		e.recent = append(e.recent, rec)
	}
	obs := e.onCorrelation
	e.mu.Unlock()
	if obs != nil {
		obs(rec)
	}
	return true
}

// RecentCorrelations returns a bounded slice of latest correlations.
func (e *Engine) RecentCorrelations() []CorrelationRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]CorrelationRecord, len(e.recent))
	copy(out, e.recent)
	return out
}

// SnapshotAccounting returns thread-safe Gate G3 engine counters and timings.
func (e *Engine) SnapshotAccounting() EngineAccounting {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.accounting
}

// Helper logic

func isEvaluatedTenant(t string) bool {
	if t == "" || strings.EqualFold(t, "UNMAPPED") || strings.HasPrefix(t, "cluster-") {
		return false
	}
	return true
}

// isTrustedTenantProvenance enforces administrator-controlled tenant provenance (G3-004).
func isTrustedTenantProvenance(ref WorkloadRef) bool {
	if !isEvaluatedTenant(ref.Tenant) {
		return false
	}
	if ref.TenantSource == "" || strings.EqualFold(ref.TenantSource, "untrusted") || strings.EqualFold(ref.TenantSource, "pod_label_untrusted") {
		return false
	}
	if strings.EqualFold(ref.AttributionConfidence, "low") {
		return false
	}
	return true
}

func shortCID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

func pickReferenceSample(samples []resource.ResourceSample, t0, tEnd time.Time) (resource.ResourceSample, bool) {
	var best resource.ResourceSample
	var found bool
	bestDist := 1e18
	for _, s := range samples {
		if s.Timestamp.Before(t0.Add(-2*time.Second)) || s.Timestamp.After(tEnd) {
			continue
		}
		d := math.Abs(s.Timestamp.Sub(t0).Seconds())
		if !found || d < bestDist {
			best = s
			bestDist = d
			found = true
		}
	}
	return best, found
}

func hasSamplesInWindow(samples []resource.ResourceSample, start, end time.Time) bool {
	for _, s := range samples {
		if !s.Timestamp.Before(start) && !s.Timestamp.After(end) {
			return true
		}
	}
	return false
}

func countValidRateDomains(devs []MetricDeviation) int {
	cnt := 0
	for _, d := range devs {
		if d.Valid && d.Domain != resource.DomainMemory {
			cnt++
		}
	}
	return cnt
}

// summarizeDemandExpansion measures ONLY active resource consumption/demand growth (G3-001).
// CPU pressure, throttling, or reduced CPU cores NEVER count as demand expansion.
func summarizeDemandExpansion(devs []MetricDeviation, cfg Config) (score float64, expanded bool, axes []string) {
	var maxNorm float64
	for _, d := range devs {
		if !d.Valid {
			continue
		}
		switch d.MetricName {
		case "cpu_cores":
			if (d.ZScore >= cfg.ZScoreThreshold || d.AbsoluteDelta >= 0.05) && d.ObservedMean >= 0.05 && d.AbsoluteDelta > 0 {
				expanded = true
				axes = append(axes, "cpu")
				maxNorm = math.Max(maxNorm, math.Min(1.0, math.Max(0, d.ZScore)/6.0))
			}
		case "io_write_bps":
			if d.ObservedMean >= 512*1024 && (d.RatioToBaseline >= cfg.IORatioThreshold || d.ZScore >= cfg.ZScoreThreshold) && d.AbsoluteDelta > 0 {
				expanded = true
				axes = append(axes, "io", "io_write")
				maxNorm = math.Max(maxNorm, math.Min(1.0, d.RatioToBaseline/10.0))
			}
		case "memory_current":
			if d.AbsoluteDelta >= 8*1024*1024 && d.ZScore >= cfg.ZScoreThreshold {
				expanded = true
				axes = append(axes, "memory")
				maxNorm = math.Max(maxNorm, math.Min(1.0, d.AbsoluteDelta/(64*1024*1024)))
			}
		}
	}
	return maxNorm, expanded, sortStrings(axes)
}

// summarizeDeprivation measures starvation, throttling, and PSI pressure degradation (G3-001).
func summarizeDeprivation(devs []MetricDeviation, cfg Config) (score float64, deprived bool, axes []string) {
	var maxNorm float64
	for _, d := range devs {
		if !d.Valid {
			continue
		}
		switch d.MetricName {
		case "cpu_cores":
			if d.ZScore <= -cfg.ZScoreThreshold && d.AbsoluteDelta <= -0.015 {
				deprived = true
				axes = append(axes, "cpu")
				maxNorm = math.Max(maxNorm, math.Min(1.0, math.Abs(d.ZScore)/6.0))
			}
		case "cpu_throttled":
			if d.AbsoluteDelta >= 1.0 && (d.ObservedMean >= d.BaselineMean+1.0 || d.ZScore >= cfg.ZScoreThreshold) {
				deprived = true
				axes = append(axes, "cpu", "cpu_throttle")
				maxNorm = math.Max(maxNorm, math.Min(1.0, d.AbsoluteDelta/10.0))
			}
		case "cpu_psi_some":
			if d.AbsoluteDelta >= cfg.PSIThresholdPct || (d.ObservedMean >= 2.0 && d.AbsoluteDelta >= 1.5) {
				deprived = true
				axes = append(axes, "cpu", "cpu_psi")
				maxNorm = math.Max(maxNorm, math.Min(1.0, d.AbsoluteDelta/25.0))
			}
		case "io_psi_some":
			if d.AbsoluteDelta >= 0.15 {
				deprived = true
				axes = append(axes, "io", "io_psi")
				maxNorm = math.Max(maxNorm, math.Min(1.0, d.AbsoluteDelta/5.0))
			}
		case "memory_psi_some":
			if d.AbsoluteDelta >= cfg.PSIThresholdPct {
				deprived = true
				axes = append(axes, "memory", "memory_psi")
				maxNorm = math.Max(maxNorm, math.Min(1.0, d.AbsoluteDelta/25.0))
			}
		}
	}
	return maxNorm, deprived, sortStrings(axes)
}

func intersectAxes(a, b []string) []string {
	set := make(map[string]bool, len(a))
	for _, x := range a {
		set[x] = true
	}
	var out []string
	for _, y := range b {
		if set[y] {
			out = append(out, y)
		}
	}
	return sortStrings(out)
}

func findFirstAnomalyTime(samples []resource.ResourceSample, ref WorkloadRef, start, end time.Time, devs []MetricDeviation, cfg Config) time.Time {
	baseByMetric := make(map[string]MetricDeviation, len(devs))
	for _, d := range devs {
		if d.Valid {
			baseByMetric[d.MetricName] = d
		}
	}
	// Use early pre-window median/lower-half mean to prevent pre-t0 ramps from masking themselves
	earlyEnd := start.Add(cfg.PreEventWindow / 2)
	earlyVal := func(metric string, def float64, dom resource.MetricDomain, reqInt bool, ext func(*resource.ResourceSample) float64) float64 {
		var vs []float64
		for i := range samples {
			s := &samples[i]
			if s.Timestamp.Before(start) || !s.Timestamp.Before(earlyEnd) {
				continue
			}
			if resource.ValidateEligibility(s, dom, resource.EligibilityPolicy{RequireValidInterval: reqInt, ExpectedContainerID: ref.ContainerID, ExpectedGeneration: ref.Generation}).Eligible {
				vs = append(vs, ext(s))
			}
		}
		if len(vs) == 0 {
			return def
		}
		sort.Float64s(vs)
		return vs[len(vs)/2]
	}

	cpuBase := earlyVal("cpu_cores", baseByMetric["cpu_cores"].BaselineMean, resource.DomainCPU, true, func(s *resource.ResourceSample) float64 { return s.CPU.CoresConsumed })
	ioBase := earlyVal("io_write_bps", baseByMetric["io_write_bps"].BaselineMean, resource.DomainIO, true, func(s *resource.ResourceSample) float64 { return s.IO.WriteBytesPerSec })
	cPsiBase := earlyVal("cpu_psi_some", baseByMetric["cpu_psi_some"].BaselineMean, resource.DomainCPUPSI, true, func(s *resource.ResourceSample) float64 { return s.CPUPressure.Some.IntervalPressurePct })
	iPsiBase := earlyVal("io_psi_some", baseByMetric["io_psi_some"].BaselineMean, resource.DomainIOPSI, true, func(s *resource.ResourceSample) float64 { return s.IOPressure.Some.IntervalPressurePct })

	for i := range samples {
		s := &samples[i]
		if s.Timestamp.Before(start) || s.Timestamp.After(end) {
			continue
		}
		if d, ok := baseByMetric["cpu_cores"]; ok && resource.ValidateEligibility(s, resource.DomainCPU, resource.EligibilityPolicy{RequireValidInterval: true, ExpectedContainerID: ref.ContainerID, ExpectedGeneration: ref.Generation}).Eligible {
			if s.CPU.CoresConsumed >= math.Min(d.BaselineMean, cpuBase)+math.Max(0.04, 2.5*math.Max(d.BaselineStdDev, 0.01)) {
				return s.Timestamp
			}
		}
		if d, ok := baseByMetric["io_write_bps"]; ok && resource.ValidateEligibility(s, resource.DomainIO, resource.EligibilityPolicy{RequireValidInterval: true, ExpectedContainerID: ref.ContainerID, ExpectedGeneration: ref.Generation}).Eligible {
			b := math.Min(d.BaselineMean, ioBase)
			if s.IO.WriteBytesPerSec >= math.Max(1024*1024, b*cfg.IORatioThreshold) {
				return s.Timestamp
			}
		}
		if d, ok := baseByMetric["cpu_psi_some"]; ok && resource.ValidateEligibility(s, resource.DomainCPUPSI, resource.EligibilityPolicy{RequireValidInterval: true, ExpectedContainerID: ref.ContainerID, ExpectedGeneration: ref.Generation}).Eligible {
			if s.CPUPressure.Some.IntervalPressurePct >= math.Min(d.BaselineMean, cPsiBase)+math.Max(3.0, cfg.PSIThresholdPct*0.6) {
				return s.Timestamp
			}
		}
		if d, ok := baseByMetric["io_psi_some"]; ok && resource.ValidateEligibility(s, resource.DomainIOPSI, resource.EligibilityPolicy{RequireValidInterval: true, ExpectedContainerID: ref.ContainerID, ExpectedGeneration: ref.Generation}).Eligible {
			if s.IOPressure.Some.IntervalPressurePct >= math.Min(d.BaselineMean, iPsiBase)+math.Max(1.0, 2.5*math.Max(d.BaselineStdDev, 0.25)) {
				return s.Timestamp
			}
		}
	}
	return time.Time{}
}

func checkRecovery(devs []MetricDeviation) bool {
	for _, d := range devs {
		if !d.Valid || d.PostRecoveryMean == nil {
			continue
		}
		if d.ObservedMean > d.BaselineMean && *d.PostRecoveryMean < d.BaselineMean+0.5*(d.ObservedMean-d.BaselineMean) {
			return true
		}
	}
	return false
}

func qualitativeConfidence(completeness float64, strong bool) ConfidenceLevel {
	if completeness >= 0.8 && strong {
		return ConfidenceHigh
	}
	if completeness >= 0.6 {
		return ConfidenceMedium
	}
	return ConfidenceLow
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
