package resource

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cg-smoke-test/internal/container"
)

const (
	MinSamplingInterval = 200 * time.Millisecond
	MaxSamplingInterval = 60 * time.Second
)

// TargetProvider supplies verified, fresh canonical containers (one entry per active runtime container).
type TargetProvider interface {
	CanonicalContainers() []container.ContainerInfo
}

// SampleSink persists collected ResourceSamples independently of the eBPF event pipeline.
type SampleSink interface {
	WriteResourceSample(sample *ResourceSample) error
}

// SamplerConfig configures bounded cgroup v2 resource & PSI collection.
type SamplerConfig struct {
	Enabled      bool
	RunID        string
	ClusterName  string
	CgroupRoot   string
	Interval     time.Duration
	MaxHistory   int           // bounded in-memory ring of recent samples for live queries
	MaxTrackedID int           // bounded prev-state cache to prevent unbounded memory growth
	MaxSamples   uint64        // 0 = unlimited; when >0, halts sampling safely once cap reached without deleting history
	MaxDuration  time.Duration // 0 = unlimited; caps run duration safely
}

// DefaultSamplerConfig returns safe Gate G2 defaults (1s interval, bounded buffers).
func DefaultSamplerConfig() SamplerConfig {
	return SamplerConfig{
		Enabled:      true,
		CgroupRoot:   "/sys/fs/cgroup",
		Interval:     1 * time.Second,
		MaxHistory:   500,
		MaxTrackedID: 4096,
		MaxSamples:   0,
		MaxDuration:  0,
	}
}

type priorContainerState struct {
	Timestamp   time.Time
	ContainerID string
	CgroupID    uint64
	Generation  int

	// Independent per-domain validity & timestamps (G2-001)
	CPUValid      bool
	CPUTimestamp  time.Time
	UsageUSec     uint64
	NrPeriods     uint64
	NrThrottled   uint64
	ThrottledUSec uint64

	MemEvValid     bool
	MemEvTimestamp time.Time
	MemEventsHigh  uint64
	MemEventsMax   uint64
	MemEventsOOM   uint64
	MemEventsKill  uint64

	IOValid     bool
	IOTimestamp time.Time
	IODevices   map[string]IODeviceStat
	IOEverSeen  map[string]bool

	CPUPsiSomeValid bool
	CPUPsiFullValid bool
	CPUPsiTimestamp time.Time
	CPUPsiSome      uint64
	CPUPsiFull      uint64

	MemPsiSomeValid bool
	MemPsiFullValid bool
	MemPsiTimestamp time.Time
	MemPsiSome      uint64
	MemPsiFull      uint64

	IOPsiSomeValid bool
	IOPsiFullValid bool
	IOPsiTimestamp time.Time
	IOPsiSome      uint64
	IOPsiFull      uint64
}

// Sampler periodically reads read-only cgroup v2 CPU, Memory, IO, and PSI metrics
// for each verified canonical container cgroup without touching or slowing the eBPF event loop.
type Sampler struct {
	cfg     SamplerConfig
	targets TargetProvider
	sink    SampleSink
	nowFn   func() time.Time
	seq     atomic.Uint64

	mu         sync.Mutex
	startedAt  time.Time
	prior      map[string]*priorContainerState
	recent     []ResourceSample
	accounting SamplerAccounting
	totalDurUS int64
	onSample   func(ResourceSample)
}

// SetSampleObserver registers an optional non-blocking listener invoked after a sample is persisted.
func (s *Sampler) SetSampleObserver(fn func(ResourceSample)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onSample = fn
}

// NewSampler creates a cgroup v2 resource & PSI sampler, clamping/enforcing interval bounds cleanly.
func NewSampler(cfg SamplerConfig, targets TargetProvider, sink SampleSink) *Sampler {
	def := DefaultSamplerConfig()
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = def.CgroupRoot
	}
	if cfg.Interval <= 0 {
		cfg.Interval = def.Interval
	} else if cfg.Interval < MinSamplingInterval {
		cfg.Interval = MinSamplingInterval
	} else if cfg.Interval > MaxSamplingInterval {
		cfg.Interval = MaxSamplingInterval
	}
	if cfg.MaxHistory <= 0 {
		cfg.MaxHistory = def.MaxHistory
	}
	if cfg.MaxTrackedID <= 0 {
		cfg.MaxTrackedID = def.MaxTrackedID
	}
	return &Sampler{
		cfg:     cfg,
		targets: targets,
		sink:    sink,
		nowFn:   time.Now,
		prior:   make(map[string]*priorContainerState),
		recent:  make([]ResourceSample, 0, cfg.MaxHistory),
	}
}

// Run launches periodic non-intrusive resource collection until ctx cancels or operational bounds are reached.
func (s *Sampler) Run(ctx context.Context) {
	if !s.cfg.Enabled {
		return
	}
	s.mu.Lock()
	if s.startedAt.IsZero() {
		s.startedAt = s.nowFn()
	}
	s.mu.Unlock()

	if s.boundsExceeded() {
		return
	}
	s.SampleOnce()

	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	for {
		if s.boundsExceeded() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.boundsExceeded() {
				return
			}
			s.SampleOnce()
		}
	}
}

func (s *Sampler) boundsExceeded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.MaxSamples > 0 && s.accounting.SamplesCollected >= s.cfg.MaxSamples {
		if !s.accounting.StoppedBySampleLimit {
			s.accounting.StoppedBySampleLimit = true
			log.Printf("[resource] Operational cap max_samples=%d reached; halting resource sampler without altering prior evidence", s.cfg.MaxSamples)
		}
		return true
	}
	if s.cfg.MaxDuration > 0 && !s.startedAt.IsZero() && s.nowFn().Sub(s.startedAt) >= s.cfg.MaxDuration {
		if !s.accounting.StoppedBySampleLimit {
			s.accounting.StoppedBySampleLimit = true
			log.Printf("[resource] Operational cap max_duration=%s reached; halting resource sampler cleanly", s.cfg.MaxDuration)
		}
		return true
	}
	return false
}

// SnapshotAccounting returns current sampler telemetry counters safely.
func (s *Sampler) SnapshotAccounting() SamplerAccounting {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accounting
}

// MarkShutdownTimedOut explicitly flags that the sampler did not finish draining within the
// shutdown timeout window so the run cannot be classified as complete/valid research evidence.
func (s *Sampler) MarkShutdownTimedOut(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounting.ShutdownTimedOut = true
	s.accounting.RunInvalidated = true
	if s.accounting.InvalidationReason == "" {
		s.accounting.InvalidationReason = reason
	} else {
		s.accounting.InvalidationReason += "; " + reason
	}
}

// RecentSamples returns bounded recent samples (latest last).
func (s *Sampler) RecentSamples() []ResourceSample {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ResourceSample, len(s.recent))
	copy(out, s.recent)
	return out
}

// SampleOnce collects one synchronized pass over all verified canonical containers.
func (s *Sampler) SampleOnce() []ResourceSample {
	if s.targets == nil || s.boundsExceeded() {
		return nil
	}
	tickStart := s.nowFn()
	containers := s.targets.CanonicalContainers()

	seenInodes := make(map[uint64]bool, len(containers))
	seenIDs := make(map[string]bool, len(containers))
	activeIDs := make(map[string]bool, len(containers))
	emitted := make([]ResourceSample, 0, len(containers))

	for _, info := range containers {
		if s.boundsExceeded() {
			break
		}
		if info.ID == "" || info.CgroupID == 0 || info.CgroupPath == "" {
			continue
		}
		if seenInodes[info.CgroupID] || seenIDs[info.ID] {
			continue
		}
		seenInodes[info.CgroupID] = true
		seenIDs[info.ID] = true
		activeIDs[info.ID] = true

		sampleStart := s.nowFn()
		sample, ok := s.collectContainer(info, sampleStart)
		if !ok {
			s.mu.Lock()
			s.accounting.SampleErrors++
			s.mu.Unlock()
			continue
		}
		sample.SampleDurationUSec = s.nowFn().Sub(sampleStart).Microseconds()

		if s.sink != nil {
			pStart := s.nowFn()
			err := s.sink.WriteResourceSample(&sample)
			pWait := s.nowFn().Sub(pStart).Microseconds()
			s.mu.Lock()
			s.accounting.LastPersistWaitUSec = pWait
			if pWait > s.accounting.MaxPersistWaitUSec {
				s.accounting.MaxPersistWaitUSec = pWait
			}
			if err != nil {
				if errors.Is(err, ErrSplitWriteInvalidated) {
					s.accounting.SplitWriteInvalidated = true
					s.accounting.RunInvalidated = true
					s.accounting.InvalidationReason = err.Error()
				}
				if strings.Contains(strings.ToLower(err.Error()), "duplicate") || strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
					s.accounting.DuplicateCollisions++
				}
				s.accounting.PersistenceFailures++
				s.mu.Unlock()
				log.Printf("[resource] persistence error for %s: %v", shortID(info.ID), err)
				if errors.Is(err, ErrSplitWriteInvalidated) {
					break
				}
				continue
			}
			s.mu.Unlock()
		}

		s.mu.Lock()
		s.accounting.SamplesCollected++
		s.totalDurUS += sample.SampleDurationUSec
		s.accounting.AvgSampleDurationUS = s.totalDurUS / int64(s.accounting.SamplesCollected)
		if len(s.recent) >= s.cfg.MaxHistory {
			copy(s.recent, s.recent[1:])
			s.recent[len(s.recent)-1] = sample
		} else {
			s.recent = append(s.recent, sample)
		}
		obsFn := s.onSample
		s.mu.Unlock()
		if obsFn != nil {
			obsFn(sample)
		}

		emitted = append(emitted, sample)
	}

	tickDurUS := s.nowFn().Sub(tickStart).Microseconds()
	s.mu.Lock()
	s.accounting.TicksExecuted++
	s.accounting.LastTickDurationUSec = tickDurUS
	for id := range s.prior {
		if !activeIDs[id] {
			delete(s.prior, id)
		}
	}
	if len(s.prior) > s.cfg.MaxTrackedID {
		for id := range s.prior {
			delete(s.prior, id)
			if len(s.prior) <= s.cfg.MaxTrackedID/2 {
				break
			}
		}
	}
	s.mu.Unlock()

	return emitted
}

func (s *Sampler) collectContainer(info container.ContainerInfo, ts time.Time) (ResourceSample, bool) {
	cgDir := filepath.Join(s.cfg.CgroupRoot, filepath.FromSlash(info.CgroupPath))
	stInfo, err := os.Stat(cgDir)
	if err != nil {
		return ResourceSample{}, false
	}
	st, ok := stInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Ino) != info.CgroupID {
		return ResourceSample{}, false
	}

	seqNum := s.seq.Add(1)
	sample := ResourceSample{
		SampleID:              fmt.Sprintf("%s-%06d-%s", s.cfg.RunID, seqNum, shortID(info.ID)),
		RunID:                 s.cfg.RunID,
		Sequence:              seqNum,
		Timestamp:             ts.UTC(),
		ClusterName:           s.cfg.ClusterName,
		NodeName:              info.NodeName,
		Namespace:             info.Namespace,
		PodName:               info.PodName,
		PodUID:                info.PodUID,
		ContainerID:           info.ID,
		ContainerName:         info.Name,
		Runtime:               info.Runtime,
		CgroupID:              info.CgroupID,
		CgroupPath:            info.CgroupPath,
		Tenant:                info.Tenant,
		TenantSource:          info.TenantSource,
		AttributionConfidence: info.AttributionConfidence,
	}

	sample.CPU = readCPU(cgDir)
	sample.Memory = readMemory(cgDir)
	sample.IO = readIO(cgDir)
	sample.CPUPressure = readPSI(filepath.Join(cgDir, "cpu.pressure"))
	sample.MemoryPressure = readPSI(filepath.Join(cgDir, "memory.pressure"))
	sample.IOPressure = readPSI(filepath.Join(cgDir, "io.pressure"))

	s.applyDeltas(&sample, ts)
	return sample, true
}

func (s *Sampler) applyDeltas(sample *ResourceSample, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, exists := s.prior[sample.ContainerID]
	if !exists || prev.ContainerID != sample.ContainerID || prev.CgroupID != sample.CgroupID {
		gen := 1
		status := "baseline"
		note := "initial baseline sample"
		if exists {
			gen = prev.Generation + 1
			status = "reset"
			note = "container instance or cgroup inode changed; baseline reset"
			s.accounting.CounterResets++
		}
		sample.Generation = gen
		sample.IsDeltaValid = false
		sample.DeltaStatus = status
		sample.DeltaNote = note
		s.prior[sample.ContainerID] = newPriorState(sample, now, gen)
		return
	}

	dtGlobal := now.Sub(prev.Timestamp).Seconds()
	if dtGlobal <= 0 {
		sample.Generation = prev.Generation
		sample.IsDeltaValid = false
		sample.DeltaStatus = "baseline"
		sample.DeltaNote = "non-positive sampling interval"
		return
	}
	sample.IntervalSeconds = dtGlobal
	sample.Generation = prev.Generation

	var resetOccurred bool
	var recoveryOccurred bool

	// 1. CPU domain (independent validity)
	if sample.CPU.Status == StatusAvailable {
		dtCPU := now.Sub(prev.CPUTimestamp).Seconds()
		if !prev.CPUValid || dtCPU <= 0 {
			sample.CPU.HasValidDelta = false
			if prev.Timestamp.Before(now) && !prev.CPUValid {
				recoveryOccurred = true
				sample.CPU.DeltaNote = "recovery baseline after unavailable cpu.stat measurement"
			}
			prev.CPUValid = true
			prev.CPUTimestamp = now
			prev.UsageUSec = sample.CPU.UsageUSec
			prev.NrPeriods = sample.CPU.NrPeriods
			prev.NrThrottled = sample.CPU.NrThrottled
			prev.ThrottledUSec = sample.CPU.ThrottledUSec
		} else if sample.CPU.UsageUSec < prev.UsageUSec {
			resetOccurred = true
			sample.CPU.HasValidDelta = false
			sample.CPU.DeltaNote = "cpu.stat counter reset detected"
			prev.Generation++
			sample.Generation = prev.Generation
			s.accounting.CounterResets++
			prev.CPUValid = true
			prev.CPUTimestamp = now
			prev.UsageUSec = sample.CPU.UsageUSec
			prev.NrPeriods = sample.CPU.NrPeriods
			prev.NrThrottled = sample.CPU.NrThrottled
			prev.ThrottledUSec = sample.CPU.ThrottledUSec
		} else {
			dUsageUS := sample.CPU.UsageUSec - prev.UsageUSec
			cores := (float64(dUsageUS) / 1e6) / dtCPU
			sample.CPU.HasValidDelta = true
			sample.CPU.CoresConsumed = cores
			sample.CPU.PercentSingleCPU = cores * 100.0
			if !sample.CPU.UnlimitedQuota && sample.CPU.EffectiveCoresLimit > 0 {
				util := (cores / sample.CPU.EffectiveCoresLimit) * 100.0
				sample.CPU.QuotaUtilizationPct = &util
			}
			if sample.CPU.NrPeriods >= prev.NrPeriods {
				sample.CPU.DeltaNrPeriods = sample.CPU.NrPeriods - prev.NrPeriods
			}
			if sample.CPU.NrThrottled >= prev.NrThrottled {
				sample.CPU.DeltaNrThrottled = sample.CPU.NrThrottled - prev.NrThrottled
			}
			if sample.CPU.ThrottledUSec >= prev.ThrottledUSec {
				sample.CPU.DeltaThrottledUSec = sample.CPU.ThrottledUSec - prev.ThrottledUSec
			}
			if sample.CPU.DeltaNrPeriods > 0 {
				sample.CPU.ThrottledPeriodPct = (float64(sample.CPU.DeltaNrThrottled) / float64(sample.CPU.DeltaNrPeriods)) * 100.0
			}
			prev.CPUTimestamp = now
			prev.UsageUSec = sample.CPU.UsageUSec
			prev.NrPeriods = sample.CPU.NrPeriods
			prev.NrThrottled = sample.CPU.NrThrottled
			prev.ThrottledUSec = sample.CPU.ThrottledUSec
		}
	} else {
		// Unavailable/malformed CPU: invalidate CPU prior so recovery starts a fresh baseline cleanly (G2-001)
		prev.CPUValid = false
		sample.CPU.HasValidDelta = false
	}

	// 2. Memory events domain (independent validity)
	if sample.Memory.Events.Status == StatusAvailable {
		if !prev.MemEvValid {
			if prev.Timestamp.Before(now) {
				recoveryOccurred = true
			}
			prev.MemEvValid = true
			prev.MemEvTimestamp = now
			prev.MemEventsHigh = sample.Memory.Events.High
			prev.MemEventsMax = sample.Memory.Events.Max
			prev.MemEventsOOM = sample.Memory.Events.OOM
			prev.MemEventsKill = sample.Memory.Events.OOMKill
		} else if sample.Memory.Events.High < prev.MemEventsHigh || sample.Memory.Events.Max < prev.MemEventsMax ||
			sample.Memory.Events.OOM < prev.MemEventsOOM || sample.Memory.Events.OOMKill < prev.MemEventsKill {
			resetOccurred = true
			s.accounting.CounterResets++
			prev.MemEvTimestamp = now
			prev.MemEventsHigh = sample.Memory.Events.High
			prev.MemEventsMax = sample.Memory.Events.Max
			prev.MemEventsOOM = sample.Memory.Events.OOM
			prev.MemEventsKill = sample.Memory.Events.OOMKill
		} else {
			sample.Memory.Events.HasValidDelta = true
			sample.Memory.Events.DeltaHigh = sample.Memory.Events.High - prev.MemEventsHigh
			sample.Memory.Events.DeltaMax = sample.Memory.Events.Max - prev.MemEventsMax
			sample.Memory.Events.DeltaOOM = sample.Memory.Events.OOM - prev.MemEventsOOM
			sample.Memory.Events.DeltaOOMKill = sample.Memory.Events.OOMKill - prev.MemEventsKill
			prev.MemEvTimestamp = now
			prev.MemEventsHigh = sample.Memory.Events.High
			prev.MemEventsMax = sample.Memory.Events.Max
			prev.MemEventsOOM = sample.Memory.Events.OOM
			prev.MemEventsKill = sample.Memory.Events.OOMKill
		}
	} else {
		prev.MemEvValid = false
	}

	// 3. Block I/O domain (independent validity & per-device counter reset protection)
	if sample.IO.Status == StatusAvailable {
		dtIO := now.Sub(prev.IOTimestamp).Seconds()
		if !prev.IOValid || dtIO <= 0 {
			if prev.Timestamp.Before(now) && !prev.IOValid {
				recoveryOccurred = true
			}
			prev.IOValid = true
			prev.IOTimestamp = now
			prev.IODevices = make(map[string]IODeviceStat, len(sample.IO.Devices))
			if prev.IOEverSeen == nil {
				prev.IOEverSeen = make(map[string]bool)
			}
			for _, dev := range sample.IO.Devices {
				prev.IODevices[dev.Device] = dev
				prev.IOEverSeen[dev.Device] = true
			}
		} else {
			ioValid := true
			var totRBps, totWBps float64
			nextDevs := make(map[string]IODeviceStat, len(sample.IO.Devices))
			for i := range sample.IO.Devices {
				dev := &sample.IO.Devices[i]
				prevDev, hadPrev := prev.IODevices[dev.Device]
				if !hadPrev {
					if prev.IOEverSeen[dev.Device] {
						// Device previously disappeared and reappeared -> treat reappearance as new baseline, never fake zero delta
						dev.HasValidDelta = false
						ioValid = false
						recoveryOccurred = true
						nextDevs[dev.Device] = *dev
						continue
					}
					// First I/O materialization on an already-tracked container whose io.stat was legitimately empty
					prevDev = IODeviceStat{Device: dev.Device}
				}
				if dev.RBytes < prevDev.RBytes || dev.WBytes < prevDev.WBytes || dev.RIOs < prevDev.RIOs || dev.WIOS < prevDev.WIOS {
					dev.HasValidDelta = false
					ioValid = false
					resetOccurred = true
					s.accounting.CounterResets++
					sample.DeltaNote = appendNote(sample.DeltaNote, "io.stat counter reset on "+dev.Device)
					nextDevs[dev.Device] = *dev
					continue
				}
				dev.HasValidDelta = true
				dev.ReadBytesPerSec = float64(dev.RBytes-prevDev.RBytes) / dtIO
				dev.WriteBytesPerSec = float64(dev.WBytes-prevDev.WBytes) / dtIO
				dev.ReadIOsPerSec = float64(dev.RIOs-prevDev.RIOs) / dtIO
				dev.WriteIOsPerSec = float64(dev.WIOS-prevDev.WIOS) / dtIO
				totRBps += dev.ReadBytesPerSec
				totWBps += dev.WriteBytesPerSec
				nextDevs[dev.Device] = *dev
				prev.IOEverSeen[dev.Device] = true
			}
			sample.IO.HasValidDelta = ioValid
			sample.IO.ReadBytesPerSec = totRBps
			sample.IO.WriteBytesPerSec = totWBps
			prev.IOTimestamp = now
			prev.IODevices = nextDevs
		}
	} else {
		prev.IOValid = false
		sample.IO.HasValidDelta = false
	}

	// 4. PSI domains (CPU, Memory, I/O evaluated independently with invalidation on error/unavailable)
	applyDomainPSI(&sample.CPUPressure, &prev.CPUPsiSomeValid, &prev.CPUPsiFullValid, &prev.CPUPsiTimestamp, &prev.CPUPsiSome, &prev.CPUPsiFull, now, &resetOccurred, &recoveryOccurred, s)
	applyDomainPSI(&sample.MemoryPressure, &prev.MemPsiSomeValid, &prev.MemPsiFullValid, &prev.MemPsiTimestamp, &prev.MemPsiSome, &prev.MemPsiFull, now, &resetOccurred, &recoveryOccurred, s)
	applyDomainPSI(&sample.IOPressure, &prev.IOPsiSomeValid, &prev.IOPsiFullValid, &prev.IOPsiTimestamp, &prev.IOPsiSome, &prev.IOPsiFull, now, &resetOccurred, &recoveryOccurred, s)

	prev.Timestamp = now

	// Overall sample delta classification
	switch {
	case resetOccurred:
		sample.DeltaStatus = "reset"
		sample.IsDeltaValid = false
	case !sample.CPU.HasValidDelta && recoveryOccurred:
		sample.DeltaStatus = "recovered"
		sample.IsDeltaValid = false
	case sample.CPU.HasValidDelta && !recoveryOccurred && (!sample.IO.Status.isAvail() || sample.IO.HasValidDelta):
		sample.DeltaStatus = "valid"
		sample.IsDeltaValid = true
	case sample.CPU.HasValidDelta:
		sample.DeltaStatus = "partial"
		sample.IsDeltaValid = true
		sample.DeltaNote = appendNote(sample.DeltaNote, "one or more optional telemetry domains unavailable/re-baselined")
	default:
		sample.DeltaStatus = "baseline"
		sample.IsDeltaValid = false
	}
}

func (st AvailabilityStatus) isAvail() bool {
	return st == StatusAvailable
}

func applyDomainPSI(
	p *PSIMetrics,
	someValid, fullValid *bool,
	prevTS *time.Time,
	prevSome, prevFull *uint64,
	now time.Time,
	resetOccurred, recoveryOccurred *bool,
	s *Sampler,
) {
	if p.Status != StatusAvailable {
		*someValid = false
		*fullValid = false
		return
	}
	dt := now.Sub(*prevTS).Seconds()

	if p.Some != nil {
		if !*someValid || dt <= 0 {
			if !prevTS.IsZero() && prevTS.Before(now) && !*someValid {
				*recoveryOccurred = true
			}
			*someValid = true
			*prevSome = p.Some.TotalUSec
		} else if p.Some.TotalUSec < *prevSome {
			*resetOccurred = true
			s.accounting.CounterResets++
			*prevSome = p.Some.TotalUSec
		} else {
			p.Some.HasValidDelta = true
			p.Some.DeltaTotalUSec = p.Some.TotalUSec - *prevSome
			p.Some.IntervalPressurePct = (float64(p.Some.DeltaTotalUSec) / (dt * 1e6)) * 100.0
			*prevSome = p.Some.TotalUSec
		}
	} else {
		*someValid = false
	}

	if p.Full != nil {
		if !*fullValid || dt <= 0 {
			*fullValid = true
			*prevFull = p.Full.TotalUSec
		} else if p.Full.TotalUSec < *prevFull {
			*resetOccurred = true
			s.accounting.CounterResets++
			*prevFull = p.Full.TotalUSec
		} else {
			p.Full.HasValidDelta = true
			p.Full.DeltaTotalUSec = p.Full.TotalUSec - *prevFull
			p.Full.IntervalPressurePct = (float64(p.Full.DeltaTotalUSec) / (dt * 1e6)) * 100.0
			*prevFull = p.Full.TotalUSec
		}
	} else {
		*fullValid = false
	}

	*prevTS = now
}

func newPriorState(sample *ResourceSample, now time.Time, gen int) *priorContainerState {
	st := &priorContainerState{
		Timestamp:   now,
		ContainerID: sample.ContainerID,
		CgroupID:    sample.CgroupID,
		Generation:  gen,
		IODevices:   make(map[string]IODeviceStat),
		IOEverSeen:  make(map[string]bool),
	}
	if sample.CPU.Status == StatusAvailable {
		st.CPUValid = true
		st.CPUTimestamp = now
		st.UsageUSec = sample.CPU.UsageUSec
		st.NrPeriods = sample.CPU.NrPeriods
		st.NrThrottled = sample.CPU.NrThrottled
		st.ThrottledUSec = sample.CPU.ThrottledUSec
	}
	if sample.Memory.Events.Status == StatusAvailable {
		st.MemEvValid = true
		st.MemEvTimestamp = now
		st.MemEventsHigh = sample.Memory.Events.High
		st.MemEventsMax = sample.Memory.Events.Max
		st.MemEventsOOM = sample.Memory.Events.OOM
		st.MemEventsKill = sample.Memory.Events.OOMKill
	}
	if sample.IO.Status == StatusAvailable {
		st.IOValid = true
		st.IOTimestamp = now
		for _, d := range sample.IO.Devices {
			st.IODevices[d.Device] = d
			st.IOEverSeen[d.Device] = true
		}
	}
	if sample.CPUPressure.Status == StatusAvailable {
		st.CPUPsiTimestamp = now
		if sample.CPUPressure.Some != nil {
			st.CPUPsiSomeValid = true
			st.CPUPsiSome = sample.CPUPressure.Some.TotalUSec
		}
		if sample.CPUPressure.Full != nil {
			st.CPUPsiFullValid = true
			st.CPUPsiFull = sample.CPUPressure.Full.TotalUSec
		}
	}
	if sample.MemoryPressure.Status == StatusAvailable {
		st.MemPsiTimestamp = now
		if sample.MemoryPressure.Some != nil {
			st.MemPsiSomeValid = true
			st.MemPsiSome = sample.MemoryPressure.Some.TotalUSec
		}
		if sample.MemoryPressure.Full != nil {
			st.MemPsiFullValid = true
			st.MemPsiFull = sample.MemoryPressure.Full.TotalUSec
		}
	}
	if sample.IOPressure.Status == StatusAvailable {
		st.IOPsiTimestamp = now
		if sample.IOPressure.Some != nil {
			st.IOPsiSomeValid = true
			st.IOPsiSome = sample.IOPressure.Some.TotalUSec
		}
		if sample.IOPressure.Full != nil {
			st.IOPsiFullValid = true
			st.IOPsiFull = sample.IOPressure.Full.TotalUSec
		}
	}
	return st
}

func appendNote(base, extra string) string {
	if base == "" {
		return extra
	}
	return base + "; " + extra
}

func readCPU(cgDir string) CPUTelemetry {
	out := CPUTelemetry{Status: StatusUnavailable, MaxStatus: StatusUnavailable, WeightStatus: StatusUnavailable, QuotaUSec: -1, UnlimitedQuota: true}
	data, err := os.ReadFile(filepath.Join(cgDir, "cpu.stat"))
	if err != nil {
		out.Status, out.ErrorNote = classifyReadError(err)
	} else if u, us, sy, n, np, nt, th, pErr := ParseCPUStat(string(data)); pErr != nil {
		out.Status = StatusError
		out.ErrorNote = pErr.Error()
	} else {
		out.Status = StatusAvailable
		out.UsageUSec, out.UserUSec, out.SystemUSec, out.NiceUSec = u, us, sy, n
		out.NrPeriods, out.NrThrottled, out.ThrottledUSec = np, nt, th
	}

	if maxBytes, mErr := os.ReadFile(filepath.Join(cgDir, "cpu.max")); mErr != nil {
		out.MaxStatus, _ = classifyReadError(mErr)
	} else if q, p, unlim, pErr := ParseCPUMax(string(maxBytes)); pErr != nil {
		out.MaxStatus = StatusError
	} else {
		out.MaxStatus = StatusAvailable
		out.QuotaUSec, out.PeriodUSec, out.UnlimitedQuota = q, p, unlim
		if !unlim && p > 0 {
			out.EffectiveCoresLimit = float64(q) / float64(p)
		}
	}

	if wBytes, wErr := os.ReadFile(filepath.Join(cgDir, "cpu.weight")); wErr != nil {
		out.WeightStatus, _ = classifyReadError(wErr)
	} else if w, _, pErr := ParseSingleUint64OrMax(string(wBytes)); pErr != nil {
		out.WeightStatus = StatusError
	} else {
		out.WeightStatus = StatusAvailable
		out.Weight = w
	}
	return out
}

func readMemory(cgDir string) MemoryTelemetry {
	out := MemoryTelemetry{Status: StatusUnavailable, MaxStatus: StatusUnavailable, HighStatus: StatusUnavailable, StatStatus: StatusUnavailable, Events: MemoryEvents{Status: StatusUnavailable}}
	if data, err := os.ReadFile(filepath.Join(cgDir, "memory.current")); err != nil {
		out.Status, out.ErrorNote = classifyReadError(err)
	} else if cur, isMax, pErr := ParseSingleUint64OrMax(string(data)); pErr != nil || isMax {
		out.Status = StatusError
		if pErr != nil {
			out.ErrorNote = pErr.Error()
		} else {
			out.ErrorNote = "memory.current cannot be 'max'"
		}
	} else {
		out.Status = StatusAvailable
		out.CurrentBytes = cur
	}

	if data, err := os.ReadFile(filepath.Join(cgDir, "memory.max")); err != nil {
		out.MaxStatus, _ = classifyReadError(err)
	} else if val, isMax, pErr := ParseSingleUint64OrMax(string(data)); pErr != nil {
		out.MaxStatus = StatusError
	} else {
		out.MaxStatus = StatusAvailable
		out.MaxBytes, out.UnlimitedMax = val, isMax
		if out.Status == StatusAvailable && !isMax && val > 0 {
			util := (float64(out.CurrentBytes) / float64(val)) * 100.0
			out.LimitUtilizationPct = &util
		}
	}

	if data, err := os.ReadFile(filepath.Join(cgDir, "memory.high")); err != nil {
		out.HighStatus, _ = classifyReadError(err)
	} else if val, isMax, pErr := ParseSingleUint64OrMax(string(data)); pErr != nil {
		out.HighStatus = StatusError
	} else {
		out.HighStatus = StatusAvailable
		out.HighBytes, out.UnlimitedHigh = val, isMax
	}

	if data, err := os.ReadFile(filepath.Join(cgDir, "memory.stat")); err != nil {
		out.StatStatus, _ = classifyReadError(err)
	} else if kv, pErr := parseKVUint64LinesStrict(string(data)); pErr != nil {
		out.StatStatus = StatusError
	} else {
		out.StatStatus = StatusAvailable
		out.AnonBytes = kv["anon"]
		out.FileBytes = kv["file"]
		out.KernelBytes = kv["kernel"]
		out.SlabBytes = kv["slab"]
		out.PageTablesBytes = kv["pagetables"]
		out.ShmemBytes = kv["shmem"]
		out.SockBytes = kv["sock"]
	}

	if data, err := os.ReadFile(filepath.Join(cgDir, "memory.events")); err != nil {
		out.Events.Status, out.Events.ErrorNote = classifyReadError(err)
	} else if kv, pErr := parseKVUint64LinesStrict(string(data)); pErr != nil {
		out.Events.Status = StatusError
		out.Events.ErrorNote = pErr.Error()
	} else {
		out.Events.Status = StatusAvailable
		out.Events.Low = kv["low"]
		out.Events.High = kv["high"]
		out.Events.Max = kv["max"]
		out.Events.OOM = kv["oom"]
		out.Events.OOMKill = kv["oom_kill"]
		out.Events.OOMGroupKill = kv["oom_group_kill"]
	}
	return out
}

func readIO(cgDir string) IOTelemetry {
	out := IOTelemetry{Status: StatusUnavailable, MaxStatus: StatusUnavailable}
	if data, err := os.ReadFile(filepath.Join(cgDir, "io.stat")); err != nil {
		out.Status, out.ErrorNote = classifyReadError(err)
	} else if devs, pErr := ParseIOStat(string(data)); pErr != nil {
		out.Status, out.ErrorNote = StatusError, pErr.Error()
	} else {
		out.Status = StatusAvailable
		out.Devices = devs
		for _, d := range devs {
			out.TotalReadBytes += d.RBytes
			out.TotalWriteBytes += d.WBytes
			out.TotalRIOs += d.RIOs
			out.TotalWIOS += d.WIOS
		}
	}

	if data, err := os.ReadFile(filepath.Join(cgDir, "io.max")); err != nil {
		out.MaxStatus, _ = classifyReadError(err)
	} else if lims, pErr := ParseIOMax(string(data)); pErr != nil {
		out.MaxStatus = StatusError
	} else {
		out.MaxStatus = StatusAvailable
		out.Limits = lims
	}
	return out
}

func readPSI(path string) PSIMetrics {
	data, err := os.ReadFile(path)
	if err != nil {
		st, note := classifyReadError(err)
		return PSIMetrics{Status: st, ErrorNote: note}
	}
	parsed, pErr := ParsePSI(string(data))
	if pErr != nil {
		return PSIMetrics{Status: StatusError, ErrorNote: pErr.Error()}
	}
	return parsed
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
