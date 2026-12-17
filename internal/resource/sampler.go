package resource

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cg-smoke-test/internal/container"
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
	MaxHistory   int // bounded in-memory ring of recent samples for live queries
	MaxTrackedID int // bounded prev-state cache to prevent unbounded memory growth
}

// DefaultSamplerConfig returns safe Gate G2 defaults (1s interval, bounded buffers).
func DefaultSamplerConfig() SamplerConfig {
	return SamplerConfig{
		Enabled:      true,
		CgroupRoot:   "/sys/fs/cgroup",
		Interval:     1 * time.Second,
		MaxHistory:   500,
		MaxTrackedID: 4096,
	}
}

type priorContainerSample struct {
	Timestamp     time.Time
	ContainerID   string
	CgroupID      uint64
	UsageUSec     uint64
	NrPeriods     uint64
	NrThrottled   uint64
	ThrottledUSec uint64
	MemEventsHigh uint64
	MemEventsMax  uint64
	MemEventsOOM  uint64
	MemEventsKill uint64
	IOStatus      AvailabilityStatus
	IODevices     map[string]IODeviceStat
	CPUPsiSome    uint64
	CPUPsiFull    uint64
	MemPsiSome    uint64
	MemPsiFull    uint64
	IOPsiSome     uint64
	IOPsiFull     uint64
	Generation    int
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
	prior      map[string]priorContainerSample
	recent     []ResourceSample
	accounting SamplerAccounting
	totalDurUS int64
}

// NewSampler creates a cgroup v2 resource & PSI sampler.
func NewSampler(cfg SamplerConfig, targets TargetProvider, sink SampleSink) *Sampler {
	def := DefaultSamplerConfig()
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = def.CgroupRoot
	}
	if cfg.Interval <= 0 {
		cfg.Interval = def.Interval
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
		prior:   make(map[string]priorContainerSample),
		recent:  make([]ResourceSample, 0, cfg.MaxHistory),
	}
}

// Run launches periodic non-intrusive resource collection until ctx cancels.
func (s *Sampler) Run(ctx context.Context) {
	if !s.cfg.Enabled {
		return
	}
	s.SampleOnce()
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SampleOnce()
		}
	}
}

// SnapshotAccounting returns current sampler telemetry counters.
func (s *Sampler) SnapshotAccounting() SamplerAccounting {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accounting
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
	if s.targets == nil {
		return nil
	}
	tickStart := s.nowFn()
	containers := s.targets.CanonicalContainers()

	// Guarantee strict deduplication per tick across cgroup ID and container ID.
	seenInodes := make(map[uint64]bool, len(containers))
	seenIDs := make(map[string]bool, len(containers))
	activeIDs := make(map[string]bool, len(containers))
	emitted := make([]ResourceSample, 0, len(containers))

	for _, info := range containers {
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
			if err := s.sink.WriteResourceSample(&sample); err != nil {
				log.Printf("[resource] persistence error for %s: %v", shortID(info.ID), err)
				s.mu.Lock()
				s.accounting.PersistenceFailures++
				s.mu.Unlock()
			}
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
		s.mu.Unlock()

		emitted = append(emitted, sample)
	}

	tickDurUS := s.nowFn().Sub(tickStart).Microseconds()
	s.mu.Lock()
	s.accounting.TicksExecuted++
	s.accounting.LastTickDurationUSec = tickDurUS
	// Prune containers that disappeared or expired so baseline cache cannot leak memory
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
		// Stale or replaced cgroup directory between resolver sync and sample read: fail closed without misattribution.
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

	curPrior := priorContainerSample{
		Timestamp:     now,
		ContainerID:   sample.ContainerID,
		CgroupID:      sample.CgroupID,
		UsageUSec:     sample.CPU.UsageUSec,
		NrPeriods:     sample.CPU.NrPeriods,
		NrThrottled:   sample.CPU.NrThrottled,
		ThrottledUSec: sample.CPU.ThrottledUSec,
		MemEventsHigh: sample.Memory.Events.High,
		MemEventsMax:  sample.Memory.Events.Max,
		MemEventsOOM:  sample.Memory.Events.OOM,
		MemEventsKill: sample.Memory.Events.OOMKill,
		IOStatus:      sample.IO.Status,
		IODevices:     make(map[string]IODeviceStat, len(sample.IO.Devices)),
		Generation:    1,
	}
	for _, dev := range sample.IO.Devices {
		curPrior.IODevices[dev.Device] = dev
	}
	if sample.CPUPressure.Some != nil {
		curPrior.CPUPsiSome = sample.CPUPressure.Some.TotalUSec
	}
	if sample.CPUPressure.Full != nil {
		curPrior.CPUPsiFull = sample.CPUPressure.Full.TotalUSec
	}
	if sample.MemoryPressure.Some != nil {
		curPrior.MemPsiSome = sample.MemoryPressure.Some.TotalUSec
	}
	if sample.MemoryPressure.Full != nil {
		curPrior.MemPsiFull = sample.MemoryPressure.Full.TotalUSec
	}
	if sample.IOPressure.Some != nil {
		curPrior.IOPsiSome = sample.IOPressure.Some.TotalUSec
	}
	if sample.IOPressure.Full != nil {
		curPrior.IOPsiFull = sample.IOPressure.Full.TotalUSec
	}

	prev, exists := s.prior[sample.ContainerID]
	if !exists {
		sample.Generation = 1
		sample.IsDeltaValid = false
		sample.DeltaNote = "initial baseline sample"
		s.prior[sample.ContainerID] = curPrior
		return
	}

	if prev.ContainerID != sample.ContainerID || prev.CgroupID != sample.CgroupID {
		curPrior.Generation = prev.Generation + 1
		sample.Generation = curPrior.Generation
		sample.IsDeltaValid = false
		sample.DeltaNote = "container instance or cgroup inode changed; baseline reset"
		s.accounting.CounterResets++
		s.prior[sample.ContainerID] = curPrior
		return
	}

	dtSec := now.Sub(prev.Timestamp).Seconds()
	if dtSec <= 0 {
		sample.Generation = prev.Generation
		sample.IsDeltaValid = false
		sample.DeltaNote = "non-positive sampling interval"
		return
	}

	// Guard against cumulative CPU counter reset
	if sample.CPU.Status == StatusAvailable && sample.CPU.UsageUSec < prev.UsageUSec {
		curPrior.Generation = prev.Generation + 1
		sample.Generation = curPrior.Generation
		sample.IsDeltaValid = false
		sample.DeltaNote = "cumulative cpu.stat counter reset detected; skipped invalid negative delta"
		s.accounting.CounterResets++
		s.prior[sample.ContainerID] = curPrior
		return
	}

	curPrior.Generation = prev.Generation
	sample.Generation = prev.Generation
	sample.IntervalSeconds = dtSec
	sample.IsDeltaValid = true

	// CPU derived rates
	if sample.CPU.Status == StatusAvailable {
		dUsageUS := sample.CPU.UsageUSec - prev.UsageUSec
		cores := (float64(dUsageUS) / 1e6) / dtSec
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
	}

	// Memory event cumulative deltas
	if sample.Memory.Events.Status == StatusAvailable {
		if sample.Memory.Events.High >= prev.MemEventsHigh {
			sample.Memory.Events.DeltaHigh = sample.Memory.Events.High - prev.MemEventsHigh
		}
		if sample.Memory.Events.Max >= prev.MemEventsMax {
			sample.Memory.Events.DeltaMax = sample.Memory.Events.Max - prev.MemEventsMax
		}
		if sample.Memory.Events.OOM >= prev.MemEventsOOM {
			sample.Memory.Events.DeltaOOM = sample.Memory.Events.OOM - prev.MemEventsOOM
		}
		if sample.Memory.Events.OOMKill >= prev.MemEventsKill {
			sample.Memory.Events.DeltaOOMKill = sample.Memory.Events.OOMKill - prev.MemEventsKill
		}
	}

	// I/O per-device rates (guarding per-device counter reset individually)
	if sample.IO.Status == StatusAvailable {
		ioValid := true
		var totRBps, totWBps float64
		for i := range sample.IO.Devices {
			dev := &sample.IO.Devices[i]
			prevDev, ok := prev.IODevices[dev.Device]
			if !ok {
				// On Linux cgroup v2, io.stat omits a device until its first I/O operation.
				// If previous tick already observed valid io.stat for this same container instance, treat missing device as 0 prior baseline.
				if prev.IOStatus != StatusAvailable {
					continue
				}
				prevDev = IODeviceStat{Device: dev.Device}
			}
			if dev.RBytes < prevDev.RBytes || dev.WBytes < prevDev.WBytes || dev.RIOs < prevDev.RIOs || dev.WIOS < prevDev.WIOS {
				ioValid = false
				s.accounting.CounterResets++
				sample.DeltaNote = "io.stat device counter reset detected on " + dev.Device
				continue
			}
			dev.ReadBytesPerSec = float64(dev.RBytes-prevDev.RBytes) / dtSec
			dev.WriteBytesPerSec = float64(dev.WBytes-prevDev.WBytes) / dtSec
			dev.ReadIOsPerSec = float64(dev.RIOs-prevDev.RIOs) / dtSec
			dev.WriteIOsPerSec = float64(dev.WIOS-prevDev.WIOS) / dtSec
			totRBps += dev.ReadBytesPerSec
			totWBps += dev.WriteBytesPerSec
		}
		sample.IO.HasValidDelta = ioValid
		sample.IO.ReadBytesPerSec = totRBps
		sample.IO.WriteBytesPerSec = totWBps
	}

	// PSI total_usec deltas
	applyPSIDelta(&sample.CPUPressure, prev.CPUPsiSome, prev.CPUPsiFull, dtSec)
	applyPSIDelta(&sample.MemoryPressure, prev.MemPsiSome, prev.MemPsiFull, dtSec)
	applyPSIDelta(&sample.IOPressure, prev.IOPsiSome, prev.IOPsiFull, dtSec)

	s.prior[sample.ContainerID] = curPrior
}

func applyPSIDelta(p *PSIMetrics, prevSome, prevFull uint64, dtSec float64) {
	if p.Status != StatusAvailable || dtSec <= 0 {
		return
	}
	intervalUSec := dtSec * 1e6
	if p.Some != nil && p.Some.TotalUSec >= prevSome {
		p.Some.DeltaTotalUSec = p.Some.TotalUSec - prevSome
		p.Some.IntervalPressurePct = (float64(p.Some.DeltaTotalUSec) / intervalUSec) * 100.0
	}
	if p.Full != nil && p.Full.TotalUSec >= prevFull {
		p.Full.DeltaTotalUSec = p.Full.TotalUSec - prevFull
		p.Full.IntervalPressurePct = (float64(p.Full.DeltaTotalUSec) / intervalUSec) * 100.0
	}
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
	} else if cur, _, pErr := ParseSingleUint64OrMax(string(data)); pErr != nil {
		out.Status, out.ErrorNote = StatusError, pErr.Error()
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
	} else {
		out.StatStatus = StatusAvailable
		kv := parseKVUint64Lines(string(data))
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
	} else {
		out.Events.Status = StatusAvailable
		kv := parseKVUint64Lines(string(data))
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
