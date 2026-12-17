package resource

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"cg-smoke-test/internal/container"
)

type stubTargets struct {
	mu    sync.RWMutex
	items []container.ContainerInfo
}

func (s *stubTargets) CanonicalContainers() []container.ContainerInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]container.ContainerInfo(nil), s.items...)
}

type memSink struct {
	mu      sync.Mutex
	samples []ResourceSample
}

func (m *memSink) WriteResourceSample(s *ResourceSample) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.samples = append(m.samples, *s)
	return nil
}

func writeCGFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func inodeOf(t *testing.T, dir string) uint64 {
	t.Helper()
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(st.Sys().(*syscall.Stat_t).Ino)
}

func populateFakeContainerCgroup(t *testing.T, dir string, cpuUsage, memCur uint64, cpuMax, memMax, ioStat, psiCPU string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCGFile(t, dir, "cpu.stat", "usage_usec "+itoaU64(cpuUsage)+"\nuser_usec "+itoaU64(cpuUsage/2)+"\nsystem_usec "+itoaU64(cpuUsage/2)+"\nnr_periods 10\nnr_throttled 2\nthrottled_usec 5000\n")
	writeCGFile(t, dir, "cpu.max", cpuMax)
	writeCGFile(t, dir, "cpu.weight", "100\n")
	writeCGFile(t, dir, "memory.current", itoaU64(memCur)+"\n")
	writeCGFile(t, dir, "memory.max", memMax)
	writeCGFile(t, dir, "memory.high", "max\n")
	writeCGFile(t, dir, "memory.stat", "anon 1024\nfile 2048\nkernel 512\n")
	writeCGFile(t, dir, "memory.events", "low 0\nhigh 1\nmax 0\noom 0\noom_kill 0\n")
	writeCGFile(t, dir, "io.stat", ioStat)
	writeCGFile(t, dir, "io.max", "")
	if psiCPU != "" {
		writeCGFile(t, dir, "cpu.pressure", psiCPU)
	}
	writeCGFile(t, dir, "memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	writeCGFile(t, dir, "io.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
}

func itoaU64(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [24]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestSamplerRatesQuotaUnlimitedCounterResetMissingPSIAndDeduplication(t *testing.T) {
	cgRoot := t.TempDir()
	cgRelLim := "/kubepods.slice/pod1/cri-containerd-cidlim.scope"
	cgRelUnlim := "/system.slice/docker-unlim.scope"
	dirLim := filepath.Join(cgRoot, filepath.FromSlash(cgRelLim))
	dirUnlim := filepath.Join(cgRoot, filepath.FromSlash(cgRelUnlim))

	// Limited container: 0.5 cores quota (50000/100000), 100MiB mem limit, PSI present
	populateFakeContainerCgroup(t, dirLim, 1_000_000, 50*1024*1024, "50000 100000\n", "104857600\n",
		"8:48 rbytes=1000 wbytes=2000 rios=1 wios=2 dbytes=0 dios=0\n",
		"some avg10=1.00 avg60=0.50 avg300=0.10 total=100000\nfull avg10=0.50 avg60=0.10 avg300=0.00 total=50000\n",
	)
	// Unlimited container: max quota, max memory, cpu.pressure missing (unsupported), empty io.stat initially
	populateFakeContainerCgroup(t, dirUnlim, 2_000_000, 10*1024*1024, "max 100000\n", "max\n",
		"\n",
		"",
	)

	inoLim := inodeOf(t, dirLim)
	inoUnlim := inodeOf(t, dirUnlim)

	// Intentionally include a duplicate canonical entry in TargetProvider to verify sampler deduplicates per tick
	targets := &stubTargets{
		items: []container.ContainerInfo{
			{ID: "cidlim", Name: "ns/pod1/app", Runtime: "containerd", NodeName: "w1", Namespace: "ns", PodName: "pod1", PodUID: "uid1", Tenant: "t-alpha", CgroupID: inoLim, CgroupPath: cgRelLim},
			{ID: "cidlim", Name: "ns/pod1/app", Runtime: "containerd", NodeName: "w1", Namespace: "ns", PodName: "pod1", PodUID: "uid1", Tenant: "t-alpha", CgroupID: inoLim, CgroupPath: cgRelLim},
			{ID: "cidunlim", Name: "docker-unlim", Runtime: "docker", CgroupID: inoUnlim, CgroupPath: cgRelUnlim},
		},
	}

	sink := &memSink{}
	clock := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	var clockMu sync.Mutex
	s := NewSampler(SamplerConfig{Enabled: true, RunID: "g2_test_01", ClusterName: "cg-g1", CgroupRoot: cgRoot, Interval: time.Second, MaxHistory: 3}, targets, sink)
	s.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}

	// Tick 1: baseline samples (no rates yet; 2 deduplicated containers)
	s1 := s.SampleOnce()
	if len(s1) != 2 {
		t.Fatalf("expected 2 deduplicated samples, got %d", len(s1))
	}
	if s1[0].IsDeltaValid || s1[1].IsDeltaValid {
		t.Fatalf("initial baseline tick must have IsDeltaValid=false")
	}

	// Advance clock by 2.0s and bump cidlim by 500,000 usec (= 0.25 cores = 50% of 0.50 core quota!)
	clockMu.Lock()
	clock = clock.Add(2 * time.Second)
	clockMu.Unlock()
	populateFakeContainerCgroup(t, dirLim, 1_500_000, 52*1024*1024, "50000 100000\n", "104857600\n",
		"8:48 rbytes=11000 wbytes=6000 rios=11 wios=6 dbytes=0 dios=0\n",
		"some avg10=2.00 avg60=1.00 avg300=0.20 total=300000\nfull avg10=1.00 avg60=0.20 avg300=0.05 total=150000\n",
	)
	populateFakeContainerCgroup(t, dirUnlim, 2_500_000, 10*1024*1024, "max 100000\n", "max\n",
		"8:48 rbytes=0 wbytes=4096 rios=0 wios=2 dbytes=0 dios=0\n",
		"",
	)

	s2 := s.SampleOnce()
	if len(s2) != 2 || !s2[0].IsDeltaValid {
		t.Fatalf("expected valid delta on tick 2, got %+v", s2)
	}
	lim := s2[0]
	if lim.CPU.CoresConsumed < 0.249 || lim.CPU.CoresConsumed > 0.251 {
		t.Fatalf("expected 0.25 cores consumed, got %.6f", lim.CPU.CoresConsumed)
	}
	if lim.CPU.QuotaUtilizationPct == nil || *lim.CPU.QuotaUtilizationPct < 49.9 || *lim.CPU.QuotaUtilizationPct > 50.1 {
		t.Fatalf("expected 50%% quota utilization, got %v", lim.CPU.QuotaUtilizationPct)
	}
	if lim.IO.ReadBytesPerSec != 5000 || lim.IO.WriteBytesPerSec != 2000 {
		t.Fatalf("expected IO 5000 R/s and 2000 W/s, got R=%.1f W=%.1f", lim.IO.ReadBytesPerSec, lim.IO.WriteBytesPerSec)
	}
	if lim.CPUPressure.Some == nil || lim.CPUPressure.Some.DeltaTotalUSec != 200000 || lim.CPUPressure.Some.IntervalPressurePct < 9.9 || lim.CPUPressure.Some.IntervalPressurePct > 10.1 {
		t.Fatalf("expected CPU PSI delta 200000 (10%%), got %+v", lim.CPUPressure.Some)
	}

	unlim := s2[1]
	if !unlim.CPU.UnlimitedQuota || unlim.CPU.QuotaUtilizationPct != nil {
		t.Fatalf("unlimited CPU container must have nil QuotaUtilizationPct, got unlim=%v ptr=%v", unlim.CPU.UnlimitedQuota, unlim.CPU.QuotaUtilizationPct)
	}
	if !unlim.Memory.UnlimitedMax || unlim.Memory.LimitUtilizationPct != nil {
		t.Fatalf("unlimited Memory container must have nil LimitUtilizationPct")
	}
	if unlim.CPUPressure.Status != StatusUnavailable || unlim.CPUPressure.Some != nil {
		t.Fatalf("missing cpu.pressure must be StatusUnavailable with nil Some window, got %+v", unlim.CPUPressure)
	}
	if !unlim.IO.HasValidDelta || unlim.IO.WriteBytesPerSec != 2048.0 {
		t.Fatalf("first device appearance after empty io.stat must compute 2048.0 B/s over 2s, got HasValidDelta=%v WriteBps=%.1f", unlim.IO.HasValidDelta, unlim.IO.WriteBytesPerSec)
	}

	// Tick 3: Simulate counter reset on cpu.stat (usage drops below 1.5M -> 50k) -> must NOT wrap/underflow!
	clockMu.Lock()
	clock = clock.Add(1 * time.Second)
	clockMu.Unlock()
	populateFakeContainerCgroup(t, dirLim, 50_000, 52*1024*1024, "50000 100000\n", "104857600\n",
		"8:48 rbytes=11000 wbytes=6000 rios=11 wios=6 dbytes=0 dios=0\n",
		"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
	)
	s3 := s.SampleOnce()
	if s3[0].IsDeltaValid || s3[0].Generation != 2 || s3[0].CPU.CoresConsumed != 0 {
		t.Fatalf("counter reset must invalidate delta, bump generation to 2, and avoid negative rate; got %+v", s3[0])
	}

	// Tick 4: Simulate disappeared cgroup / expired metadata -> zero errors/misattribution
	_ = os.RemoveAll(dirUnlim)
	s4 := s.SampleOnce()
	if len(s4) != 1 {
		t.Fatalf("removed cgroup must fail closed without emitting sample; got %d", len(s4))
	}
	// Expired metadata (TargetProvider returns nil) -> 0 samples emitted
	targets.mu.Lock()
	targets.items = nil
	targets.mu.Unlock()
	if s5 := s.SampleOnce(); len(s5) != 0 {
		t.Fatalf("expired metadata must produce 0 resource samples, got %d", len(s5))
	}

	// Bounded MaxHistory check (capped at 3)
	if len(s.RecentSamples()) != 3 {
		t.Fatalf("RecentSamples must remain bounded at MaxHistory=3, got %d", len(s.RecentSamples()))
	}
	acc := s.SnapshotAccounting()
	if acc.CounterResets == 0 || acc.SampleErrors == 0 {
		t.Fatalf("expected recorded CounterResets and SampleErrors, got %+v", acc)
	}
}

func TestSamplerStopsCleanlyOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := NewSampler(SamplerConfig{Enabled: true, RunID: "g2_stop", Interval: 20 * time.Millisecond}, &stubTargets{}, &memSink{})
	if s.cfg.Interval != MinSamplingInterval {
		t.Fatalf("expected interval clamped to MinSamplingInterval (%s), got %s", MinSamplingInterval, s.cfg.Interval)
	}
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("Sampler.Run did not exit cleanly on context cancellation")
	}
}

func TestSamplerValidUnavailableValidRecoveryAndMaxSamples(t *testing.T) {
	cgRoot := t.TempDir()
	cgRel := "/kubepods.slice/pod-recov/cri-containerd-cidrecov.scope"
	cgDir := filepath.Join(cgRoot, filepath.FromSlash(cgRel))
	populateFakeContainerCgroup(t, cgDir, 1_000_000, 10*1024*1024, "100000 100000\n", "67108864\n",
		"8:48 rbytes=1000 wbytes=2000 rios=1 wios=2 dbytes=0 dios=0\n",
		"some avg10=1.00 avg60=0.50 avg300=0.10 total=100000\nfull avg10=0.50 avg60=0.10 avg300=0.00 total=20000\n",
	)
	ino := inodeOf(t, cgDir)
	targets := &stubTargets{
		items: []container.ContainerInfo{{ID: "cidrecov", Name: "ns/pod/c", Runtime: "containerd", CgroupID: ino, CgroupPath: cgRel}},
	}
	sink := &memSink{}
	clock := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	s := NewSampler(SamplerConfig{Enabled: true, RunID: "g2_recov", CgroupRoot: cgRoot, Interval: time.Second}, targets, sink)
	s.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	tickStep := func(d time.Duration) {
		mu.Lock()
		clock = clock.Add(d)
		mu.Unlock()
	}

	// Tick 1: baseline
	s.SampleOnce()

	// Tick 2: normal valid (+200k CPU, +50k PSI)
	tickStep(time.Second)
	populateFakeContainerCgroup(t, cgDir, 1_200_000, 10*1024*1024, "100000 100000\n", "67108864\n",
		"8:48 rbytes=1000 wbytes=2000 rios=1 wios=2 dbytes=0 dios=0\n",
		"some avg10=1.00 avg60=0.50 avg300=0.10 total=150000\nfull avg10=0.50 avg60=0.10 avg300=0.00 total=20000\n",
	)
	r2 := s.SampleOnce()[0]
	if !r2.IsDeltaValid || !r2.CPU.HasValidDelta || !r2.CPUPressure.Some.HasValidDelta {
		t.Fatalf("expected valid CPU & PSI deltas on tick 2, got %+v", r2)
	}

	// Tick 3: cpu.stat, cpu.pressure, and io.stat device temporarily unavailable / corrupted
	tickStep(time.Second)
	_ = os.Remove(filepath.Join(cgDir, "cpu.stat"))
	_ = os.Remove(filepath.Join(cgDir, "cpu.pressure"))
	writeCGFile(t, cgDir, "io.stat", "\n") // device 8:48 disappeared
	r3 := s.SampleOnce()[0]
	if r3.CPU.Status != StatusUnavailable || r3.CPU.HasValidDelta || r3.CPUPressure.Status != StatusUnavailable {
		t.Fatalf("expected unavailable status and false deltas on tick 3, got cpu=%+v psi=%+v", r3.CPU, r3.CPUPressure)
	}

	// Tick 4: files recover with much higher values -> MUST become fresh recovery baseline (NOT compute spike delta against Tick 2 or 0!)
	tickStep(time.Second)
	populateFakeContainerCgroup(t, cgDir, 9_900_000, 10*1024*1024, "100000 100000\n", "67108864\n",
		"8:48 rbytes=500 wbytes=500 rios=1 wios=1 dbytes=0 dios=0\n",
		"some avg10=5.00 avg60=1.00 avg300=0.10 total=800000\nfull avg10=1.00 avg60=0.20 avg300=0.00 total=100000\n",
	)
	r4 := s.SampleOnce()[0]
	if r4.CPU.HasValidDelta || r4.CPU.CoresConsumed != 0 || r4.CPUPressure.Some.HasValidDelta || r4.CPUPressure.Some.DeltaTotalUSec != 0 {
		t.Fatalf("recovery tick 4 MUST reset baseline cleanly with zero spike, got cpu=%+v psi=%+v", r4.CPU, r4.CPUPressure)
	}
	if r4.IO.Devices[0].HasValidDelta || r4.IO.WriteBytesPerSec != 0 {
		t.Fatalf("reappeared I/O device with smaller counter must reset baseline cleanly without negative delta, got io=%+v", r4.IO)
	}

	// Tick 5: subsequent valid tick computes delta accurately against Tick 4 recovery baseline (+100k usec = 0.1 cores)
	tickStep(time.Second)
	populateFakeContainerCgroup(t, cgDir, 10_000_000, 10*1024*1024, "100000 100000\n", "67108864\n",
		"8:48 rbytes=1500 wbytes=2500 rios=2 wios=3 dbytes=0 dios=0\n",
		"some avg10=5.00 avg60=1.00 avg300=0.10 total=850000\nfull avg10=1.00 avg60=0.20 avg300=0.00 total=100000\n",
	)
	r5 := s.SampleOnce()[0]
	if !r5.CPU.HasValidDelta || r5.CPU.CoresConsumed < 0.099 || r5.CPU.CoresConsumed > 0.101 || r5.CPUPressure.Some.DeltaTotalUSec != 50000 {
		t.Fatalf("post-recovery tick 5 should compute clean 0.10 cores and 50000 PSI delta, got cpu=%+v psi=%+v", r5.CPU, r5.CPUPressure)
	}

	// Operational MaxSamples bound check
	capped := NewSampler(SamplerConfig{Enabled: true, RunID: "g2_cap", CgroupRoot: cgRoot, Interval: time.Second, MaxSamples: 2}, targets, &memSink{})
	capped.SampleOnce()
	capped.SampleOnce()
	if over := capped.SampleOnce(); len(over) != 0 || !capped.SnapshotAccounting().StoppedBySampleLimit {
		t.Fatalf("expected MaxSamples=2 to halt further emission cleanly, got over=%d acc=%+v", len(over), capped.SnapshotAccounting())
	}
}
