package collector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"cg-smoke-test/internal/pipeline"
	"cg-smoke-test/internal/telemetry"
)

// Metric indexes corresponding to bpf/execve_events.c
const (
	MetricHookCalls      = 0
	MetricReserveDrops   = 1
	MetricSubmitted      = 2
	MetricCgroupMapFails = 3
	MetricMaxIndex       = 4
)

// CollectorConfig configures ring buffer parameters and benchmark modes.
type CollectorConfig struct {
	RingBufSizeKB     int // Ring buffer size in KB (must be power-of-two * page size, e.g. 64, 256, 1024, 16384)
	SimulatedPauseSec int // Artificially delay initial ring buffer reader startup by N seconds
	SimulatedDelayMS  int // Artificially delay each sample read by N milliseconds
}

// DefaultCollectorConfig returns the production defaults (16MB buffer, no backpressure).
func DefaultCollectorConfig() CollectorConfig {
	return CollectorConfig{
		RingBufSizeKB:     16384, // 16 MB default
		SimulatedPauseSec: 0,
		SimulatedDelayMS:  0,
	}
}

// sampleConsumer abstracts pipeline ingestion for unit testing and production runs.
type sampleConsumer interface {
	ProcessRawSample(ctx context.Context, sample []byte) (*telemetry.SecurityEvent, error)
}

// ringbufReader abstracts cilium/ebpf/ringbuf.Reader for deterministic shutdown testing.
type ringbufReader interface {
	Read() (ringbuf.Record, error)
	Flush() error
	AvailableBytes() int
	Close() error
}

// BPFCollector manages eBPF loading, ring buffer consumption, and kernel metric polling.
type BPFCollector struct {
	bpfPath    string
	cfg        CollectorConfig
	ingester   sampleConsumer
	accounting *telemetry.TelemetryAccounting

	spec       *ebpf.CollectionSpec
	collection *ebpf.Collection
	links      []link.Link
	ringReader ringbufReader

	mu          sync.Mutex
	closed      bool
	draining    atomic.Bool
	readDone    chan struct{}
	metricsDone chan struct{}
	settleDelay time.Duration
}

// NewBPFCollector initializes the collector configuration with defaults.
func NewBPFCollector(
	bpfPath string,
	ingester *pipeline.Ingester,
	accounting *telemetry.TelemetryAccounting,
) *BPFCollector {
	return NewBPFCollectorWithConfig(bpfPath, DefaultCollectorConfig(), ingester, accounting)
}

// NewBPFCollectorWithConfig initializes the collector with custom ring buffer and benchmark options.
func NewBPFCollectorWithConfig(
	bpfPath string,
	cfg CollectorConfig,
	ingester *pipeline.Ingester,
	accounting *telemetry.TelemetryAccounting,
) *BPFCollector {
	if cfg.RingBufSizeKB <= 0 {
		cfg.RingBufSizeKB = 16384
	}
	return &BPFCollector{
		bpfPath:     bpfPath,
		cfg:         cfg,
		ingester:    ingester,
		accounting:  accounting,
		settleDelay: 35 * time.Millisecond,
	}
}

// Start loads the eBPF object, attaches all execution tracepoints, and starts ring buffer draining.
func (c *BPFCollector) Start(ctx context.Context) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing memlock rlimit: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpec(c.bpfPath)
	if err != nil {
		return fmt.Errorf("loading BPF collection spec from %s: %w", c.bpfPath, err)
	}
	c.spec = spec

	if c.cfg.RingBufSizeKB > 0 && spec.Maps["events"] != nil {
		targetBytes := uint32(c.cfg.RingBufSizeKB * 1024)
		spec.Maps["events"].MaxEntries = targetBytes
		log.Printf("[collector] configured Ring Buffer capacity: %d KiB (%d bytes)", c.cfg.RingBufSizeKB, targetBytes)
	}

	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("creating BPF collection: %w", err)
	}
	c.collection = collection

	eventsMap := collection.Maps["events"]
	if eventsMap == nil {
		collection.Close()
		return fmt.Errorf("ring buffer map 'events' not found")
	}

	// Tracepoint program attachment definitions
	tpSpecs := []struct {
		group   string
		name    string
		progKey string
	}{
		{"syscalls", "sys_enter_execve", "cg_execve_events"},
		{"syscalls", "sys_enter_execveat", "cg_execveat_events"},
		{"sched", "sched_process_exec", "cg_sched_process_exec"},
		{"syscalls", "sys_exit_execve", "cg_execve_exit"},
		{"syscalls", "sys_exit_execveat", "cg_execveat_exit"},
	}

	for _, t := range tpSpecs {
		prog := collection.Programs[t.progKey]
		if prog == nil {
			c.closeLinks()
			collection.Close()
			return fmt.Errorf("BPF program '%s' not found in object", t.progKey)
		}
		l, err := link.Tracepoint(t.group, t.name, prog, nil)
		if err != nil {
			c.closeLinks()
			collection.Close()
			return fmt.Errorf("attaching tracepoint %s/%s: %w", t.group, t.name, err)
		}
		c.links = append(c.links, l)
		log.Printf("[collector] attached tracepoint %s/%s -> %s", t.group, t.name, t.progKey)
	}

	reader, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		c.closeLinks()
		collection.Close()
		return fmt.Errorf("initializing ring buffer reader: %w", err)
	}

	c.mu.Lock()
	c.ringReader = reader
	c.readDone = make(chan struct{})
	c.metricsDone = make(chan struct{})
	c.mu.Unlock()

	log.Printf("[collector] eBPF telemetry engine active: %s (%d tracepoints attached)", c.bpfPath, len(c.links))

	// Start background kernel metrics sync loop
	go c.pollKernelMetrics(ctx)

	// Start ring buffer reader loop (caller invokes StopAndDrain on shutdown before Close)
	go c.readLoop(ctx)

	return nil
}

func (c *BPFCollector) readLoop(ctx context.Context) {
	c.mu.Lock()
	doneCh := c.readDone
	reader := c.ringReader
	c.mu.Unlock()
	if doneCh != nil {
		defer close(doneCh)
	}
	if reader == nil {
		return
	}

	if c.cfg.SimulatedPauseSec > 0 {
		log.Printf("[collector] [BENCHMARK] Simulating userspace backpressure: pausing reader for %d seconds...", c.cfg.SimulatedPauseSec)
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(c.cfg.SimulatedPauseSec) * time.Second):
			log.Printf("[collector] [BENCHMARK] Userspace backpressure pause complete. Resuming ring buffer consumption.")
		}
	}

	for {
		if c.cfg.SimulatedDelayMS > 0 {
			time.Sleep(time.Duration(c.cfg.SimulatedDelayMS) * time.Millisecond)
		}

		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrFlushed) {
				// Reader was flushed during orderly shutdown; continue if bytes remain, otherwise exit cleanly.
				if reader.AvailableBytes() > 0 {
					continue
				}
				if c.draining.Load() || ctx.Err() != nil {
					log.Println("[collector] ring buffer drained and consumer stopped gracefully")
					return
				}
				continue
			}
			if errors.Is(err, ringbuf.ErrClosed) || c.isClosed() {
				log.Println("[collector] ring buffer consumer stopped gracefully")
				return
			}
			if ctx.Err() != nil && c.draining.Load() {
				log.Printf("[collector] ring buffer read terminated during drain: %v", err)
				return
			}
			log.Printf("[collector] ring buffer read error: %v", err)
			continue
		}

		if _, err := c.ingester.ProcessRawSample(ctx, record.RawSample); err != nil {
			log.Printf("[collector] error processing sample: %v", err)
		}
	}
}

func (c *BPFCollector) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// StopAndDrain executes an orderly producer shutdown and bounded ring-buffer drain:
// 1. Detach all eBPF tracepoint producers first so no new kernel hooks fire.
// 2. Wait briefly for any already-executing kernel probe to commit its ringbuf submission.
// 3. Flush the ring-buffer reader so readLoop consumes all remaining records before exiting.
// 4. Wait for readLoop and pollKernelMetrics to exit within timeout, falling back to StopReader on timeout.
func (c *BPFCollector) StopAndDrain(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	c.draining.Store(true)

	// 1. Detach producers first while readLoop is still draining.
	c.mu.Lock()
	c.closeLinks()
	reader := c.ringReader
	readDone := c.readDone
	metricsDone := c.metricsDone
	settle := c.settleDelay
	c.mu.Unlock()

	if metricsDone != nil {
		select {
		case <-metricsDone:
		case <-time.After(500 * time.Millisecond):
		}
	}

	// 2. Allow any in-flight BPF probe already past tracepoint entry to finish bpf_ringbuf_submit.
	if settle > 0 {
		time.Sleep(settle)
	}

	// 3. Unblock readLoop via Flush() so every queued ring-buffer sample is read before exit.
	if reader != nil {
		if err := reader.Flush(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
			log.Printf("[collector] warning: ringbuf Flush error: %v", err)
		}
	}

	// 4. Wait for readLoop to finish draining with bounded timeout.
	if readDone != nil {
		deadline := time.NewTimer(timeout)
		defer deadline.Stop()
		select {
		case <-readDone:
			return nil
		case <-deadline.C:
			c.StopReader()
			select {
			case <-readDone:
			case <-time.After(500 * time.Millisecond):
			}
			return fmt.Errorf("ring buffer drain exceeded timeout (%v)", timeout)
		}
	}
	return nil
}

// StopReader closes only the ring buffer reader, unblocking readLoop while preserving maps for final polling.
func (c *BPFCollector) StopReader() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ringReader != nil {
		_ = c.ringReader.Close()
	}
}

func (c *BPFCollector) closeLinks() {
	for _, l := range c.links {
		if l != nil {
			_ = l.Close()
		}
	}
	c.links = nil
}

// Close safely unloads eBPF programs, links, and readers.
func (c *BPFCollector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true

	var firstErr error
	if c.ringReader != nil {
		if err := c.ringReader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	c.closeLinks()
	if c.collection != nil {
		c.collection.Close()
	}

	return firstErr
}

// PollKernelMetrics reads hardware/kernel counters directly from BPF maps.
func (c *BPFCollector) PollKernelMetrics() error {
	c.mu.Lock()
	col := c.collection
	closed := c.closed
	c.mu.Unlock()

	if closed || col == nil {
		return fmt.Errorf("bpf collection not loaded or already closed")
	}

	counterMap := col.Maps["telemetry_counters"]
	if counterMap == nil {
		return fmt.Errorf("telemetry_counters map not found")
	}

	for idx := uint32(0); idx < MetricMaxIndex; idx++ {
		var val uint64
		if err := counterMap.Lookup(&idx, &val); err == nil {
			switch idx {
			case MetricHookCalls:
				c.accounting.KernelHookInvocations.Store(val)
			case MetricReserveDrops:
				c.accounting.KernelRingBufferDrops.Store(val)
			case MetricSubmitted:
				c.accounting.KernelRingBufferSubmit.Store(val)
			case MetricCgroupMapFails:
				c.accounting.KernelCgroupMapFails.Store(val)
			}
		}
	}

	return nil
}

func (c *BPFCollector) pollKernelMetrics(ctx context.Context) {
	c.mu.Lock()
	doneCh := c.metricsDone
	c.mu.Unlock()
	if doneCh != nil {
		defer close(doneCh)
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.PollKernelMetrics()
		}
	}
}
