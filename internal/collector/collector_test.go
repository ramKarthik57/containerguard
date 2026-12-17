package collector

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/pipeline"
	"cg-smoke-test/internal/telemetry"
)

type mockRingbufReader struct {
	mu       sync.Mutex
	records  [][]byte
	flushed  bool
	closed   bool
	notifyCh chan struct{}
}

func newMockRingbufReader(records [][]byte) *mockRingbufReader {
	return &mockRingbufReader{
		records:  records,
		notifyCh: make(chan struct{}, 16),
	}
}

func (m *mockRingbufReader) Read() (ringbuf.Record, error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return ringbuf.Record{}, ringbuf.ErrClosed
		}
		if len(m.records) > 0 {
			rec := m.records[0]
			m.records = m.records[1:]
			m.mu.Unlock()
			return ringbuf.Record{RawSample: rec}, nil
		}
		if m.flushed {
			m.mu.Unlock()
			return ringbuf.Record{}, ringbuf.ErrFlushed
		}
		m.mu.Unlock()

		<-m.notifyCh
	}
}

func (m *mockRingbufReader) Flush() error {
	m.mu.Lock()
	m.flushed = true
	m.mu.Unlock()
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

func (m *mockRingbufReader) AvailableBytes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.records) * telemetry.RawExecEventSize
}

func (m *mockRingbufReader) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

func makeRawSample(seq uint64, cgroupID uint64, tgid uint32) []byte {
	buf := make([]byte, telemetry.RawExecEventSize)
	binary.LittleEndian.PutUint64(buf[0:8], seq*1000)
	binary.LittleEndian.PutUint64(buf[8:16], cgroupID)
	binary.LittleEndian.PutUint64(buf[24:32], seq)
	binary.LittleEndian.PutUint64(buf[32:40], 5000)
	binary.LittleEndian.PutUint32(buf[48:52], tgid)
	binary.LittleEndian.PutUint32(buf[52:56], tgid)
	copy(buf[88:104], "sh\x00")
	copy(buf[104:360], "/bin/sh\x00")
	return buf
}

func TestBPFCollectorStopAndDrainZeroLoss(t *testing.T) {
	const totalSamples = 25
	samples := make([][]byte, 0, totalSamples)
	for i := uint64(0); i < totalSamples; i++ {
		samples = append(samples, makeRawSample(i, 777, uint32(1000+i)))
	}

	resolver := container.NewContainerResolver(nil)
	resolver.SetHostRootCgroup(1)
	accounting := &telemetry.TelemetryAccounting{}
	cfg := pipeline.DefaultConfig()
	cfg.PendingTTL = 5 * time.Second
	buffer := pipeline.NewAttributionBuffer(cfg, resolver, accounting)
	ingester := pipeline.NewIngester(buffer, accounting)

	ctx, cancel := context.WithCancel(context.Background())
	go buffer.Run(ctx)

	reader := newMockRingbufReader(samples)
	col := &BPFCollector{
		ingester:    ingester,
		accounting:  accounting,
		ringReader:  reader,
		readDone:    make(chan struct{}),
		metricsDone: make(chan struct{}),
		settleDelay: 5 * time.Millisecond,
	}
	close(col.metricsDone)

	go col.readLoop(ctx)

	// Cancel context and run orderly shutdown + flush + pending drain concurrently
	cancel()
	drainDone := make(chan error, 1)
	go func() {
		err := col.StopAndDrain(2 * time.Second)
		ingester.Flush()
		buffer.StopAndDrain(2 * time.Second)
		drainDone <- err
	}()

	var drained []*telemetry.SecurityEvent
	for ev := range buffer.Output() {
		drained = append(drained, ev)
	}
	if err := <-drainDone; err != nil {
		t.Fatalf("StopAndDrain returned unexpected error: %v", err)
	}

	if len(drained) != totalSamples {
		t.Fatalf("expected all %d queued ringbuf & pending events drained on shutdown, got %d", totalSamples, len(drained))
	}
	snap := accounting.Snapshot()
	if snap.RecordsReceived != totalSamples || snap.RecordsDecoded != totalSamples || snap.QueueOverflows != 0 {
		t.Fatalf("unexpected accounting snapshot after drain: %+v", snap)
	}
}

type blockingRingbufReader struct {
	unblock chan struct{}
}

func (b *blockingRingbufReader) Read() (ringbuf.Record, error) {
	<-b.unblock
	return ringbuf.Record{}, ringbuf.ErrClosed
}
func (b *blockingRingbufReader) Flush() error        { return nil }
func (b *blockingRingbufReader) AvailableBytes() int { return 0 }
func (b *blockingRingbufReader) Close() error {
	select {
	case <-b.unblock:
	default:
		close(b.unblock)
	}
	return nil
}

func TestBPFCollectorStopAndDrainBoundedTimeout(t *testing.T) {
	col := &BPFCollector{
		ringReader:  &blockingRingbufReader{unblock: make(chan struct{})},
		readDone:    make(chan struct{}),
		metricsDone: make(chan struct{}),
		settleDelay: 1 * time.Millisecond,
	}
	close(col.metricsDone)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go col.readLoop(ctx)

	start := time.Now()
	err := col.StopAndDrain(50 * time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected bounded timeout error when reader stays blocked")
	}
	if elapsed > 1*time.Second {
		t.Fatalf("StopAndDrain did not enforce bounded timeout (elapsed %v)", elapsed)
	}
}
