package pipeline

import (
	"container/list"
	"context"
	"sync"
	"sync/atomic"
	"time"

	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/telemetry"
)

// Config configures pipeline queue limits and retry parameters.
type Config struct {
	MaxPendingCapacity int
	PendingTTL         time.Duration
	ReconcileInterval  time.Duration
	OutputChannelSize  int
}

// DefaultConfig provides conservative research defaults.
func DefaultConfig() Config {
	return Config{
		MaxPendingCapacity: 10000,
		PendingTTL:         2 * time.Second,
		ReconcileInterval:  100 * time.Millisecond,
		OutputChannelSize:  5000,
	}
}

// AttributionBuffer buffers events whose cgroup identity is not yet resolved,
// re-evaluating them when runtime lifecycle events occur or expiring them on timeout.
type AttributionBuffer struct {
	cfg        Config
	resolver   container.Resolver
	accounting *telemetry.TelemetryAccounting

	mu          sync.Mutex
	pendingList *list.List                 // Chronological list of *telemetry.SecurityEvent
	byCgroup    map[uint64][]*list.Element // cgroup -> list elements for O(1) lookup on container start

	outChan    chan *telemetry.SecurityEvent
	runStarted atomic.Bool
	runDone    chan struct{}
	closeOnce  sync.Once
}

// NewAttributionBuffer creates an attribution buffer.
func NewAttributionBuffer(
	cfg Config,
	resolver container.Resolver,
	accounting *telemetry.TelemetryAccounting,
) *AttributionBuffer {
	return &AttributionBuffer{
		cfg:         cfg,
		resolver:    resolver,
		accounting:  accounting,
		pendingList: list.New(),
		byCgroup:    make(map[uint64][]*list.Element),
		outChan:     make(chan *telemetry.SecurityEvent, cfg.OutputChannelSize),
		runDone:     make(chan struct{}),
	}
}

// Output returns the channel of fully attributed and chronologically reconciled events.
func (ab *AttributionBuffer) Output() <-chan *telemetry.SecurityEvent {
	return ab.outChan
}

// Ingest handles an incoming security event.
func (ab *AttributionBuffer) Ingest(event *telemetry.SecurityEvent) {
	info, state := ab.resolver.Resolve(event.CgroupID)

	switch state {
	case telemetry.AttributionFilteredForeignNode:
		ab.accounting.AttributionFilteredForeign.Add(1)
		return

	case telemetry.AttributionResolved, telemetry.AttributionHostConfirmed, telemetry.AttributionStaleMapping, telemetry.AttributionUnresolved:
		ab.applyAttribution(event, info, state)
		ab.emit(event)

	case telemetry.AttributionPending:
		ab.bufferPending(event)
	}
}

func (ab *AttributionBuffer) applyAttribution(event *telemetry.SecurityEvent, info container.ContainerInfo, state telemetry.AttributionState) {
	event.State = state
	event.Runtime = info.Runtime
	event.NodeName = info.NodeName
	event.Namespace = info.Namespace
	event.PodName = info.PodName
	event.PodUID = info.PodUID
	event.Tenant = info.Tenant
	event.TenantSource = info.TenantSource
	event.AttributionSource = info.AttributionSource
	event.AttributionConfidence = info.AttributionConfidence
	event.AttributionNote = info.AttributionNote

	switch state {
	case telemetry.AttributionResolved:
		event.ContainerID = info.ID
		event.ContainerName = info.Name
		event.Image = info.Image
		event.CgroupPath = info.CgroupPath
		ab.accounting.AttributionResolved.Add(1)

	case telemetry.AttributionHostConfirmed:
		if info.Name != "" {
			event.ContainerName = info.Name
		} else {
			event.ContainerName = "HOST"
		}
		if info.ID != "" {
			event.ContainerID = info.ID
		} else {
			event.ContainerID = "host"
		}
		if info.CgroupPath != "" {
			event.CgroupPath = info.CgroupPath
		} else {
			event.CgroupPath = "/"
		}
		ab.accounting.AttributionHost.Add(1)

	case telemetry.AttributionStaleMapping:
		event.ContainerID = info.ID
		event.ContainerName = info.Name
		event.Image = info.Image
		event.CgroupPath = info.CgroupPath
		ab.accounting.AttributionStale.Add(1)

	case telemetry.AttributionUnresolved:
		// Preserve any partial container/cgroup identifiers without guessing missing K8s/tenant fields.
		event.ContainerID = info.ID
		event.CgroupPath = info.CgroupPath
		ab.accounting.AttributionUnresolved.Add(1)
	}
}

func (ab *AttributionBuffer) bufferPending(event *telemetry.SecurityEvent) {
	ab.mu.Lock()
	defer ab.mu.Unlock()

	// Enforce bounded queue capacity
	if ab.pendingList.Len() >= ab.cfg.MaxPendingCapacity {
		// Evict oldest pending event as UNRESOLVED
		oldestElem := ab.pendingList.Front()
		if oldestElem != nil {
			oldest := ab.pendingList.Remove(oldestElem).(*telemetry.SecurityEvent)
			ab.cleanupCgroupIndex(oldest.CgroupID, oldestElem)
			oldest.State = telemetry.AttributionUnresolved
			ab.accounting.QueueOverflows.Add(1)
			ab.accounting.AttributionUnresolved.Add(1)
			ab.emit(oldest)
		}
	}

	event.State = telemetry.AttributionPending
	ab.accounting.AttributionPendingTransitions.Add(1)

	elem := ab.pendingList.PushBack(event)
	ab.byCgroup[event.CgroupID] = append(ab.byCgroup[event.CgroupID], elem)

	currLen := uint64(ab.pendingList.Len())
	ab.accounting.CurrentPendingQueueDepth.Store(currLen)
	for {
		peak := ab.accounting.PeakPendingQueueDepth.Load()
		if currLen <= peak || ab.accounting.PeakPendingQueueDepth.CompareAndSwap(peak, currLen) {
			break
		}
	}
}

func (ab *AttributionBuffer) cleanupCgroupIndex(cgroupID uint64, targetElem *list.Element) {
	elements := ab.byCgroup[cgroupID]
	for i, elem := range elements {
		if elem == targetElem {
			ab.byCgroup[cgroupID] = append(elements[:i], elements[i+1:]...)
			break
		}
	}
	if len(ab.byCgroup[cgroupID]) == 0 {
		delete(ab.byCgroup, cgroupID)
	}
}

// ResolveForCgroup immediately resolves all pending events for a newly mapped container.
func (ab *AttributionBuffer) ResolveForCgroup(cgroupID uint64, info container.ContainerInfo) {
	ab.mu.Lock()
	defer ab.mu.Unlock()

	elements, found := ab.byCgroup[cgroupID]
	if !found || len(elements) == 0 {
		return
	}

	for _, elem := range elements {
		event := ab.pendingList.Remove(elem).(*telemetry.SecurityEvent)
		ab.applyAttribution(event, info, telemetry.AttributionResolved)
		ab.emit(event)
	}

	delete(ab.byCgroup, cgroupID)
	ab.accounting.CurrentPendingQueueDepth.Store(uint64(ab.pendingList.Len()))
}

// ExpireStale sweeps the pending queue and expires events older than PendingTTL.
func (ab *AttributionBuffer) ExpireStale(now time.Time) {
	ab.mu.Lock()
	defer ab.mu.Unlock()

	for elem := ab.pendingList.Front(); elem != nil; {
		next := elem.Next()
		event := elem.Value.(*telemetry.SecurityEvent)

		if now.Sub(event.CapturedAt) > ab.cfg.PendingTTL {
			ab.pendingList.Remove(elem)
			ab.cleanupCgroupIndex(event.CgroupID, elem)

			// One final check before declaring UNRESOLVED
			info, state := ab.resolver.Resolve(event.CgroupID)
			switch state {
			case telemetry.AttributionFilteredForeignNode:
				ab.accounting.AttributionFilteredForeign.Add(1)
				elem = next
				continue
			case telemetry.AttributionResolved, telemetry.AttributionHostConfirmed, telemetry.AttributionStaleMapping:
				ab.applyAttribution(event, info, state)
			default:
				ab.applyAttribution(event, info, telemetry.AttributionUnresolved)
			}
			ab.emit(event)
		} else {
			// Because pendingList is FIFO ordered by arrival, older items are at the front.
			// Once we encounter an item within TTL, subsequent items are also within TTL.
			break
		}

		elem = next
	}
	ab.accounting.CurrentPendingQueueDepth.Store(uint64(ab.pendingList.Len()))
}

// Flush forces expiration of all pending events, transitioning them to UNRESOLVED and draining the queue to 0.
func (ab *AttributionBuffer) Flush() {
	ab.ExpireStale(time.Now().Add(24 * time.Hour))
}

// StopAndDrain waits for the Run loop to finish (if started), flushes all pending events
// with bounded emit blocking, and closes the output channel cleanly.
func (ab *AttributionBuffer) StopAndDrain(timeout time.Duration) {
	if ab.runStarted.Load() {
		select {
		case <-ab.runDone:
		case <-time.After(timeout):
		}
	}
	ab.FlushWithTimeout(timeout)
	ab.CloseOutput()
}

// FlushWithTimeout drains all remaining pending events into outChan without dropping under backpressure.
func (ab *AttributionBuffer) FlushWithTimeout(timeout time.Duration) {
	ab.mu.Lock()
	defer ab.mu.Unlock()

	deadline := time.Now().Add(timeout)
	for elem := ab.pendingList.Front(); elem != nil; {
		next := elem.Next()
		event := elem.Value.(*telemetry.SecurityEvent)
		ab.pendingList.Remove(elem)
		ab.cleanupCgroupIndex(event.CgroupID, elem)

		info, state := ab.resolver.Resolve(event.CgroupID)
		switch state {
		case telemetry.AttributionFilteredForeignNode:
			ab.accounting.AttributionFilteredForeign.Add(1)
			elem = next
			continue
		case telemetry.AttributionResolved, telemetry.AttributionHostConfirmed, telemetry.AttributionStaleMapping:
			ab.applyAttribution(event, info, state)
		default:
			ab.applyAttribution(event, info, telemetry.AttributionUnresolved)
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			ab.emit(event)
		} else {
			select {
			case ab.outChan <- event:
			case <-time.After(remaining):
				ab.accounting.QueueOverflows.Add(1)
			}
		}
		elem = next
	}
	ab.accounting.CurrentPendingQueueDepth.Store(uint64(ab.pendingList.Len()))
}

// CloseOutput closes the output channel exactly once after all producers and Run() have stopped.
func (ab *AttributionBuffer) CloseOutput() {
	ab.closeOnce.Do(func() {
		close(ab.outChan)
	})
}

func (ab *AttributionBuffer) emit(event *telemetry.SecurityEvent) {
	select {
	case ab.outChan <- event:
	default:
		ab.accounting.QueueOverflows.Add(1)
	}
}

// Run starts the reconciliation and lifecycle-driven resolution loops.
func (ab *AttributionBuffer) Run(ctx context.Context) {
	ab.runStarted.Store(true)
	defer close(ab.runDone)

	ticker := time.NewTicker(ab.cfg.ReconcileInterval)
	defer ticker.Stop()

	updates := ab.resolver.Updates()

	for {
		select {
		case <-ctx.Done():
			return

		case update, ok := <-updates:
			if !ok {
				updates = nil
				continue
			}
			if update.Action == "start" || update.Action == "restart" || update.Action == "rename" {
				ab.ResolveForCgroup(update.CgroupID, update.Info)
			}

		case now := <-ticker.C:
			ab.ExpireStale(now)
		}
	}
}
