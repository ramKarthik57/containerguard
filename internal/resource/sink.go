package resource

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// ErrSplitWriteInvalidated indicates that SQLite persisted a record whose subsequent JSONL append failed,
// leaving sinks inconsistent and invalidating the experimental run for research evaluation.
var ErrSplitWriteInvalidated = errors.New("split-write persistence failure invalidated run")

// MultiSink writes ResourceSamples strictly and consistently to a secondary sink (SQLite)
// and an exclusively created JSONL file.
// Duplicate sample_ids, persistence failures, and SQLite/JSONL split writes fail closed explicitly.
type MultiSink struct {
	mu                 sync.Mutex
	jsonlPath          string
	jsonlFile          io.WriteCloser
	secondary          SampleSink
	seenIDs            map[string]bool
	closed             bool
	splitInvalidated   bool
	invalidationReason string
	onInvalidation     func(runID, status, reason string)
}

// NewMultiSink initializes an exclusive, collision-resistant resource sample writer.
// Opening a pre-existing jsonlPath fails closed (O_EXCL) so historical logs are never appended or overwritten.
func NewMultiSink(jsonlPath string, secondary SampleSink) (*MultiSink, error) {
	var f io.WriteCloser
	if jsonlPath != "" {
		dir := filepath.Dir(jsonlPath)
		if dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("creating resource log directory: %w", err)
			}
		}
		opened, err := os.OpenFile(jsonlPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, fmt.Errorf("creating exclusive resource log %s (refusing reuse of existing file): %w", jsonlPath, err)
		}
		f = opened
	}
	return &MultiSink{
		jsonlPath: jsonlPath,
		jsonlFile: f,
		secondary: secondary,
		seenIDs:   make(map[string]bool),
	}, nil
}

// NewMultiSinkWithWriter constructs a MultiSink around an injected JSONL writer (used in fault-injection tests).
func NewMultiSinkWithWriter(jsonlPath string, w io.WriteCloser, secondary SampleSink) *MultiSink {
	return &MultiSink{
		jsonlPath: jsonlPath,
		jsonlFile: w,
		secondary: secondary,
		seenIDs:   make(map[string]bool),
	}
}

// SetInvalidationHook registers a callback triggered immediately if a split-write invalidates the run.
func (m *MultiSink) SetInvalidationHook(fn func(runID, status, reason string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onInvalidation = fn
}

// IsSplitWriteInvalidated reports whether a post-SQLite JSONL failure invalidated this sink.
func (m *MultiSink) IsSplitWriteInvalidated() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.splitInvalidated, m.invalidationReason
}

// WriteResourceSample enforces sample_id uniqueness, persists secondary (SQLite) first,
// and appends JSONL only when secondary persistence succeeds so both sinks stay strictly aligned.
// If JSONL append fails after SQLite succeeds, the run is marked split-write invalidated immediately.
func (m *MultiSink) WriteResourceSample(sample *ResourceSample) error {
	if sample == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("resource multi-sink closed")
	}
	if m.splitInvalidated {
		return fmt.Errorf("%w: %s", ErrSplitWriteInvalidated, m.invalidationReason)
	}
	if m.seenIDs[sample.SampleID] {
		return fmt.Errorf("duplicate sample_id collision rejected: %s", sample.SampleID)
	}

	var data []byte
	if m.jsonlFile != nil {
		encoded, err := json.Marshal(sample)
		if err != nil {
			return err
		}
		data = append(encoded, '\n')
	}

	if m.secondary != nil {
		if err := m.secondary.WriteResourceSample(sample); err != nil {
			return fmt.Errorf("secondary sink WriteResourceSample: %w", err)
		}
	}

	if m.jsonlFile != nil {
		if _, wErr := m.jsonlFile.Write(data); wErr != nil {
			reason := fmt.Sprintf("sample_id=%s persisted in SQLite but JSONL write failed: %v", sample.SampleID, wErr)
			m.splitInvalidated = true
			m.invalidationReason = reason
			if m.jsonlPath != "" {
				_ = os.WriteFile(m.jsonlPath+".invalid", []byte(reason+"\n"), 0o644)
			}
			hook := m.onInvalidation
			if hook != nil {
				hook(sample.RunID, "invalid_split_write", reason)
			}
			return fmt.Errorf("%w: %s", ErrSplitWriteInvalidated, reason)
		}
	}

	m.seenIDs[sample.SampleID] = true
	if len(m.seenIDs) > 20000 {
		// Retain bounded cache without losing primary enforcement in SQLite
		for k := range m.seenIDs {
			delete(m.seenIDs, k)
			if len(m.seenIDs) <= 10000 {
				break
			}
		}
	}
	return nil
}

// Close flushes and closes the JSONL resource log.
func (m *MultiSink) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	if m.jsonlFile != nil {
		return m.jsonlFile.Close()
	}
	return nil
}
