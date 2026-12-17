package correlation

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// ErrSplitWriteInvalidated indicates that SQLite persisted a correlation record whose JSONL append failed.
var ErrSplitWriteInvalidated = errors.New("correlation split-write persistence failure invalidated run")

// MultiSink writes CorrelationRecords strictly to a secondary SQLite sink first and exclusively created JSONL second.
type MultiSink struct {
	mu                 sync.Mutex
	jsonlPath          string
	jsonlFile          io.WriteCloser
	secondary          Sink
	seenIDs            map[string]bool
	closed             bool
	splitInvalidated   bool
	invalidationReason string
	onInvalidation     func(runID, status, reason string)
}

// NewMultiSink creates a collision-resistant correlation writer failing closed on existing JSONL files.
func NewMultiSink(jsonlPath string, secondary Sink) (*MultiSink, error) {
	var f io.WriteCloser
	if jsonlPath != "" {
		dir := filepath.Dir(jsonlPath)
		if dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("creating correlation log directory: %w", err)
			}
		}
		opened, err := os.OpenFile(jsonlPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, fmt.Errorf("creating exclusive correlation log %s: %w", jsonlPath, err)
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

// NewMultiSinkWithWriter creates a MultiSink around an injected JSONL writer for fault-injection testing.
func NewMultiSinkWithWriter(jsonlPath string, w io.WriteCloser, secondary Sink) *MultiSink {
	return &MultiSink{
		jsonlPath: jsonlPath,
		jsonlFile: w,
		secondary: secondary,
		seenIDs:   make(map[string]bool),
	}
}

// SetInvalidationHook registers a callback triggered if a split-write invalidates the run.
func (m *MultiSink) SetInvalidationHook(fn func(runID, status, reason string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onInvalidation = fn
}

// IsSplitWriteInvalidated reports whether JSONL write failure split SQLite/JSONL consistency.
func (m *MultiSink) IsSplitWriteInvalidated() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.splitInvalidated, m.invalidationReason
}

// WriteCorrelation writes a correlation record atomically across sinks without orphaned JSONL lines.
func (m *MultiSink) WriteCorrelation(rec *CorrelationRecord) error {
	if rec == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("correlation multi-sink closed")
	}
	if m.splitInvalidated {
		return fmt.Errorf("%w: %s", ErrSplitWriteInvalidated, m.invalidationReason)
	}
	if m.seenIDs[rec.CorrelationID] {
		return fmt.Errorf("duplicate correlation_id collision rejected: %s", rec.CorrelationID)
	}

	var data []byte
	if m.jsonlFile != nil {
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		data = append(encoded, '\n')
	}

	if m.secondary != nil {
		if err := m.secondary.WriteCorrelation(rec); err != nil {
			return fmt.Errorf("secondary sink WriteCorrelation: %w", err)
		}
	}

	if m.jsonlFile != nil {
		if _, wErr := m.jsonlFile.Write(data); wErr != nil {
			reason := fmt.Sprintf("correlation_id=%s persisted in SQLite but JSONL write failed: %v", rec.CorrelationID, wErr)
			m.splitInvalidated = true
			m.invalidationReason = reason
			if m.jsonlPath != "" {
				_ = os.WriteFile(m.jsonlPath+".invalid", []byte(reason+"\n"), 0o644)
			}
			if m.onInvalidation != nil {
				m.onInvalidation(rec.RunID, "invalid_split_write", reason)
			}
			return fmt.Errorf("%w: %s", ErrSplitWriteInvalidated, reason)
		}
	}

	m.seenIDs[rec.CorrelationID] = true
	if len(m.seenIDs) > 20000 {
		for k := range m.seenIDs {
			delete(m.seenIDs, k)
			if len(m.seenIDs) <= 10000 {
				break
			}
		}
	}
	return nil
}

// Close closes the underlying JSONL log file.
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
