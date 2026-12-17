package resource

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// MultiSink writes ResourceSamples to a dedicated JSONL file and optional SQLite SampleSink
// under its own synchronization lock so resource persistence never contends with eBPF events.
type MultiSink struct {
	mu        sync.Mutex
	jsonlFile *os.File
	secondary SampleSink
	closed    bool
}

// NewMultiSink initializes an isolated resource sample writer.
func NewMultiSink(jsonlPath string, secondary SampleSink) (*MultiSink, error) {
	var f *os.File
	if jsonlPath != "" {
		dir := filepath.Dir(jsonlPath)
		if dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("creating resource log directory: %w", err)
			}
		}
		opened, err := os.OpenFile(jsonlPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, fmt.Errorf("opening resource log %s: %w", jsonlPath, err)
		}
		f = opened
	}
	return &MultiSink{
		jsonlFile: f,
		secondary: secondary,
	}, nil
}

// WriteResourceSample persists a single ResourceSample atomically as one JSON line and secondary sink row.
func (m *MultiSink) WriteResourceSample(sample *ResourceSample) error {
	if sample == nil {
		return nil
	}
	var firstErr error
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("resource multi-sink closed")
	}
	if m.jsonlFile != nil {
		data, err := json.Marshal(sample)
		if err != nil {
			firstErr = err
		} else {
			data = append(data, '\n')
			if _, wErr := m.jsonlFile.Write(data); wErr != nil {
				firstErr = wErr
			}
		}
	}
	if m.secondary != nil {
		if err := m.secondary.WriteResourceSample(sample); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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
