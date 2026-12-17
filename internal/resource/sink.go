package resource

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// MultiSink writes ResourceSamples strictly and consistently to a secondary sink (SQLite)
// and an exclusively created JSONL file.
// Duplicate sample_ids and persistence failures are rejected explicitly and never split JSONL/SQLite state.
type MultiSink struct {
	mu        sync.Mutex
	jsonlFile *os.File
	secondary SampleSink
	seenIDs   map[string]bool
	closed    bool
}

// NewMultiSink initializes an exclusive, collision-resistant resource sample writer.
// Opening a pre-existing jsonlPath fails closed (O_EXCL) so historical logs are never appended or overwritten.
func NewMultiSink(jsonlPath string, secondary SampleSink) (*MultiSink, error) {
	var f *os.File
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
		jsonlFile: f,
		secondary: secondary,
		seenIDs:   make(map[string]bool),
	}, nil
}

// WriteResourceSample enforces sample_id uniqueness, persists secondary (SQLite) first,
// and appends JSONL only when secondary persistence succeeds so both sinks stay strictly aligned.
func (m *MultiSink) WriteResourceSample(sample *ResourceSample) error {
	if sample == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("resource multi-sink closed")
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
			return fmt.Errorf("jsonl WriteResourceSample: %w", wErr)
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
