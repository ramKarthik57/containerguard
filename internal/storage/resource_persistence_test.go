package storage

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/telemetry"
)

func TestResourceMultiSinkDuplicateCollisionFailureConsistencyAndWALContention(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "g2_strict.db")
	jsonlPath := filepath.Join(dir, "resources.jsonl")

	store, err := NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage: %v", err)
	}
	defer store.Close()

	sink, err := resource.NewMultiSink(jsonlPath, store)
	if err != nil {
		t.Fatalf("NewMultiSink: %v", err)
	}
	defer sink.Close()

	// Refusing re-open / overwrite of existing JSONL file
	if _, err := resource.NewMultiSink(jsonlPath, store); err == nil {
		t.Fatalf("NewMultiSink must refuse pre-existing JSONL file via O_EXCL")
	}

	s1 := &resource.ResourceSample{
		SampleID:       "run_strict-000001-cid1",
		RunID:          "run_strict",
		Sequence:       1,
		Timestamp:      time.Now().UTC(),
		ContainerID:    "cid1",
		CgroupID:       101,
		CgroupPath:     "/kubepods.slice/cid1",
		CPU:            resource.CPUTelemetry{Status: resource.StatusAvailable, MaxStatus: resource.StatusAvailable, WeightStatus: resource.StatusAvailable},
		Memory:         resource.MemoryTelemetry{Status: resource.StatusAvailable},
		IO:             resource.IOTelemetry{Status: resource.StatusAvailable},
		CPUPressure:    resource.PSIMetrics{Status: resource.StatusAvailable},
		MemoryPressure: resource.PSIMetrics{Status: resource.StatusAvailable},
		IOPressure:     resource.PSIMetrics{Status: resource.StatusAvailable},
	}

	if err := sink.WriteResourceSample(s1); err != nil {
		t.Fatalf("initial WriteResourceSample failed: %v", err)
	}

	hasRun, err := store.HasResourceRunID("run_strict")
	if err != nil || !hasRun {
		t.Fatalf("expected HasResourceRunID=true, got %v err=%v", hasRun, err)
	}

	// Duplicate sample_id MUST fail cleanly in both MultiSink and SQLite without appending duplicate JSONL
	if err := sink.WriteResourceSample(s1); err == nil {
		t.Fatalf("expected duplicate sample_id rejection in MultiSink")
	}
	if err := store.WriteResourceSample(s1); err == nil {
		t.Fatalf("expected SQLite UNIQUE constraint error (no INSERT OR IGNORE silent drop)")
	}

	// Simulated DB write failure (closed DB before write) must NOT write orphaned JSONL line
	_ = store.Close()
	s2 := *s1
	s2.SampleID = "run_strict-000002-cid1"
	s2.Sequence = 2
	if err := sink.WriteResourceSample(&s2); err == nil {
		t.Fatalf("expected WriteResourceSample failure when underlying SQLite store is closed")
	}

	rawLines := strings.Split(strings.TrimSpace(mustReadFile(t, jsonlPath)), "\n")
	if len(rawLines) != 1 {
		t.Fatalf("JSONL/SQLite consistency broken after duplicate/failure: expected strictly 1 line in JSONL, got %d", len(rawLines))
	}

	// Concurrent eBPF event + ResourceSample persistence contention check under WAL mode
	walDB, err := NewSQLiteStorage(filepath.Join(dir, "concurrent.db"))
	if err != nil {
		t.Fatalf("concurrent NewSQLiteStorage: %v", err)
	}
	defer walDB.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 1; i <= 50; i++ {
			if err := walDB.WriteEvent(&telemetry.SecurityEvent{
				SeqNum:       uint64(i),
				KernelTimeNS: uint64(i * 1000),
				CapturedAt:   time.Now().UTC(),
				CgroupID:     55,
				TGID:         100,
				StartTimeNS:  10,
				Comm:         "sh",
				Filename:     "/bin/sh",
				State:        telemetry.AttributionResolved,
			}); err != nil {
				t.Errorf("concurrent WriteEvent %d failed: %v", i, err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 1; i <= 50; i++ {
			rs := *s1
			rs.SampleID = "conc-" + time.Now().Format("150405") + "-" + string(rune('a'+i%26)) + "-" + itoaSimple(i)
			rs.Sequence = uint64(i)
			if err := walDB.WriteResourceSample(&rs); err != nil {
				t.Errorf("concurrent WriteResourceSample %d failed: %v", i, err)
			}
		}
	}()
	wg.Wait()
}

func mustReadFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
