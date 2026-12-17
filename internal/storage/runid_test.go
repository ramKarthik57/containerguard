package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateRunIDAndExclusiveRunDir(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../escape", "foo/bar", "foo\\bar", "run id", "a", ";rm -rf"} {
		if err := ValidateRunID(bad); err == nil {
			t.Fatalf("expected ValidateRunID(%q) to fail", bad)
		}
	}
	for _, good := range []string{"run_20261217T100000Z", "g2-cpu-01", "trial.01"} {
		if err := ValidateRunID(good); err != nil {
			t.Fatalf("expected ValidateRunID(%q) to pass, got: %v", good, err)
		}
	}

	base := t.TempDir()
	dir, err := CreateExclusiveRunDir(base, "run_001")
	if err != nil {
		t.Fatalf("first CreateExclusiveRunDir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "run_001")); err != nil {
		t.Fatalf("expected created directory %s: %v", dir, err)
	}

	// Reusing an existing run ID MUST be rejected without overwriting
	if _, err := CreateExclusiveRunDir(base, "run_001"); err == nil {
		t.Fatalf("expected CreateExclusiveRunDir to reject pre-existing directory")
	}

	// Unsafe traversal IDs MUST be rejected
	if _, err := CreateExclusiveRunDir(base, "../evil"); err == nil {
		t.Fatalf("expected CreateExclusiveRunDir to reject path traversal")
	}
}
