package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var validRunIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$`)

// ValidateRunID enforces safe, collision-resistant experimental run identifiers
// free of path traversal, slashes, whitespace, or shell metacharacters.
func ValidateRunID(runID string) error {
	if runID == "" {
		return fmt.Errorf("run_id cannot be empty")
	}
	if strings.Contains(runID, "..") {
		return fmt.Errorf("invalid run_id %q: '..' sequence not allowed", runID)
	}
	if !validRunIDRe.MatchString(runID) {
		return fmt.Errorf("invalid run_id %q: must match ^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$", runID)
	}
	return nil
}

// CreateExclusiveRunDir validates runID, ensures baseDir exists, and fails closed
// if baseDir/runID already exists so historical evidence directories can never be overwritten.
func CreateExclusiveRunDir(baseDir, runID string) (string, error) {
	if err := ValidateRunID(runID); err != nil {
		return "", err
	}
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return "", fmt.Errorf("ensuring runs base directory %s: %w", baseDir, err)
	}
	runDir := filepath.Join(baseDir, runID)
	if _, err := os.Stat(runDir); err == nil {
		return "", fmt.Errorf("run directory %s already exists: refusing to overwrite historical evidence", runDir)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("checking run directory %s: %w", runDir, err)
	}
	if err := os.Mkdir(runDir, 0o755); err != nil {
		return "", fmt.Errorf("creating exclusive run directory %s: %w", runDir, err)
	}
	return runDir, nil
}
