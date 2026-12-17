package containment

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Actuator applies and rolls back reversible cgroup v2 resource limits.
type Actuator interface {
	Snapshot(cgroupPath string, expectedInode uint64) (CgroupSnapshot, error)
	ReadCPUMax(cgroupPath string, expectedInode uint64) (string, error)
	ApplyCPUMax(cgroupPath string, expectedInode uint64, cpuMax string) error
	Restore(snap CgroupSnapshot) error
}

// CgroupV2Actuator performs safe, inode-verified, leaf-constrained, reversible writes to cgroup v2 cpu.max.
type CgroupV2Actuator struct {
	CgroupRoot string
}

func (a *CgroupV2Actuator) resolveAndVerify(cgroupPath string, expectedInode uint64) (string, error) {
	clean := filepath.ToSlash(filepath.Clean(cgroupPath))
	if clean == "" || clean == "/" || clean == "." || strings.Contains(clean, "..") || strings.HasSuffix(clean, ".slice") {
		return "", fmt.Errorf("unsafe or non-leaf cgroup path %q rejected", cgroupPath)
	}
	full := filepath.Join(a.CgroupRoot, filepath.FromSlash(clean))
	st, err := os.Stat(full)
	if err != nil {
		return "", fmt.Errorf("stat cgroup %s: %w", full, err)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (expectedInode > 0 && uint64(sys.Ino) != expectedInode) {
		return "", fmt.Errorf("cgroup inode mismatch on %s (expected=%d)", cgroupPath, expectedInode)
	}
	return full, nil
}

func (a *CgroupV2Actuator) ReadCPUMax(cgroupPath string, expectedInode uint64) (string, error) {
	full, err := a.resolveAndVerify(cgroupPath, expectedInode)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(full, "cpu.max"))
	if err != nil {
		return "", fmt.Errorf("reading cpu.max: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

func (a *CgroupV2Actuator) Snapshot(cgroupPath string, expectedInode uint64) (CgroupSnapshot, error) {
	full, err := a.resolveAndVerify(cgroupPath, expectedInode)
	if err != nil {
		return CgroupSnapshot{}, err
	}
	data, err := os.ReadFile(filepath.Join(full, "cpu.max"))
	if err != nil {
		return CgroupSnapshot{}, fmt.Errorf("reading cpu.max: %w", err)
	}
	return CgroupSnapshot{
		CgroupPath: cgroupPath,
		CgroupID:   expectedInode,
		CPUMaxRaw:  strings.TrimSpace(string(data)),
	}, nil
}

func (a *CgroupV2Actuator) ApplyCPUMax(cgroupPath string, expectedInode uint64, cpuMax string) error {
	full, err := a.resolveAndVerify(cgroupPath, expectedInode)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(full, "cpu.max"), []byte(cpuMax+"\n"), 0o644)
}

func (a *CgroupV2Actuator) Restore(snap CgroupSnapshot) error {
	if snap.CgroupPath == "" || snap.CPUMaxRaw == "" {
		return fmt.Errorf("incomplete cgroup snapshot for restore")
	}
	full, err := a.resolveAndVerify(snap.CgroupPath, snap.CgroupID)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(full, "cpu.max"), []byte(snap.CPUMaxRaw+"\n"), 0o644)
}

// MockActuator simulates cgroup v2 snapshots, reversible throttling, and failure injection for unit tests.
type MockActuator struct {
	mu            sync.Mutex
	CurrentCPUMax map[string]string
	AppliedCount  int
	RestoredCount int
	FailApply     bool
	FailRestore   bool
}

func NewMockActuator() *MockActuator {
	return &MockActuator{
		CurrentCPUMax: map[string]string{},
	}
}

func (m *MockActuator) SetFailRestore(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.FailRestore = v
}

func (m *MockActuator) ReadCPUMax(cgroupPath string, expectedInode uint64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	val, ok := m.CurrentCPUMax[cgroupPath]
	if !ok {
		return "max 100000", nil
	}
	return val, nil
}

func (m *MockActuator) Snapshot(cgroupPath string, expectedInode uint64) (CgroupSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	val, ok := m.CurrentCPUMax[cgroupPath]
	if !ok {
		val = "max 100000"
		m.CurrentCPUMax[cgroupPath] = val
	}
	return CgroupSnapshot{
		CgroupPath: cgroupPath,
		CgroupID:   expectedInode,
		CPUMaxRaw:  val,
	}, nil
}

func (m *MockActuator) ApplyCPUMax(cgroupPath string, expectedInode uint64, cpuMax string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailApply {
		return fmt.Errorf("simulated apply failure")
	}
	m.CurrentCPUMax[cgroupPath] = cpuMax
	m.AppliedCount++
	return nil
}

func (m *MockActuator) Restore(snap CgroupSnapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailRestore {
		return fmt.Errorf("simulated rollback failure")
	}
	m.CurrentCPUMax[snap.CgroupPath] = snap.CPUMaxRaw
	m.RestoredCount++
	return nil
}
