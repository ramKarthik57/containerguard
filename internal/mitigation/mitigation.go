package mitigation

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/telemetry"
)

// Action defines the mitigation action type.
type Action string

const (
	ActionAlert      Action = "alert"
	ActionKill       Action = "kill"
	ActionFreeze     Action = "freeze"
	ActionQuarantine Action = "quarantine"
)

// Record captures audit information for a mitigation response.
type Record struct {
	ID            string    `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	AlertID       string    `json:"alert_id"`
	RuleID        string    `json:"rule_id"`
	ActionTaken   Action    `json:"action_taken"`
	Mode          string    `json:"mode"` // "audit" or "enforce"
	ContainerID   string    `json:"container_id"`
	ContainerName string    `json:"container_name"`
	Runtime       string    `json:"runtime,omitempty"`
	NodeName      string    `json:"node_name,omitempty"`
	Namespace     string    `json:"namespace,omitempty"`
	PodName       string    `json:"pod_name,omitempty"`
	PodUID        string    `json:"pod_uid,omitempty"`
	Tenant        string    `json:"tenant,omitempty"`
	CgroupID      uint64    `json:"cgroup_id"`
	TGID          uint32    `json:"tgid"`
	LocalPID      int       `json:"local_pid,omitempty"`
	Comm          string    `json:"comm"`
	Filename      string    `json:"filename"`
	Success       bool      `json:"success"`
	Message       string    `json:"message"`
}

// Engine executes runtime containment actions against detected intrusions.
type Engine struct {
	mu                       sync.Mutex
	cfg                      policy.MitigationConfig
	activeContainmentEnabled bool // Disabled by default for Gate G0 audit-only stage; re-enabled via Gate G4 verification.
	cgroupV2Root             string
	procRoot                 string
	bootOffsetNS             int64
	cooldowns                map[string]time.Time
	killFunc                 func(pid int, sig syscall.Signal) error
	openPidfdFn              func(pid int) (int, error)
	pidfdSignalFn            func(pidfd int, sig syscall.Signal) error
	closeFdFn                func(fd int) error
	freezeFunc               func(cgroupPath string) error
	cgroupKillFn             func(cgroupPath string) error
	cgroupInodeFn            func(cgroupPath string) (uint64, error)
	onMitigation             []func(record *Record)
}

// NewEngine initializes the mitigation engine with active containment disabled for Gate G0 safety.
func NewEngine(cfg policy.MitigationConfig) *Engine {
	if cfg.Mode == "" {
		cfg.Mode = "audit"
	}
	e := &Engine{
		cfg:                      cfg,
		activeContainmentEnabled: false,
		cgroupV2Root:             "/sys/fs/cgroup",
		procRoot:                 "/proc",
		bootOffsetNS:             computeBootOffsetNS(),
		cooldowns:                make(map[string]time.Time),
	}
	e.killFunc = syscall.Kill
	e.openPidfdFn = func(pid int) (int, error) {
		return unix.PidfdOpen(pid, 0)
	}
	e.pidfdSignalFn = func(pidfd int, sig syscall.Signal) error {
		return unix.PidfdSendSignal(pidfd, sig, nil, 0)
	}
	e.closeFdFn = unix.Close
	e.freezeFunc = e.defaultFreeze
	e.cgroupKillFn = e.defaultCgroupKill
	e.cgroupInodeFn = defaultCgroupInode
	return e
}

func computeBootOffsetNS() int64 {
	var bt, mt unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &bt); err != nil {
		return 0
	}
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mt); err != nil {
		return 0
	}
	return bt.Nano() - mt.Nano()
}

func defaultCgroupInode(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("failed to stat inode for %s", path)
	}
	return stat.Ino, nil
}

// ActiveContainmentEnabled reports whether active containment is unlocked for this engine instance.
func (e *Engine) ActiveContainmentEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.activeContainmentEnabled
}

// SetActiveContainmentEnabledForG4Verification unlocks or locks the preserved Gate G4 enforcement paths
// for controlled unit verification. Production daemon paths leave this disabled during Gate G0.
func (e *Engine) SetActiveContainmentEnabledForG4Verification(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.activeContainmentEnabled = enabled
}

// Mode returns the current mitigation mode safely.
func (e *Engine) Mode() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.Mode
}

// SetConfig updates mitigation settings dynamically.
func (e *Engine) SetConfig(cfg policy.MitigationConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg = cfg
}

// SetProcRoot allows overriding /proc for testing.
func (e *Engine) SetProcRoot(root string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.procRoot = root
}

// SetCgroupRoot allows overriding /sys/fs/cgroup for testing.
func (e *Engine) SetCgroupRoot(root string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cgroupV2Root = root
}

// SetBootOffsetNS overrides the monotonic-to-boottime offset (for testing).
func (e *Engine) SetBootOffsetNS(offset int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bootOffsetNS = offset
}

// SetCgroupInodeFunc overrides cgroup inode lookup for unit testing.
func (e *Engine) SetCgroupInodeFunc(fn func(cgroupPath string) (uint64, error)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cgroupInodeFn = fn
}

// SetPidfdFuncs overrides pidfd lifecycle helpers for unit testing.
func (e *Engine) SetPidfdFuncs(
	openFn func(pid int) (int, error),
	sigFn func(pidfd int, sig syscall.Signal) error,
	closeFn func(fd int) error,
) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.openPidfdFn = openFn
	e.pidfdSignalFn = sigFn
	e.closeFdFn = closeFn
}

// OnMitigation registers an audit callback.
func (e *Engine) OnMitigation(cb func(record *Record)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onMitigation = append(e.onMitigation, cb)
}

// SetKillFunc allows overriding syscall.Kill for unit testing.
func (e *Engine) SetKillFunc(fn func(pid int, sig syscall.Signal) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.killFunc = fn
}

// SetFreezeFunc allows overriding cgroup freeze for unit testing.
func (e *Engine) SetFreezeFunc(fn func(cgroupPath string) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.freezeFunc = fn
}

// SetCgroupKillFunc allows overriding cgroup kill for unit testing.
func (e *Engine) SetCgroupKillFunc(fn func(cgroupPath string) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cgroupKillFn = fn
}

func commMatches(procComm, expectedComm string) bool {
	if expectedComm == "" {
		return true
	}
	if procComm == expectedComm {
		return true
	}
	// Linux TASK_COMM_LEN is 16 bytes (15 chars + NUL).
	if len(expectedComm) > 15 && procComm == expectedComm[:15] {
		return true
	}
	return false
}

func readProcStatusInfo(statusPath string) (comm string, rootNSTGID uint32, hasNSTGID bool, err error) {
	f, err := os.Open(statusPath)
	if err != nil {
		return "", 0, false, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Name:") {
			comm = strings.TrimSpace(line[5:])
		} else if strings.HasPrefix(line, "NStgid:") {
			fields := strings.Fields(line[7:])
			if len(fields) > 0 {
				if v, pErr := strconv.ParseUint(fields[0], 10, 32); pErr == nil {
					rootNSTGID = uint32(v)
					hasNSTGID = true
				}
			}
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return "", 0, false, scanErr
	}
	return comm, rootNSTGID, hasNSTGID, nil
}

// TranslateRootTGID scans procRoot for a process whose root NStgid and comm match.
// Fails closed by returning 0 and an error when no verified match is found.
func (e *Engine) TranslateRootTGID(rootTGID uint32, expectedComm string) (int, error) {
	if rootTGID <= 1 {
		return 0, fmt.Errorf("refusing to translate invalid or init root TGID %d", rootTGID)
	}

	entries, err := os.ReadDir(e.procRoot)
	if err != nil {
		return 0, fmt.Errorf("reading procRoot %s: %w", e.procRoot, err)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		localPID, err := strconv.Atoi(entry.Name())
		if err != nil || localPID <= 1 {
			continue
		}

		statusPath := filepath.Join(e.procRoot, entry.Name(), "status")
		procComm, nstgid, hasNSTGID, err := readProcStatusInfo(statusPath)
		if err != nil || !hasNSTGID {
			continue
		}
		if nstgid == rootTGID && commMatches(procComm, expectedComm) {
			return localPID, nil
		}
	}

	return 0, fmt.Errorf("no matching process found in %s for root TGID %d (comm=%q)", e.procRoot, rootTGID, expectedComm)
}

func (e *Engine) verifyProcStartTime(procDir string, expectedStartNS uint64) error {
	if expectedStartNS == 0 {
		return fmt.Errorf("expected start time is zero")
	}

	data, err := os.ReadFile(filepath.Join(procDir, "stat"))
	if err != nil {
		return fmt.Errorf("reading stat: %w", err)
	}

	content := string(data)
	lastParen := strings.LastIndexByte(content, ')')
	if lastParen == -1 || lastParen+1 >= len(content) {
		return fmt.Errorf("malformed proc stat")
	}

	fields := strings.Fields(content[lastParen+1:])
	// Field 22 in proc(5) is starttime; after PID (1) and (comm) (2), state (3) is index 0, so index 19 is starttime.
	if len(fields) <= 19 {
		return fmt.Errorf("stat missing starttime field")
	}

	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return fmt.Errorf("parsing starttime ticks: %w", err)
	}

	// USER_HZ is 100 on Linux (10ms per tick = 10,000,000 ns).
	procStartNS := ticks * 10_000_000
	// /proc/<pid>/stat starttime uses monotonic boottime on Linux >= 5.5; subtract bootOffsetNS
	// (CLOCK_BOOTTIME - CLOCK_MONOTONIC) so start_time (CLOCK_MONOTONIC) comparisons stay strict after suspend.
	adjusted := int64(procStartNS) - e.bootOffsetNS
	if adjusted <= 0 {
		return fmt.Errorf("process start time invalid after boottime adjustment (proc_ns=%d offset=%d)", procStartNS, e.bootOffsetNS)
	}
	const toleranceNS = uint64(100_000_000) // 100ms tolerance for 10ms tick quantization
	if absDiffU64(uint64(adjusted), expectedStartNS) <= toleranceNS {
		return nil
	}

	return fmt.Errorf("process start time mismatch (proc_ticks=%d proc_mono_ns=%d expected_ns=%d)", ticks, adjusted, expectedStartNS)
}

func absDiffU64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

func readProcUnifiedCgroup(procDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(procDir, "cgroup"))
	if err != nil {
		return "", fmt.Errorf("reading cgroup: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(fields) == 3 && fields[0] == "0" {
			return fields[2], nil
		}
	}
	return "", fmt.Errorf("unified v2 cgroup entry missing")
}

func (e *Engine) verifyProcessInstance(localPID int, ev *telemetry.SecurityEvent) (string, error) {
	procDir := filepath.Join(e.procRoot, strconv.Itoa(localPID))

	procComm, nstgid, hasNSTGID, err := readProcStatusInfo(filepath.Join(procDir, "status"))
	if err != nil {
		return "", fmt.Errorf("verifying status for PID %d: %w", localPID, err)
	}
	if !hasNSTGID || nstgid != ev.TGID {
		return "", fmt.Errorf("PID %d root NStgid mismatch: got %d, expected %d", localPID, nstgid, ev.TGID)
	}
	if !commMatches(procComm, ev.Comm) {
		return "", fmt.Errorf("PID %d comm mismatch: got %q, expected %q", localPID, procComm, ev.Comm)
	}

	if err := e.verifyProcStartTime(procDir, ev.StartTimeNS); err != nil {
		return "", fmt.Errorf("PID %d start time check failed: %w", localPID, err)
	}

	relCgroup, err := readProcUnifiedCgroup(procDir)
	if err != nil {
		return "", fmt.Errorf("PID %d cgroup check failed: %w", localPID, err)
	}
	if ev.CgroupPath != "" && relCgroup != ev.CgroupPath {
		return "", fmt.Errorf("PID %d cgroup path mismatch: got %q, expected %q", localPID, relCgroup, ev.CgroupPath)
	}

	cgFullPath := filepath.Join(e.cgroupV2Root, strings.TrimPrefix(relCgroup, "/"))
	ino, err := e.cgroupInodeFn(cgFullPath)
	if err != nil {
		return "", fmt.Errorf("stating cgroup %s: %w", cgFullPath, err)
	}
	if ino != ev.CgroupID {
		return "", fmt.Errorf("PID %d cgroup inode mismatch: got %d, expected %d", localPID, ino, ev.CgroupID)
	}

	return cgFullPath, nil
}

func (e *Engine) isTargetAllowed(containerID, containerName string) bool {
	if len(e.cfg.AllowedTargets) == 0 {
		return false
	}
	for _, allowed := range e.cfg.AllowedTargets {
		a := strings.TrimSpace(allowed)
		if a == "" || strings.EqualFold(a, "host") || a == "*" {
			continue
		}
		if (containerName != "" && a == containerName) || (containerID != "" && a == containerID) {
			return true
		}
	}
	return false
}

// Execute evaluates the alert's requested mitigation action and executes containment.
func (e *Engine) Execute(alert *detection.Alert) *Record {
	if alert == nil || alert.Event == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	ev := alert.Event
	action := Action(alert.MitigationAction)
	if action == "" {
		action = Action(e.cfg.DefaultAction)
	}
	if action == "" {
		action = ActionAlert
	}

	record := &Record{
		ID:            fmt.Sprintf("MIT-%d-%s", ev.SeqNum, alert.RuleID),
		Timestamp:     time.Now(),
		AlertID:       alert.ID,
		RuleID:        alert.RuleID,
		ActionTaken:   action,
		Mode:          e.cfg.Mode,
		ContainerID:   ev.ContainerID,
		ContainerName: ev.ContainerName,
		Runtime:       ev.Runtime,
		NodeName:      ev.NodeName,
		Namespace:     ev.Namespace,
		PodName:       ev.PodName,
		PodUID:        ev.PodUID,
		Tenant:        ev.Tenant,
		CgroupID:      ev.CgroupID,
		TGID:          ev.TGID,
		Comm:          ev.Comm,
		Filename:      ev.Filename,
		Success:       false,
		Message:       "Audit alert recorded",
	}

	// Guardrail 1: Never mitigate host processes or root cgroup
	if ev.State == telemetry.AttributionHostConfirmed || ev.ContainerID == "host" || ev.CgroupID <= 1 {
		record.Message = "Mitigation skipped: host-confirmed process is protected by safety guardrail"
		e.dispatch(record)
		return record
	}

	// Validate action enum (fail closed on unknown action)
	switch action {
	case ActionAlert, ActionKill, ActionFreeze, ActionQuarantine:
	default:
		record.Message = fmt.Sprintf("Mitigation refused: unknown mitigation action %q", action)
		e.dispatch(record)
		return record
	}

	// Guardrail 2: Audit-only default & Gate G0 development stage lock — active kill/freeze/quarantine/cgroup.kill remain disabled.
	if !e.activeContainmentEnabled {
		record.Mode = "audit"
		record.Success = true
		record.Message = fmt.Sprintf("Audit logged (recommended_action: %s; active containment disabled for Gate G0 audit-only stage)", action)
		e.dispatch(record)
		return record
	}
	if !e.cfg.Enabled || e.cfg.Mode != "enforce" || action == ActionAlert {
		record.Success = true
		record.Message = fmt.Sprintf("Audit logged (action: %s, mode: %s)", action, e.cfg.Mode)
		e.dispatch(record)
		return record
	}

	// Guardrail 3: Deny unresolved, pending, stale, or incomplete runtime identities in enforce mode
	if ev.State != telemetry.AttributionResolved {
		record.Message = fmt.Sprintf("Mitigation denied: event attribution state is %s (must be RESOLVED)", ev.State)
		e.dispatch(record)
		return record
	}
	if ev.ContainerID == "" || ev.CgroupID <= 1 {
		record.Message = "Mitigation denied: missing verified container or cgroup identity"
		e.dispatch(record)
		return record
	}
	if action == ActionKill && (ev.TGID <= 1 || ev.StartTimeNS == 0 || ev.StartTimeEstimated) {
		record.Message = "Mitigation denied: incomplete or estimated process instance identity (TGID/StartTimeNS)"
		e.dispatch(record)
		return record
	}

	// Guardrail 4: Explicit disposable-target allowlist check (fail-closed)
	if !e.isTargetAllowed(ev.ContainerID, ev.ContainerName) {
		record.Message = fmt.Sprintf("Mitigation denied: container %q (%s) is not in explicit allowed_targets allowlist", ev.ContainerName, ev.ContainerID)
		e.dispatch(record)
		return record
	}

	// Check cooldown per container+rule+tgid to avoid flapping
	cooldownKey := fmt.Sprintf("%s:%s:%d", ev.ContainerID, alert.RuleID, ev.TGID)
	if last, exists := e.cooldowns[cooldownKey]; exists && e.cfg.Cooldown > 0 {
		if time.Since(last) < e.cfg.Cooldown {
			record.Message = fmt.Sprintf("Mitigation skipped: in cooldown period (elapsed %v < %v)", time.Since(last), e.cfg.Cooldown)
			e.dispatch(record)
			return record
		}
	}
	e.cooldowns[cooldownKey] = time.Now()

	// Enforce verified containment
	switch action {
	case ActionKill:
		localPID, err := e.TranslateRootTGID(ev.TGID, ev.Comm)
		if err == nil {
			record.LocalPID = localPID
			pidfd, pErr := e.openPidfdFn(localPID)
			if pErr == nil {
				if _, vErr := e.verifyProcessInstance(localPID, ev); vErr != nil {
					err = vErr
				} else {
					err = e.pidfdSignalFn(pidfd, syscall.SIGKILL)
				}
				_ = e.closeFdFn(pidfd)
			} else {
				// Fail closed without numerical kill(2) fallback: without pidfd, PID reuse races cannot be prevented atomically.
				err = fmt.Errorf("pidfd_open(%d) unavailable (%w); refusing unsafe numerical PID signaling", localPID, pErr)
			}
		}

		if err == nil {
			record.Success = true
			record.Message = fmt.Sprintf("Verified process TGID %d (local PID %d, cgroup %d) terminated with SIGKILL", ev.TGID, record.LocalPID, ev.CgroupID)
		} else {
			// Fail closed: failed process identity verification or pidfd failure must NEVER cause an alternative destructive action (such as whole-cgroup kill).
			record.Message = fmt.Sprintf("Fail-closed: target process TGID %d verification/kill failed (%v); no alternative destructive action executed", ev.TGID, err)
		}

	case ActionFreeze, ActionQuarantine:
		cgPath, cgErr := e.resolveVerifiedCgroupPath(ev)
		if cgErr != nil {
			record.Message = fmt.Sprintf("Cgroup freeze refused: %v", cgErr)
			break
		}
		if err := e.freezeFunc(cgPath); err != nil {
			record.Message = fmt.Sprintf("Failed to freeze verified container cgroup %s: %v", cgPath, err)
		} else {
			record.Success = true
			record.Message = fmt.Sprintf("Successfully froze verified container %s cgroup (%s, inode %d) via cgroup.freeze", ev.ContainerName, cgPath, ev.CgroupID)
		}
	}

	e.dispatch(record)
	return record
}

func (e *Engine) dispatch(rec *Record) {
	for _, cb := range e.onMitigation {
		cb(rec)
	}
}

func (e *Engine) defaultFreeze(cgroupPath string) error {
	freezeFile := filepath.Join(cgroupPath, "cgroup.freeze")
	return os.WriteFile(freezeFile, []byte("1\n"), 0644)
}

func (e *Engine) defaultCgroupKill(cgroupPath string) error {
	killFile := filepath.Join(cgroupPath, "cgroup.kill")
	return os.WriteFile(killFile, []byte("1\n"), 0644)
}

// resolveVerifiedCgroupPath returns a cgroup directory ONLY if its current inode matches ev.CgroupID.
func (e *Engine) resolveVerifiedCgroupPath(ev *telemetry.SecurityEvent) (string, error) {
	if ev.CgroupID <= 1 || ev.ContainerID == "" || ev.ContainerID == "host" {
		return "", fmt.Errorf("invalid cgroup or container identity")
	}

	var candidates []string
	if ev.CgroupPath != "" {
		candidates = append(candidates, filepath.Join(e.cgroupV2Root, strings.TrimPrefix(ev.CgroupPath, "/")))
	}
	candidates = append(candidates,
		filepath.Join(e.cgroupV2Root, "system.slice", fmt.Sprintf("docker-%s.scope", ev.ContainerID)),
		filepath.Join(e.cgroupV2Root, "docker", ev.ContainerID),
		filepath.Join(e.cgroupV2Root, ev.ContainerID),
	)

	seen := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		clean := filepath.Clean(c)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		ino, err := e.cgroupInodeFn(clean)
		if err == nil && ino == ev.CgroupID {
			return clean, nil
		}
	}

	return "", fmt.Errorf("no cgroup path verified against expected inode %d for container %s", ev.CgroupID, ev.ContainerID)
}
