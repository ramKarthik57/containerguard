package mitigation

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/telemetry"
)

func setupMockProcAndCgroup(t *testing.T, localPID int, rootTGID uint32, comm string, startTicks uint64, cgroupRel string) (procRoot string, cgRoot string, cgInode uint64) {
	t.Helper()
	procRoot = t.TempDir()
	cgRoot = t.TempDir()

	cgFull := filepath.Join(cgRoot, stringsTrimLeadingSlash(cgroupRel))
	if err := os.MkdirAll(cgFull, 0755); err != nil {
		t.Fatalf("MkdirAll cgroup failed: %v", err)
	}
	info, err := os.Stat(cgFull)
	if err != nil {
		t.Fatalf("Stat cgroup failed: %v", err)
	}
	statT, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("failed to get Stat_t")
	}
	cgInode = statT.Ino

	if localPID > 0 {
		procDir := filepath.Join(procRoot, fmt.Sprintf("%d", localPID))
		if err := os.MkdirAll(procDir, 0755); err != nil {
			t.Fatalf("MkdirAll proc failed: %v", err)
		}
		statusContent := fmt.Sprintf("Name:\t%s\nNStgid:\t%d\t%d\n", comm, rootTGID, localPID)
		if err := os.WriteFile(filepath.Join(procDir, "status"), []byte(statusContent), 0644); err != nil {
			t.Fatalf("WriteFile status failed: %v", err)
		}
		// Build minimal valid /proc/<pid>/stat where starttime is field 22 (19th after '(comm)')
		statContent := fmt.Sprintf("%d (%s) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n", localPID, comm, startTicks)
		if err := os.WriteFile(filepath.Join(procDir, "stat"), []byte(statContent), 0644); err != nil {
			t.Fatalf("WriteFile stat failed: %v", err)
		}
		cgContent := fmt.Sprintf("0::%s\n", cgroupRel)
		if err := os.WriteFile(filepath.Join(procDir, "cgroup"), []byte(cgContent), 0644); err != nil {
			t.Fatalf("WriteFile cgroup failed: %v", err)
		}
	}
	return procRoot, cgRoot, cgInode
}

func stringsTrimLeadingSlash(p string) string {
	for len(p) > 0 && p[0] == '/' {
		p = p[1:]
	}
	return p
}

func TestMitigationActiveContainmentDisabledInCurrentStage(t *testing.T) {
	cgRel := "/system.slice/docker-cont-g0.scope"
	procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 42, 99999, "bad_tool", 100, cgRel)

	// Default NewEngine MUST disable active containment even if Mode="enforce" and target is allowlisted!
	engine := NewEngine(policy.MitigationConfig{
		Enabled:                   true,
		Mode:                      "enforce",
		DefaultAction:             "kill",
		AllowCgroupKillEscalation: true,
		AllowedTargets:            []string{"g0-lab"},
	})
	if engine.ActiveContainmentEnabled() {
		t.Fatalf("NewEngine must disable active containment by default for Gate G0 audit-only stage")
	}
	engine.SetProcRoot(procRoot)
	engine.SetCgroupRoot(cgRoot)
	engine.SetBootOffsetNS(0)

	acted := false
	engine.SetKillFunc(func(pid int, sig syscall.Signal) error { acted = true; return nil })
	engine.SetPidfdFuncs(
		func(pid int) (int, error) { acted = true; return 1, nil },
		func(pidfd int, sig syscall.Signal) error { acted = true; return nil },
		func(fd int) error { return nil },
	)
	engine.SetFreezeFunc(func(cgroupPath string) error { acted = true; return nil })
	engine.SetCgroupKillFunc(func(cgroupPath string) error { acted = true; return nil })

	for _, action := range []string{"kill", "freeze", "quarantine"} {
		rec := engine.Execute(&detection.Alert{
			ID:               "ALERT-STAGE-" + action,
			RuleID:           "CG-RULE-001",
			MitigationAction: action,
			Event: &telemetry.SecurityEvent{
				State:         telemetry.AttributionResolved,
				SeqNum:        50,
				TGID:          99999,
				StartTimeNS:   1_000_000_000,
				CgroupID:      cgInode,
				CgroupPath:    cgRel,
				ContainerID:   "cont-g0",
				ContainerName: "g0-lab",
				Comm:          "bad_tool",
			},
		})
		if acted {
			t.Fatalf("action %s executed active containment despite Gate G0 audit-only stage lock!", action)
		}
		if rec == nil || rec.Mode != "audit" || !rec.Success {
			t.Fatalf("expected safe audit record for action=%s, got %+v", action, rec)
		}
	}
}

func TestMitigationAuditMode(t *testing.T) {
	cfg := policy.MitigationConfig{
		Enabled:        true,
		Mode:           "audit",
		DefaultAction:  "kill",
		Cooldown:       1 * time.Second,
		AllowedTargets: []string{"bad-container"},
	}
	engine := NewEngine(cfg)
	engine.SetActiveContainmentEnabledForG4Verification(true)

	killed := false
	engine.SetKillFunc(func(pid int, sig syscall.Signal) error {
		killed = true
		return nil
	})
	engine.SetPidfdFuncs(
		func(pid int) (int, error) { killed = true; return 10, nil },
		func(pidfd int, sig syscall.Signal) error { killed = true; return nil },
		func(fd int) error { return nil },
	)

	ev := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		SeqNum:        100,
		TGID:          5555,
		StartTimeNS:   1_000_000_000,
		CgroupID:      500,
		ContainerID:   "cont-bad",
		ContainerName: "bad-container",
		Filename:      "/usr/bin/nsenter",
	}

	alert := &detection.Alert{
		ID:               "ALERT-100-CG-RULE-001",
		RuleID:           "CG-RULE-001",
		MitigationAction: "kill",
		Event:            ev,
	}

	rec := engine.Execute(alert)
	if rec == nil {
		t.Fatalf("expected non-nil mitigation record")
	}
	if killed {
		t.Errorf("process should NOT be killed in audit mode")
	}
	if rec.ActionTaken != ActionKill {
		t.Errorf("expected ActionKill, got %s", rec.ActionTaken)
	}
	if rec.Mode != "audit" {
		t.Errorf("expected audit mode, got %s", rec.Mode)
	}
	if !rec.Success {
		t.Errorf("expected audit log Success=true, got false: %s", rec.Message)
	}
}

func TestMitigationFailClosedNonEnforceModes(t *testing.T) {
	for _, badMode := range []string{"", "ENFORCE", "permissive", "enforce-dry", "dry-run"} {
		engine := NewEngine(policy.MitigationConfig{
			Enabled:        true,
			Mode:           badMode,
			DefaultAction:  "kill",
			AllowedTargets: []string{"ns-container"},
		})
		engine.SetActiveContainmentEnabledForG4Verification(true)
		signaled := false
		engine.SetPidfdFuncs(
			func(pid int) (int, error) { signaled = true; return 1, nil },
			func(pidfd int, sig syscall.Signal) error { signaled = true; return nil },
			func(fd int) error { return nil },
		)
		engine.SetCgroupKillFunc(func(cgroupPath string) error { signaled = true; return nil })
		engine.SetFreezeFunc(func(cgroupPath string) error { signaled = true; return nil })

		rec := engine.Execute(&detection.Alert{
			ID:               "ALERT-MODE",
			RuleID:           "CG-RULE-001",
			MitigationAction: "kill",
			Event: &telemetry.SecurityEvent{
				State:         telemetry.AttributionResolved,
				SeqNum:        10,
				TGID:          99999,
				StartTimeNS:   1_000_000_000,
				CgroupID:      500,
				ContainerID:   "cont-ns",
				ContainerName: "ns-container",
			},
		})
		if signaled {
			t.Fatalf("mode %q MUST NOT trigger active containment", badMode)
		}
		if rec == nil || !rec.Success {
			t.Fatalf("expected safe audit record for non-enforce mode %q, got %+v", badMode, rec)
		}
	}
}

func TestMitigationPIDNamespaceTranslation(t *testing.T) {
	cgRel := "/system.slice/docker-cont-ns.scope"
	procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 42, 99999, "bad_tool", 100, cgRel)

	cfg := policy.MitigationConfig{
		Enabled:        true,
		Mode:           "enforce",
		DefaultAction:  "kill",
		AllowedTargets: []string{"ns-container"},
	}
	engine := NewEngine(cfg)
	engine.SetActiveContainmentEnabledForG4Verification(true)
	engine.SetProcRoot(procRoot)
	engine.SetCgroupRoot(cgRoot)
	engine.SetBootOffsetNS(0)

	var numericalKilled bool
	var openedPID int
	var signaledFD int
	engine.SetKillFunc(func(pid int, sig syscall.Signal) error {
		numericalKilled = true
		return nil
	})
	engine.SetPidfdFuncs(
		func(pid int) (int, error) {
			openedPID = pid
			return 88, nil
		},
		func(pidfd int, sig syscall.Signal) error {
			signaledFD = pidfd
			return nil
		},
		func(fd int) error { return nil },
	)

	ev := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		SeqNum:        105,
		TGID:          99999, // Root TGID from eBPF
		StartTimeNS:   1_000_000_000,
		CgroupID:      cgInode,
		CgroupPath:    cgRel,
		ContainerID:   "cont-ns",
		ContainerName: "ns-container",
		Filename:      "/tmp/bad_tool",
		Comm:          "bad_tool",
	}

	alert := &detection.Alert{
		ID:               "ALERT-105-CG-RULE-002",
		RuleID:           "CG-RULE-002",
		MitigationAction: "kill",
		Event:            ev,
	}

	rec := engine.Execute(alert)
	if !rec.Success {
		t.Fatalf("expected mitigation success after translation, got failure: %s", rec.Message)
	}
	if rec.LocalPID != 42 || openedPID != 42 || signaledFD != 88 {
		t.Errorf("expected translated LocalPID=42 via pidfd 88, got LocalPID=%d opened=%d signaledFD=%d", rec.LocalPID, openedPID, signaledFD)
	}
	if numericalKilled {
		t.Errorf("numerical kill(2) must NEVER be invoked when pidfd is used")
	}
}

func TestMitigationPidfdUnavailableFailsClosedWithoutNumericalKill(t *testing.T) {
	cgRel := "/system.slice/docker-cont-enosys.scope"
	procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 42, 99999, "bad_tool", 100, cgRel)

	engine := NewEngine(policy.MitigationConfig{
		Enabled:                   true,
		Mode:                      "enforce",
		DefaultAction:             "kill",
		AllowCgroupKillEscalation: true,
		AllowedTargets:            []string{"ns-container"},
	})
	engine.SetActiveContainmentEnabledForG4Verification(true)
	engine.SetProcRoot(procRoot)
	engine.SetCgroupRoot(cgRoot)
	engine.SetBootOffsetNS(0)

	acted := false
	engine.SetKillFunc(func(pid int, sig syscall.Signal) error { acted = true; return nil })
	engine.SetCgroupKillFunc(func(cgroupPath string) error { acted = true; return nil })
	engine.SetPidfdFuncs(
		func(pid int) (int, error) { return -1, syscall.ENOSYS },
		func(pidfd int, sig syscall.Signal) error { acted = true; return nil },
		func(fd int) error { return nil },
	)

	rec := engine.Execute(&detection.Alert{
		ID:               "ALERT-ENOSYS",
		RuleID:           "CG-RULE-002",
		MitigationAction: "kill",
		Event: &telemetry.SecurityEvent{
			State:         telemetry.AttributionResolved,
			SeqNum:        108,
			TGID:          99999,
			StartTimeNS:   1_000_000_000,
			CgroupID:      cgInode,
			CgroupPath:    cgRel,
			ContainerID:   "cont-enosys",
			ContainerName: "ns-container",
			Comm:          "bad_tool",
		},
	})
	if acted {
		t.Fatalf("ENOSYS must fail closed without numerical kill or alternative cgroup.kill!")
	}
	if rec.Success {
		t.Fatalf("expected ENOSYS without pidfd to fail closed, got Success=true: %s", rec.Message)
	}
}

func TestMitigationBoottimeOffsetPreventsCollision(t *testing.T) {
	cgRel := "/system.slice/docker-cont-sleep.scope"
	procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 45, 5050, "worker", 51000, cgRel)

	engine := NewEngine(policy.MitigationConfig{
		Enabled:        true,
		Mode:           "enforce",
		DefaultAction:  "kill",
		AllowedTargets: []string{"sleep-lab"},
	})
	engine.SetActiveContainmentEnabledForG4Verification(true)
	engine.SetProcRoot(procRoot)
	engine.SetCgroupRoot(cgRoot)
	engine.SetBootOffsetNS(500 * 1_000_000_000)

	signaled := false
	engine.SetPidfdFuncs(
		func(pid int) (int, error) { return 11, nil },
		func(pidfd int, sig syscall.Signal) error { signaled = true; return nil },
		func(fd int) error { return nil },
	)

	rec := engine.Execute(&detection.Alert{
		ID:               "ALERT-BOOTOFFSET",
		RuleID:           "CG-RULE-002",
		MitigationAction: "kill",
		Event: &telemetry.SecurityEvent{
			State:         telemetry.AttributionResolved,
			SeqNum:        109,
			TGID:          5050,
			StartTimeNS:   510 * 1_000_000_000,
			CgroupID:      cgInode,
			CgroupPath:    cgRel,
			ContainerID:   "cont-sleep",
			ContainerName: "sleep-lab",
			Comm:          "worker",
		},
	})
	if signaled || rec.Success {
		t.Fatalf("pre-sleep process colliding with post-sleep monotonic timestamp MUST be rejected; rec=%+v", rec)
	}
}

func TestMitigationPidfdUsedAndTOCTOUCaught(t *testing.T) {
	cgRel := "/system.slice/docker-cont-pidfd.scope"
	procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 77, 8888, "dropper", 200, cgRel)

	engine := NewEngine(policy.MitigationConfig{
		Enabled:                   true,
		Mode:                      "enforce",
		DefaultAction:             "kill",
		AllowCgroupKillEscalation: true,
		AllowedTargets:            []string{"disposable-lab"},
	})
	engine.SetActiveContainmentEnabledForG4Verification(true)
	engine.SetProcRoot(procRoot)
	engine.SetCgroupRoot(cgRoot)
	engine.SetBootOffsetNS(0)

	pidfdSignaled := false
	closedFd := false
	cgKilled := false
	engine.SetCgroupKillFunc(func(cgroupPath string) error { cgKilled = true; return nil })
	engine.SetPidfdFuncs(
		func(pid int) (int, error) {
			if pid != 77 {
				t.Fatalf("expected pidfd_open on translated PID 77, got %d", pid)
			}
			return 55, nil
		},
		func(pidfd int, sig syscall.Signal) error {
			if pidfd == 55 && sig == syscall.SIGKILL {
				pidfdSignaled = true
			}
			return nil
		},
		func(fd int) error {
			if fd == 55 {
				closedFd = true
			}
			return nil
		},
	)

	ev := &telemetry.SecurityEvent{
		State:         telemetry.AttributionResolved,
		SeqNum:        110,
		TGID:          8888,
		StartTimeNS:   2_000_000_000,
		CgroupID:      cgInode,
		CgroupPath:    cgRel,
		ContainerID:   "cont-pidfd",
		ContainerName: "disposable-lab",
		Comm:          "dropper",
	}
	rec := engine.Execute(&detection.Alert{ID: "A110", RuleID: "CG-RULE-002", MitigationAction: "kill", Event: ev})
	if !rec.Success || !pidfdSignaled || !closedFd {
		t.Fatalf("expected pidfd kill & close to succeed, got rec=%+v signaled=%v closed=%v", rec, pidfdSignaled, closedFd)
	}

	// Simulate TOCTOU PID recycling right as pidfd_open runs: neither pidfdSignal NOR cgroupKill may execute!
	pidfdSignaled = false
	closedFd = false
	cgKilled = false
	engine.SetPidfdFuncs(
		func(pid int) (int, error) {
			statPath := filepath.Join(procRoot, "77", "stat")
			_ = os.WriteFile(statPath, []byte("77 (dropper) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 99999 0 0\n"), 0644)
			return 56, nil
		},
		func(pidfd int, sig syscall.Signal) error {
			pidfdSignaled = true
			return nil
		},
		func(fd int) error {
			closedFd = true
			return nil
		},
	)
	ev.SeqNum = 111
	rec2 := engine.Execute(&detection.Alert{ID: "A111", RuleID: "CG-RULE-002", MitigationAction: "kill", Event: ev})
	if rec2.Success || pidfdSignaled || cgKilled || !closedFd {
		t.Fatalf("expected TOCTOU reuse to fail closed without cgroup.kill; rec2=%+v signaled=%v cgKilled=%v closed=%v", rec2, pidfdSignaled, cgKilled, closedFd)
	}
}

func TestMitigationPIDCollisionReuseAndCgroupReplacementRejected(t *testing.T) {
	cgRel := "/system.slice/docker-cont-victim.scope"

	t.Run("start_time_mismatch_pid_reuse", func(t *testing.T) {
		procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 50, 7000, "exploit", 900, cgRel)
		engine := NewEngine(policy.MitigationConfig{
			Enabled:                   true,
			Mode:                      "enforce",
			DefaultAction:             "kill",
			AllowCgroupKillEscalation: true,
			AllowedTargets:            []string{"disposable"},
		})
		engine.SetActiveContainmentEnabledForG4Verification(true)
		engine.SetProcRoot(procRoot)
		engine.SetCgroupRoot(cgRoot)
		engine.SetBootOffsetNS(0)

		signaled := false
		engine.SetKillFunc(func(pid int, sig syscall.Signal) error { signaled = true; return nil })
		engine.SetPidfdFuncs(
			func(pid int) (int, error) { return 9, nil },
			func(pidfd int, sig syscall.Signal) error { signaled = true; return nil },
			func(fd int) error { return nil },
		)
		engine.SetCgroupKillFunc(func(cgroupPath string) error { signaled = true; return nil })

		rec := engine.Execute(&detection.Alert{
			ID:               "A-REUSE",
			RuleID:           "CG-RULE-002",
			MitigationAction: "kill",
			Event: &telemetry.SecurityEvent{
				State:         telemetry.AttributionResolved,
				SeqNum:        201,
				TGID:          7000,
				StartTimeNS:   1_000_000_000,
				CgroupID:      cgInode,
				CgroupPath:    cgRel,
				ContainerID:   "cont-victim",
				ContainerName: "disposable",
				Comm:          "exploit",
			},
		})
		if signaled || rec.Success {
			t.Fatalf("PID reuse (start time mismatch) MUST fail closed without cgroup fallback, got rec=%+v signaled=%v", rec, signaled)
		}
	})

	t.Run("comm_mismatch_collision", func(t *testing.T) {
		procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 51, 7001, "postgres", 100, cgRel)
		engine := NewEngine(policy.MitigationConfig{
			Enabled:                   true,
			Mode:                      "enforce",
			DefaultAction:             "kill",
			AllowCgroupKillEscalation: true,
			AllowedTargets:            []string{"disposable"},
		})
		engine.SetActiveContainmentEnabledForG4Verification(true)
		engine.SetProcRoot(procRoot)
		engine.SetCgroupRoot(cgRoot)
		engine.SetBootOffsetNS(0)

		signaled := false
		engine.SetCgroupKillFunc(func(cgroupPath string) error { signaled = true; return nil })
		engine.SetPidfdFuncs(
			func(pid int) (int, error) { signaled = true; return 9, nil },
			func(pidfd int, sig syscall.Signal) error { signaled = true; return nil },
			func(fd int) error { return nil },
		)

		rec := engine.Execute(&detection.Alert{
			ID:               "A-COMM",
			RuleID:           "CG-RULE-002",
			MitigationAction: "kill",
			Event: &telemetry.SecurityEvent{
				State:         telemetry.AttributionResolved,
				SeqNum:        202,
				TGID:          7001,
				StartTimeNS:   1_000_000_000,
				CgroupID:      cgInode,
				CgroupPath:    cgRel,
				ContainerID:   "cont-victim",
				ContainerName: "disposable",
				Comm:          "malicious.sh",
			},
		})
		if signaled || rec.Success {
			t.Fatalf("comm mismatch MUST fail closed without cgroup fallback, got rec=%+v signaled=%v", rec, signaled)
		}
	})

	t.Run("exited_process_never_triggers_alternative_cgroup_kill", func(t *testing.T) {
		procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 0, 7002, "", 0, cgRel)
		engine := NewEngine(policy.MitigationConfig{
			Enabled:                   true,
			Mode:                      "enforce",
			DefaultAction:             "kill",
			AllowCgroupKillEscalation: true, // even if true, failed process verification MUST NOT trigger alternative destructive action!
			AllowedTargets:            []string{"disposable"},
		})
		engine.SetActiveContainmentEnabledForG4Verification(true)
		engine.SetProcRoot(procRoot)
		engine.SetCgroupRoot(cgRoot)

		cgKilled := false
		engine.SetCgroupKillFunc(func(cgroupPath string) error { cgKilled = true; return nil })

		rec := engine.Execute(&detection.Alert{
			ID:               "A-EXIT",
			RuleID:           "CG-RULE-002",
			MitigationAction: "kill",
			Event: &telemetry.SecurityEvent{
				State:         telemetry.AttributionResolved,
				SeqNum:        203,
				TGID:          7002,
				StartTimeNS:   1_000_000_000,
				CgroupID:      cgInode,
				CgroupPath:    cgRel,
				ContainerID:   "cont-victim",
				ContainerName: "disposable",
				Comm:          "malicious.sh",
			},
		})
		if cgKilled || rec.Success {
			t.Fatalf("exited/unverified process must NEVER trigger alternative whole-cgroup kill, got rec=%+v cgKilled=%v", rec, cgKilled)
		}
	})

	t.Run("cgroup_replaced_inode_mismatch_rejected", func(t *testing.T) {
		procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 52, 7003, "nsenter", 100, cgRel)
		engine := NewEngine(policy.MitigationConfig{
			Enabled:                   true,
			Mode:                      "enforce",
			DefaultAction:             "freeze",
			AllowCgroupKillEscalation: true,
			AllowedTargets:            []string{"disposable"},
		})
		engine.SetActiveContainmentEnabledForG4Verification(true)
		engine.SetProcRoot(procRoot)
		engine.SetCgroupRoot(cgRoot)
		engine.SetBootOffsetNS(0)
		froze := false
		cgKilled := false
		engine.SetFreezeFunc(func(cgroupPath string) error { froze = true; return nil })
		engine.SetCgroupKillFunc(func(cgroupPath string) error { cgKilled = true; return nil })

		ev := &telemetry.SecurityEvent{
			State:         telemetry.AttributionResolved,
			SeqNum:        204,
			TGID:          7003,
			StartTimeNS:   1_000_000_000,
			CgroupID:      cgInode + 9999,
			CgroupPath:    cgRel,
			ContainerID:   "cont-victim",
			ContainerName: "disposable",
			Comm:          "nsenter",
		}
		recFreeze := engine.Execute(&detection.Alert{ID: "A-FRZ", RuleID: "CG-RULE-004", MitigationAction: "freeze", Event: ev})
		recKill := engine.Execute(&detection.Alert{ID: "A-CGK", RuleID: "CG-RULE-001", MitigationAction: "kill", Event: ev})
		if froze || cgKilled || recFreeze.Success || recKill.Success {
			t.Fatalf("replaced cgroup inode mismatch must block freeze and cgroup.kill; froze=%v cgKilled=%v", froze, cgKilled)
		}
	})
}

func TestMitigationDenyUnresolvedStaleAndNonAllowlisted(t *testing.T) {
	cgRel := "/system.slice/docker-cont-prod.scope"
	procRoot, cgRoot, cgInode := setupMockProcAndCgroup(t, 60, 7777, "nsenter", 100, cgRel)

	engine := NewEngine(policy.MitigationConfig{
		Enabled:                   true,
		Mode:                      "enforce",
		DefaultAction:             "kill",
		AllowCgroupKillEscalation: true,
		AllowedTargets:            []string{"cg-lab-only"},
	})
	engine.SetActiveContainmentEnabledForG4Verification(true)
	engine.SetProcRoot(procRoot)
	engine.SetCgroupRoot(cgRoot)
	engine.SetBootOffsetNS(0)

	acted := false
	engine.SetKillFunc(func(pid int, sig syscall.Signal) error { acted = true; return nil })
	engine.SetPidfdFuncs(
		func(pid int) (int, error) { acted = true; return 1, nil },
		func(pidfd int, sig syscall.Signal) error { acted = true; return nil },
		func(fd int) error { return nil },
	)
	engine.SetCgroupKillFunc(func(cgroupPath string) error { acted = true; return nil })
	engine.SetFreezeFunc(func(cgroupPath string) error { acted = true; return nil })

	recNonAllow := engine.Execute(&detection.Alert{
		ID:               "A-NONALLOW",
		RuleID:           "CG-RULE-001",
		MitigationAction: "kill",
		Event: &telemetry.SecurityEvent{
			State:         telemetry.AttributionResolved,
			SeqNum:        301,
			TGID:          7777,
			StartTimeNS:   1_000_000_000,
			CgroupID:      cgInode,
			CgroupPath:    cgRel,
			ContainerID:   "cont-prod",
			ContainerName: "cg-test-a",
			Comm:          "nsenter",
		},
	})
	if acted || recNonAllow.Success {
		t.Fatalf("non-allowlisted container cg-test-a MUST NOT be mitigated; rec=%+v acted=%v", recNonAllow, acted)
	}

	for _, badState := range []telemetry.AttributionState{
		telemetry.AttributionPending,
		telemetry.AttributionUnresolved,
		telemetry.AttributionStaleMapping,
		telemetry.AttributionHostConfirmed,
	} {
		recState := engine.Execute(&detection.Alert{
			ID:               "A-STATE",
			RuleID:           "CG-RULE-001",
			MitigationAction: "kill",
			Event: &telemetry.SecurityEvent{
				State:         badState,
				SeqNum:        302,
				TGID:          7777,
				StartTimeNS:   1_000_000_000,
				CgroupID:      cgInode,
				CgroupPath:    cgRel,
				ContainerID:   "cont-lab",
				ContainerName: "cg-lab-only",
				Comm:          "nsenter",
			},
		})
		if acted || recState.Success {
			t.Fatalf("state %s MUST NOT be mitigated; rec=%+v acted=%v", badState, recState, acted)
		}
	}
}

func TestMitigationHostGuardrail(t *testing.T) {
	cfg := policy.MitigationConfig{
		Enabled:        true,
		Mode:           "enforce",
		DefaultAction:  "kill",
		AllowedTargets: []string{"HOST"},
	}
	engine := NewEngine(cfg)
	engine.SetActiveContainmentEnabledForG4Verification(true)

	killed := false
	engine.SetKillFunc(func(pid int, sig syscall.Signal) error {
		killed = true
		return nil
	})
	engine.SetPidfdFuncs(
		func(pid int) (int, error) { killed = true; return 1, nil },
		func(pidfd int, sig syscall.Signal) error { killed = true; return nil },
		func(fd int) error { return nil },
	)

	hostEv := &telemetry.SecurityEvent{
		State:         telemetry.AttributionHostConfirmed,
		SeqNum:        102,
		TGID:          1,
		CgroupID:      1,
		ContainerID:   "host",
		ContainerName: "HOST",
	}

	alert := &detection.Alert{
		ID:               "ALERT-102-TEST",
		RuleID:           "CG-RULE-001",
		MitigationAction: "kill",
		Event:            hostEv,
	}

	rec := engine.Execute(alert)
	if killed {
		t.Errorf("HOST process must NEVER be killed by mitigation engine!")
	}
	if rec.Success {
		t.Errorf("expected success false due to host guardrail")
	}
}
