# ContainerGuard — Gate G0 Final Verification Report

**Date:** 2026-12-17  
**Gate Executed:** G0 — Baseline Preservation, Security Hardening, and Reproducibility (Final Audit Closure)  
**Target Local Branch:** `first-review` (commits `b9dd022`, `6857dcf`, and final closure commit recorded in `repo_integrity.txt`)  
**Base / Master Commit (Preserved Unmodified):** `e3834f619472e8cde84e4606bde3e292cd7ec0e9`  
**Frozen Phase I Milestone (Preserved Unmodified):** `b8f70f5f614a8927278ea031ff9c338791c40f01` (`milestone-50-percent-verified` tag object `fae8c6d9b4ed82d940056d935759fa60e6d3de6a`)

---

## 1. Environment & Toolchain Details

- **Kernel (`uname -a`):** `Linux LAPTOP-6M028ULJ 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 GNU/Linux`
- **Clock Verification (`CLOCK_MONOTONIC` vs `CLOCK_BOOTTIME`, `/proc/self/stat`):** `monotonic=1598.357s`, `boottime=1598.357s`, `offset=0.000s`, `CLK_TCK=100` (`proc_start=1598.340s`).
- **Go Compiler:** `go version go1.26.8 linux/amd64`
- **Clang / LLVM (eBPF):** `Ubuntu clang version 21.1.8 (6ubuntu1)`
- **Docker Engine:** `Docker version 29.9.3, build 5457199`
- **SQLite CLI:** `3.46.1 2024-08-13`

---

## 2. Baseline & Repository Integrity Preservation

- `master` and `origin/master` remain untouched at `e3834f619472e8cde84e4606bde3e292cd7ec0e9`.
- Frozen Phase I milestone tag `milestone-50-percent-verified` remains untouched at `b8f70f5f614a8927278ea031ff9c338791c40f01` (`55` commits behind `e3834f6`).
- Historical evidence directories (`docs/evidence/phase_f`, `phase_h`, `phase_h2`, `phase_i`, `phase_ii`) and tracked release artifacts (`bin/containerguard`, `bin/cg-top`, `bin/cg-web`, `bpf/execve_events.o`) remain unmodified relative to `e3834f6`.
- Hardened Gate G0 binaries are built into gitignored `build/bin/` and `build/bpf/`, and no public push, Kubernetes integration, or cloud deployment was performed.

---

## 3. Targeted Corrections Completed in Final Closure

| Requirement | Summary of Correction | Files |
| :--- | :--- | :--- |
| **1. Startup Audit Lock Across All Reloads** | Updated `loadAndValidatePolicy` so `auditLocked := (activePolicy.Mitigation.Mode != "enforce")` locks audit-only operation across all subsequent `SIGHUP` reloads even when no explicit `-mode audit` CLI flag is passed. Verified live without `-mode` flag and via unit test `TestDefaultAuditConfigRemainsLockedAcrossReloadWithoutCLIFlag`. | [cmd/containerguard/main.go](../cmd/containerguard/main.go), [cmd/containerguard/main_test.go](../cmd/containerguard/main_test.go) |
| **2. Stage-Disabled Active Containment & No Alternative Destructive Fallback** | Added `activeContainmentEnabled` (default `false` in `NewEngine`) so `kill`, `freeze`, `quarantine`, and whole-cgroup termination remain disabled during the Gate G0 audit-only stage regardless of YAML/config mode. Preserved `pidfd`/procfs/cgroup verification behind `SetActiveContainmentEnabledForG4Verification(true)` for Gate G4 testing, and removed the `cgroup.kill` fallback following failed process identity verification so failures never trigger an alternative destructive action. | [internal/mitigation/mitigation.go](../internal/mitigation/mitigation.go), [internal/mitigation/mitigation_test.go](../internal/mitigation/mitigation_test.go) |
| **3. Loopback-Only Web & Prometheus + Disabled Daemon Controls** | Set Prometheus default to `127.0.0.1:9115` and enforced `policy.ValidateLoopbackListenAddr` in both `policy.Validate` and `MultiSinkExporter.StartPrometheusServer`. Enforced loopback-only binding unconditionally in `cg-web` (`ValidateServerConfig`), removed `-allow-non-local`, disabled `/api/action/hot-reload` and `/api/action/daemon` (`403 Forbidden`), removed `pgrep` signaling, and removed secret token generation/logging from `cg-web`. | [configs/containerguard.yaml](../configs/containerguard.yaml), [internal/policy/policy.go](../internal/policy/policy.go), [internal/export/export.go](../internal/export/export.go), [cmd/cg-web/main.go](../cmd/cg-web/main.go), [cmd/cg-web/index.html](../cmd/cg-web/index.html) |
| **4. Immutable ID + Time-Window Simulation Correlation** | Replaced `container_name` lookup in `cmd/cg-web/main.go` with `queryObservedForContainerID(containerID, windowStart)` querying strictly by immutable 64-char `container_id` and timestamp `>= windowStart`. Separated `SimulationResponse` into `activity_detected`, `recommended_actions`, `executed_mitigations`, and `containment_succeeded` (`true` only when `mode == "enforce"` destructive mitigation succeeds), never reporting audit alerts as successful containment. | [cmd/cg-web/main.go](../cmd/cg-web/main.go), [cmd/cg-web/index.html](../cmd/cg-web/index.html), [cmd/cg-web/main_test.go](../cmd/cg-web/main_test.go) |
| **5–7. Regression Tests, Rebuilds, Smoke Runs & Package Completeness** | Rebuilt from source, ran `gofmt`, `go vet`, full `-race` suite (`15` tested passing packages, `2` packages without test files, `59` top-level tests + `17` subtests = `76` passing checks), executed 3 consecutive zero-loss audit smoke runs without `-mode` flag, and archived raw `sqlite_verification.txt`, checkpointed `evidence.db`, `jsonl_counts.txt`, `command_exit_codes.txt`, and `repo_integrity.txt` inside the verification ZIP. | [docs/GATE_G0_VERIFICATION_REPORT.md](../docs/GATE_G0_VERIFICATION_REPORT.md) |

---

## 4. Build, Static Analysis, and Race Test Results

Exact exit codes are recorded in `logs/command_exit_codes.txt`:
- `gofmt -l .`: exit `0` (clean)
- `go vet ./...`: exit `0`
- `./scripts/build.sh`: exit `0`
- `go build -o build/bin/cg-web ./cmd/cg-web`: exit `0`
- `go test -v -race -count=1 ./...`: exit `0`
  - **Tested Passing Packages (`ok` lines):** **`15`** (`cmd/cg-web`, `cmd/containerguard`, `internal/collector`, `internal/container`, `internal/detection`, `internal/export`, `internal/lineage`, `internal/mitigation`, `internal/network`, `internal/pipeline`, `internal/policy`, `internal/session`, `internal/storage`, `internal/telemetry`, `internal/tui`)
  - **Packages Without Test Files (`?` lines):** **`2`** (`cg-smoke-test`, `cg-smoke-test/cmd/cg-top`)
  - **Test Breakdown:** **`59` top-level `Test*` functions + `17` subtests = `76` passing checks, `0` failures, `0` data races**
- Markdown relative link check across `25` `.md` files: exit `0` (`0` broken links)

---

## 5. Repeated Safe Audit-Only Live WSL2 Smoke Runs (3/3 Zero-Loss)

Executed 3 consecutive isolated live WSL2 kernel runs using `build/bin/containerguard` **without `-mode` flag** (default YAML `mode: "audit"`) and disposable container `cg-g0-smoke-victim` (`--label containerguard.disposable=true`), triggering `CG-RULE-003` (`/bin/sh`), `CG-RULE-002` (`/tmp/audit_probe.sh`), and `CG-RULE-001` (`nsenter`), followed by `SIGHUP` reload of a mutated `mode: enforce` policy and clean `SIGTERM` shutdown:

| Run | Exit | Hooks ($H$) | Submitted ($S$) | Drops ($D$) | Userspace Recv / Decoded / Proc | Shutdown Loss | Persistence (`succ/att`, `fail`) | SQLite `integrity_check` & Parity (`events`, `alerts`, `mitig`) | Victim Alive After Reload |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Run 1** | `0` | 55 | 55 | 0 | 55 / 55 / 55 | **0** | `63/63`, `fail=0` | `ok`: `55/55`, `4/4`, `4/4` | `true` |
| **Run 2** | `0` | 54 | 54 | 0 | 54 / 54 / 54 | **0** | `62/62`, `fail=0` | `ok`: `54/54`, `4/4`, `4/4` | `true` |
| **Run 3** | `0` | 60 | 60 | 0 | 60 / 60 / 60 | **0** | `68/68`, `fail=0` | `ok`: `60/60`, `4/4`, `4/4` | `true` |
| **Total** | — | **169** | **169** | **0** | **169 / 169 / 169** | **0** | **193/193, `fail=0`** | **169/169, 12/12, 12/12** | **3/3 `true`** |

CLI fail-closed & read-only `cg-web` verification checks:
- `./build/bin/containerguard -mode bogus` -> exit `1`
- `./build/bin/cg-web -bind 0.0.0.0 -port 18081` -> exit `1`
- `./build/bin/cg-web -enable-controls -port 18081` (missing token) -> exit `1`
- `GET http://127.0.0.1:18080/api/status` -> HTTP `200` (`read_only: true`, `controls_enabled: false`, `daemon_controls: "disabled"`, `bind_addr: "127.0.0.1"`)
- `POST /api/action/simulate` -> HTTP `403`; `POST /api/action/hot-reload` -> HTTP `403`; `POST /api/action/daemon?action=stop` -> HTTP `403`; `GET /api/query?q=SELECT+1` -> HTTP `403`
- `GET /api/query?preset=alerts&limit=10` -> HTTP `200` (`4` alerts from Run 3 SQLite DB)
- Existing containers (`cg-test-a`, `cg-test-b-event-test`, `temporalguard-lab-*`) remained running and unmodified before and after all runs.

---

## 6. Remaining Limitations & Deferred Scope

1. **Stage-Locked Active Containment:** Active `kill`, `freeze`, `quarantine`, and whole-cgroup termination remain intentionally disabled (`activeContainmentEnabled = false`) until Gate G4. Preserved target-verification paths were tested via race-enabled mock `procRoot` / cgroup / `pidfd` unit tests.
2. **Kernel `pidfd_open` Requirement:** When re-enabled in Gate G4, `ActionKill` fails closed on Linux kernels older than 5.1 lacking `pidfd_open` (WSL2 `6.18.58` supports `pidfd_open`).
3. **Cross-UID SQLite WAL Access:** When `containerguard` runs as `root` with default umask (`0644`), an unprivileged `cg-web` process requires read permission or WAL checkpointing to query a live root-owned database concurrently.
4. **Deferred Research Gates (`G1`–`G5`) & Documentation Audit (`CG-AUD-007`):** Local Kubernetes integration, cgroup v2 resource/PSI sampling, cross-tenant impact correlation, reversible containment, comparative evaluation, and Zeroth/Phase-2 documentation reconciliation await authorization following Gate G0 sign-off.
