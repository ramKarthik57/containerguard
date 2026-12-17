# ContainerGuard — Gate G0 Final Verification Report

**Date:** 2026-12-17  
**Gate Executed:** G0 — Baseline Preservation, Security Hardening, and Reproducibility (Final Closure Round)  
**Target Local Branch:** `first-review` (initial commit `b9dd0225b145e19130bd0652f194be5ff4ecc2a8`; final commit recorded in `repo_integrity.txt`)  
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
- Hardened G0 binaries are compiled into gitignored `build/bin/` and `build/bpf/`, and no public push, Kubernetes integration, or cloud deployment was performed.

---

## 3. Summary of Resolved Findings & Closure Fixes

| ID / Issue | Summary of Implementation & Closure Verification | Files |
| :--- | :--- | :--- |
| **CG-AUD-001 & Issue 2 (P0)** | Fail-closed containment target selection: removed blind numerical root-TGID kill AND removed `ENOSYS` numerical `kill(2)` fallback completely. Active `ActionKill` requires `Mode == "enforce"`, `Enabled == true`, `AttributionResolved`, non-estimated `StartTimeNS > 0`, explicit `AllowedTargets` match, root `NStgid` + `Name:` (`comm`) translation (`TranslateRootTGID` fails closed with `0, err`), `pidfd_open`, post-open TOCTOU re-verification (`verifyProcessInstance`), and `pidfd_send_signal`. Subtracted `bootOffsetNS` (`CLOCK_BOOTTIME - CLOCK_MONOTONIC`) strictly from `/proc/<pid>/stat` `starttime` ticks (`10_000_000` ns/tick) so pre-sleep processes cannot collide with post-sleep monotonic timestamps. Verified cgroup v2 relative path + current inode (`stat.Ino == ev.CgroupID`); automatic `cgroup.kill` escalation disabled unless `allow_cgroup_kill_escalation: true` with verified cgroup inode. | [internal/mitigation/mitigation.go](../internal/mitigation/mitigation.go) |
| **CG-AUD-002 (P0)** | Hardened web control plane: loopback bind default (`127.0.0.1:8080`), startup rejection (`ValidateServerConfig`) for non-local binds without `-allow-non-local` and `>= 16`-char `-admin-token`; read-only UI mode (`-enable-controls=false`) by default returning HTTP `403` on mutating endpoints; token (`X-CG-Token` / Bearer) + CSRF (`Origin` / `Sec-Fetch-Site`) enforcement; isolated disposable `cg-lab-*` container allowlist + label check (`containerguard.disposable=true`), concurrency semaphore, and 10s timeouts; removed raw `?q=` SQL passthrough in favor of allowlisted `?preset=` parameterized queries bounded to `limit` in `[1, 100]`; removed daemon auto-spawn. | [cmd/cg-web/main.go](../cmd/cg-web/main.go), [cmd/cg-web/index.html](../cmd/cg-web/index.html), [scripts/web_demo.sh](../scripts/web_demo.sh) |
| **CG-AUD-003 (P0)** | Defaulted [containerguard.yaml](../configs/containerguard.yaml) to `mode: "audit"`, `default_action: "alert"`, `allow_cgroup_kill_escalation: false`, `allowed_targets: []`; enforced strict enum validation in `policy.Validate` (`mode`, `default_action`, `severity`, `mitigation_action`, duplicate rule IDs, non-empty conditions on enabled rules, explicit `allowed_targets` required for `enforce`); failed fast on invalid CLI `-mode` or invalid config file; preserved startup `-mode=audit` lock across `SIGHUP` reloads. | [configs/containerguard.yaml](../configs/containerguard.yaml), [internal/policy/policy.go](../internal/policy/policy.go), [cmd/containerguard/main.go](../cmd/containerguard/main.go) |
| **CG-AUD-004 & Issue 1 (P1)** | **(a) Shutdown Telemetry Loss Fix:** Eliminated premature `ringReader.Close()` / async `Close()` in `BPFCollector`; implemented orderly `StopAndDrain(timeout)` detaching eBPF tracepoint producers (`closeLinks()`) first, settling 35 ms for in-flight kernel probes, flushing `ringbuf.Reader.Flush()` until `ringbuf.ErrFlushed` and `AvailableBytes() == 0`, flushing `AttributionBuffer.StopAndDrain(timeout)` concurrently with `outChan` draining, and running synchronous `PollKernelMetrics()` before `BPFCollector.Close()`. **(b) Single-Writer Persistence & Accounting:** Removed duplicate legacy `storage.NewStorage` writer; tracked SQLite/JSONL errors via `errors.Join` and `persistence_attempted` / `persistence_succeeded` / `persistence_failed` counters + Prometheus metrics; fixed `TestWebhookDispatch` data race; incremented `EventsProcessed` only on successful `ExportEvent`. | [internal/collector/collector.go](../internal/collector/collector.go), [internal/pipeline/attribution_buffer.go](../internal/pipeline/attribution_buffer.go), [cmd/containerguard/main.go](../cmd/containerguard/main.go), [internal/export/export.go](../internal/export/export.go), [internal/telemetry/event.go](../internal/telemetry/event.go) |
| **CG-AUD-005 (P1)** | Fixed `DetectionEngine.ConfigureFromPolicy` so explicit empty `rules: []` clears active rules; made all 7 built-in rules honor configured YAML conditions (`match_binaries`, `path_prefixes`, `container_only`, `severity`, `require_setuid_flag`, `require_empty_path_flag`); updated `cg-web` simulation handler to correlate real observed SQLite alerts/mitigations by unique ephemeral container ID. | [internal/detection/engine.go](../internal/detection/engine.go), [cmd/cg-web/main.go](../cmd/cg-web/main.go) |
| **Unprivileged CI** | Added unprivileged GitHub Actions workflow checking `gofmt`, `go vet`, unprivileged builds (`containerguard`, `cg-top`, `cg-web`), `go test -v -race -count=1 ./internal/... ./cmd/...`, and markdown relative links. | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |

---

## 4. Build, Static Analysis, and Regression Test Verification

### Commands & Exit Codes
1. `gofmt -w . && [ -z "$(gofmt -l .)" ]` — exit `0`
2. `go vet ./...` — exit `0`
3. `./scripts/build.sh` — exit `0`
   - `build/bpf/execve_events.o` SHA-256: `1e848aa122617fa2c44837a82680ad4771fd21403ed8bd8f2ef89e23d7e166ec`
   - `build/bin/containerguard` SHA-256: `2d6f3a5c036e5abb367913c443762b2f1d3d9e9412109e08ccad1b3c15b2182d`
4. `go build -o build/bin/cg-web ./cmd/cg-web` — exit `0`
5. `go test -v -race -count=1 ./...` — exit `0` across all `14` packages containing tests (`2` packages have `[no test files]`: root, `cmd/cg-top`).
   - **Observed Counts:** **`56` top-level `Test*` functions + `17` subtests = `73` passing checks, `0` failures, `0` data races**.
   - **New Gate G0 Closure Regression Tests:**
     - [internal/collector/collector_test.go](../internal/collector/collector_test.go): `TestBPFCollectorStopAndDrainZeroLoss`, `TestBPFCollectorStopAndDrainBoundedTimeout`
     - [internal/pipeline/pipeline_test.go](../internal/pipeline/pipeline_test.go): `TestAttributionBufferStopAndDrainPendingEvents`
     - [internal/mitigation/mitigation_test.go](../internal/mitigation/mitigation_test.go): `TestMitigationFailClosedNonEnforceModes`, `TestMitigationPIDNamespaceTranslation`, `TestMitigationPidfdUnavailableFailsClosedWithoutNumericalKill`, `TestMitigationBoottimeOffsetPreventsCollision`, `TestMitigationPidfdUsedAndTOCTOUCaught`, `TestMitigationPIDCollisionReuseAndCgroupReplacementRejected`, `TestMitigationCgroupKillEscalationWithExplicitOptInAndVerifiedInode`, `TestMitigationDenyUnresolvedStaleAndNonAllowlisted`
     - [internal/policy/policy_test.go](../internal/policy/policy_test.go): `TestPolicyDefaultConfigIsAuditOnly`, `TestShippedConfigIsAuditOnlyAndValid`, `TestPolicyValidateStrictEnumsAndAllowlist`, `TestPolicyDynamicReloadAndInvalidRetention`
     - [internal/detection/engine_test.go](../internal/detection/engine_test.go): `TestConfigureFromPolicyEmptyClearsRules`, `TestConfigureFromPolicyHonorsAllRuleFields`, `TestShippedYAMLAllSevenRulesPositiveAndNegative`
     - [internal/export/export_test.go](../internal/export/export_test.go): `TestWebhookDispatch` (race-fixed), `TestExportSingleWriterNoDuplicates`, `TestExportSurfacesWriteErrorsAndCountsFailures`
     - [cmd/containerguard/main_test.go](../cmd/containerguard/main_test.go): `TestStartupAuditLockPersistsAcrossReload`, `TestLoadPolicyRejectsInvalidModeAndInvalidFile`
     - [cmd/cg-web/main_test.go](../cmd/cg-web/main_test.go): `TestValidateServerConfigRejectsNonLocalAndUnauthenticatedControls`, `TestWebReadOnlyRejectsMutationsAndAllowsReads`, `TestWebOperatorAuthCSRFAndAllowlist`, `TestWebAllowlistedBoundedQuery`

---

## 5. Repeated Safe Audit-Only Live WSL2 Smoke Runs (3/3 Zero-Loss)

Executed 3 consecutive isolated live WSL2 kernel runs using `build/bin/containerguard -mode audit` and disposable container `cg-g0-smoke-victim` (`--label containerguard.disposable=true`), triggering `CG-RULE-003` (`/bin/sh`), `CG-RULE-002` (`/tmp/audit_probe.sh`), and `CG-RULE-001` (`nsenter`), followed by `SIGHUP` reload of a mutated `mode: enforce` policy (verifying startup `-mode audit` lock persisted) and clean `SIGTERM` shutdown:

| Run | Hooks ($H$) | Kernel Submitted ($S$) | Kernel Drops ($D$) | Userspace Received | Decoded / Processed | Shutdown Loss | Persistence (`succ/att`, `fail`) | JSONL / SQLite Parity (`events`, `alerts`, `mitig`) | Victim Alive After Triggers & Reload |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Run 1** | 54 | 54 | 0 | 54 | 54 / 54 | **0** | `62/62`, `fail=0` | `54/54`, `4/4`, `4/4` | `true` |
| **Run 2** | 56 | 56 | 0 | 56 | 56 / 56 | **0** | `64/64`, `fail=0` | `56/56`, `4/4`, `4/4` | `true` |
| **Run 3** | 54 | 54 | 0 | 54 | 54 / 54 | **0** | `62/62`, `fail=0` | `54/54`, `4/4`, `4/4` | `true` |

Additional live checks:
- **CLI Fail-Closed Rejections:** `containerguard -mode bogus` and `cg-web -bind 0.0.0.0` both rejected non-zero at startup.
- **Read-Only `cg-web` Verification (against Run 3 SQLite DB on `127.0.0.1:18080`):**
  - `GET /api/status` -> `200` (`{"read_only": true, "controls_enabled": false, "bind_addr": "127.0.0.1"}`)
  - `POST /api/action/simulate` -> `403`; `POST /api/action/hot-reload` -> `403`; `GET /api/query?q=SELECT+1` -> `403`
  - `GET /api/query?preset=alerts&limit=10` -> `200` (`4` alerts: `CG-RULE-002`, `CG-RULE-001`, `CG-RULE-002`, `CG-RULE-003`)
- **Container Preservation:** `cg-test-a`, `cg-test-b-event-test`, and existing `temporalguard-lab-*` containers remained running and unharmed before and after all 3 runs.

---

## 6. Remaining Limitations & Deferred Items

1. **Live Active Containment (`enforce` mode):** Per Gate G0 safety constraints, active `kill`/`freeze` was verified via race-tested mock `procRoot` / cgroup / `pidfd` unit tests (`go test -race`) rather than executing destructive live enforcement on containers.
2. **Kernel Version Requirement for Process Kill:** Because unsafe numerical `kill(2)` fallback was removed (`CG-AUD-001` / Issue 2), `ActionKill` fails closed on Linux kernels older than 5.1 lacking `pidfd_open` (WSL2 `6.18.58` supports `pidfd_open`).
3. **Cross-UID SQLite WAL Concurrent Access:** When `containerguard` creates `containerguard_evidence.db*` as `root`, an unprivileged `cg-web` process requires read permission (or matching group) on `-shm`/`-wal` to open the live WAL file concurrently while the daemon is active.
4. **Deferred Gates (`G1`–`G5`) & Documentation Audit (`CG-AUD-007`):** Kubernetes integration, cgroup v2 resource/PSI collection, cross-tenant correlation, reversible CPU containment, comparative evaluation, and Zeroth/Phase-2 authorship/title alignment remain out of scope for Gate G0 and await Gate G1+ authorization.
