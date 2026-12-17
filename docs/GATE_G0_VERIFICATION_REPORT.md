# ContainerGuard — Gate G0 Verification Report

**Date:** 2026-12-17  
**Gate Executed:** G0 — Baseline Preservation, Security Hardening, and Reproducibility  
**Target Branch:** `first-review`  
**Base / Master Commit (Preserved Unmodified):** `e3834f619472e8cde84e4606bde3e292cd7ec0e9`  
**Frozen Phase I Milestone (Preserved Unmodified):** `b8f70f5f614a8927278ea031ff9c338791c40f01` (`milestone-50-percent-verified` tag target `fae8c6d9b4ed82d940056d935759fa60e6d3de6a`)

---

## 1. Environment & Toolchain Details

- **Host Kernel (`uname -a`):** `Linux LAPTOP-6M028ULJ 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 GNU/Linux`
- **Go Compiler:** `go version go1.26.8 linux/amd64`
- **Clang / LLVM (eBPF):** `Ubuntu clang version 21.1.8 (6ubuntu1)`
- **Docker Engine:** `Docker version 29.9.3, build 5457199`
- **SQLite CLI:** `3.46.1 2024-08-13`

---

## 2. Baseline Preservation & Branch Verification

Commands executed before modifications:
- `git rev-parse HEAD origin/master milestone-50-percent-verified b8f70f5` -> `master` and `origin/master` matched at `e3834f619472e8cde84e4606bde3e292cd7ec0e9`.
- `git merge-base b8f70f5 e3834f6` -> `b8f70f5f614a8927278ea031ff9c338791c40f01` (`55` commits ahead).
- `git checkout -b first-review` -> created isolated development branch `first-review`.
- Historical evidence directories (`docs/evidence/phase_f`, `phase_h`, `phase_h2`, `phase_i`, `phase_ii`) and tracked release binaries (`bin/containerguard`, `bpf/execve_events.o`) were left untouched. Rebuilt artifacts were written to `build/bin/` and `build/bpf/`.

---

## 3. Summary of Resolved Findings (CG-AUD-001 through CG-AUD-005)

| Audit ID | Summary of Fix | Modified Files |
| :--- | :--- | :--- |
| **CG-AUD-001 (P0)** | Fail-closed containment target selection: removed blind root-TGID kill; `TranslateRootTGID` fails closed (`0, err`) instead of returning root TGID; added `verifyProcessInstance` checking `NStgid`, `Name:` (`comm`), `/proc/<pid>/stat` start time, and unified cgroup v2 path + inode; added `pidfd_open` + TOCTOU re-verification + `pidfd_send_signal`; gated active enforcement strictly to `Mode == "enforce"`, `AttributionResolved`, non-estimated `StartTimeNS > 0`, and explicit `allowed_targets` allowlist; disabled automatic `cgroup.kill` escalation unless `allow_cgroup_kill_escalation: true` with verified cgroup inode. | [internal/mitigation/mitigation.go](../internal/mitigation/mitigation.go) |
| **CG-AUD-002 (P0)** | Hardened web control plane: loopback bind default (`127.0.0.1:8080`), startup rejection (`ValidateServerConfig`) for non-local binds without `-allow-non-local` and `>= 16`-char `-admin-token`; read-only UI mode (`-enable-controls=false`) by default returning HTTP `403` on mutating endpoints; token (`X-CG-Token` / Bearer) + CSRF (`Origin` / `Sec-Fetch-Site`) enforcement; isolated disposable `cg-lab-*` container allowlist + label check (`containerguard.disposable=true`), concurrency semaphore, and 10s timeouts; removed raw `?q=` SQL passthrough in favor of allowlisted `?preset=` parameterized queries bounded to `limit` in `[1, 100]`; removed daemon auto-spawn. | [cmd/cg-web/main.go](../cmd/cg-web/main.go), [cmd/cg-web/index.html](../cmd/cg-web/index.html), [scripts/web_demo.sh](../scripts/web_demo.sh) |
| **CG-AUD-003 (P0)** | Defaulted [containerguard.yaml](../configs/containerguard.yaml) to `mode: "audit"`, `default_action: "alert"`, `allow_cgroup_kill_escalation: false`, `allowed_targets: []`; enforced strict enum validation in `policy.Validate` (`mode`, `action`, `severity`, duplicate rule IDs, non-empty conditions on enabled rules, explicit `allowed_targets` required for `enforce`); failed fast on invalid CLI `-mode` or invalid config file; preserved startup `-mode=audit` lock across `SIGHUP` reloads; updated live monitor ticker to read dynamic engine mode. | [configs/containerguard.yaml](../configs/containerguard.yaml), [internal/policy/policy.go](../internal/policy/policy.go), [cmd/containerguard/main.go](../cmd/containerguard/main.go) |
| **CG-AUD-004 (P1)** | Eliminated duplicate legacy `storage.NewStorage` writer in `cmd/containerguard/main.go` so `MultiSinkExporter` is the single writer per sink; propagated SQLite and JSONL write errors via `errors.Join`; added explicit persistence counters (`persistence_attempted`, `persistence_succeeded`, `persistence_failed` + Prometheus `containerguard_persistence_*_total`) in `TelemetryAccounting` and `MultiSinkExporter`; fixed `TestWebhookDispatch` data race under `-race`; ensured `EventsProcessed` only increments when `ExportEvent` succeeds (`ProcessingFailures` increments on failure). | [cmd/containerguard/main.go](../cmd/containerguard/main.go), [internal/export/export.go](../internal/export/export.go), [internal/telemetry/event.go](../internal/telemetry/event.go) |
| **CG-AUD-005 (P1)** | Fixed `DetectionEngine.ConfigureFromPolicy` so explicit empty `rules: []` clears active rules instead of retaining stale rules; made all 7 built-in rules honor YAML `match_binaries`, `path_prefixes`, `container_only`, `severity`, `require_setuid_flag`, `require_empty_path_flag`, `title`, and `description`; updated `cg-web` simulation handler to correlate real observed SQLite alerts/mitigations by unique ephemeral container ID rather than returning preset claims. | [internal/detection/engine.go](../internal/detection/engine.go), [cmd/cg-web/main.go](../cmd/cg-web/main.go) |
| **Unprivileged CI** | Added unprivileged GitHub Actions workflow running `gofmt`, `go vet`, unprivileged builds (`containerguard`, `cg-top`, `cg-web`), `go test -v -race -count=1 ./internal/... ./cmd/...`, and markdown relative link verification. | [.github/workflows/ci.yml](../.github/workflows/ci.yml) |

---

## 4. Build, Static Analysis, and Regression Test Results

### Build & Static Analysis Commands
```bash
gofmt -w . && [ -z "$(gofmt -l .)" ]
go vet ./...
./scripts/build.sh
go build -o build/bin/cg-web ./cmd/cg-web
```
- `gofmt`: exit `0` (0 unformatted files)
- `go vet ./...`: exit `0`
- `build/bpf/execve_events.o` SHA-256: `1e848aa122617fa2c44837a82680ad4771fd21403ed8bd8f2ef89e23d7e166ec`
- `build/bin/containerguard` SHA-256: `f716a50d9a6d5b49c7374ec6f39a7b7a0802d8bfe3fb3c087668b718870e07d2`

### Race-Enabled Test Execution
```bash
go test -v -race -count=1 ./...
```
- **Result:** Exit `0` across all 13 packages containing tests (`3` packages had `[no test files]`: root, `cmd/cg-top`, `internal/collector`).
- **Observed Test Counts:** `51` top-level `Test*` executions + `17` subtests = **`68` total passing checks**, `0` failures, `0` data races detected.
- **Added / Updated Regression Suites:**
  - [internal/mitigation/mitigation_test.go](../internal/mitigation/mitigation_test.go) (`TestMitigationFailClosedNonEnforceModes`, `TestMitigationPIDNamespaceTranslation`, `TestMitigationPidfdUsedAndTOCTOUCaught`, `TestMitigationPIDCollisionReuseAndCgroupReplacementRejected`, `TestMitigationCgroupKillEscalationWithExplicitOptInAndVerifiedInode`, `TestMitigationDenyUnresolvedStaleAndNonAllowlisted`)
  - [internal/policy/policy_test.go](../internal/policy/policy_test.go) (`TestPolicyDefaultConfigIsAuditOnly`, `TestShippedConfigIsAuditOnlyAndValid`, `TestPolicyValidateStrictEnumsAndAllowlist`, `TestPolicyDynamicReloadAndInvalidRetention`)
  - [internal/detection/engine_test.go](../internal/detection/engine_test.go) (`TestConfigureFromPolicyEmptyClearsRules`, `TestConfigureFromPolicyHonorsAllRuleFields`, `TestShippedYAMLAllSevenRulesPositiveAndNegative`)
  - [internal/export/export_test.go](../internal/export/export_test.go) (`TestWebhookDispatch` race fix, `TestExportSingleWriterNoDuplicates`, `TestExportSurfacesWriteErrorsAndCountsFailures`)
  - [cmd/containerguard/main_test.go](../cmd/containerguard/main_test.go) (`TestStartupAuditLockPersistsAcrossReload`, `TestLoadPolicyRejectsInvalidModeAndInvalidFile`)
  - [cmd/cg-web/main_test.go](../cmd/cg-web/main_test.go) (`TestValidateServerConfigRejectsNonLocalAndUnauthenticatedControls`, `TestWebReadOnlyRejectsMutationsAndAllowsReads`, `TestWebOperatorAuthCSRFAndAllowlist`, `TestWebAllowlistedBoundedQuery`)

---

## 5. Safe Audit-Only Live WSL2 Smoke Test Results

Executed isolated smoke test in `/tmp/cg_g0_smoke/` against disposable container `cg-g0-smoke-victim` (`--label containerguard.disposable=true`), leaving `cg-test-a`, `cg-test-b-event-test`, and `temporalguard-lab-*` containers running and unmodified:

1. **CLI Fail-Closed Rejections:**
   - `./build/bin/containerguard -mode bogus` exited non-zero: `invalid -mode flag "bogus": must be 'audit' or 'enforce'`
   - `./build/bin/cg-web -bind 0.0.0.0 -port 18081` exited non-zero: `refusing non-local bind address "0.0.0.0" without -allow-non-local`
2. **Audit-Only Operation & Reload Lock:**
   - Triggered `CG-RULE-003` (`/bin/sh`), `CG-RULE-002` (`/tmp/audit_probe.sh`), and `CG-RULE-001` (`nsenter`) inside `cg-g0-smoke-victim` while running `build/bin/containerguard -mode audit`.
   - `cg-g0-smoke-victim` remained `Running=true` after triggers.
   - Mutated `/tmp/cg_g0_smoke/policy.yaml` to `mode: "enforce"` with `allowed_targets: ["cg-g0-smoke-victim"]` and sent `SIGHUP`.
   - Daemon logged `[policy] Startup audit lock active: preserving mode=audit across reload`; triggering `/tmp/audit_probe.sh` again left `cg-g0-smoke-victim` `Running=true`.
3. **Final Daemon Integrity Report (`/tmp/cg_g0_smoke/daemon.log`):**
   - `kernel_hook_invocations`: `60`
   - `kernel_ringbuf_submitted`: `60`
   - `kernel_ringbuf_reserve_drops`: `0`
   - `userspace_records_received`: `59`
   - `userspace_records_decoded`: `59` (`decode_failures`: `0`)
   - `events_processed`: `59` (`processing_failures`: `0`)
   - `persistence_attempted`: `67`, `persistence_succeeded`: `67`, `persistence_failed`: `0`
   - **JSONL vs SQLite Parity:** `events` JSONL=`59` / SQLite=`59`; `alerts` JSONL=`4` / SQLite=`4`; `mitigations` JSONL=`4` / SQLite=`4`.
4. **Hardened Web Console (`cg-web` read-only mode on `127.0.0.1:18080`):**
   - `GET /api/status` -> `200`: `{"read_only": true, "controls_enabled": false, "bind_addr": "127.0.0.1"}`
   - `POST /api/action/simulate` -> `403`
   - `POST /api/action/hot-reload` -> `403`
   - `GET /api/query?q=SELECT+1` -> `403`
   - `GET /api/query?preset=alerts&limit=10` -> `200` (4 real alerts returned)
   - `GET /api/query?preset=summary&limit=10` -> `200` (`CG-RULE-002`: 2, `CG-RULE-001`: 1, `CG-RULE-003`: 1)

---

## 6. Unresolved Limitations & Deferred Scope

1. **Shutdown Ring-Buffer Drain Window (`userspace_loss_count: 1` in live smoke run):** `kernel_ringbuf_submitted` (`60`) exceeded `userspace_records_received` (`59`) by `1` during shutdown between `StopReader()` and `PollKernelMetrics()`. Kernel hooks themselves had `0` reserve drops (`60 = 60 + 0`), and all `59` received events persisted with `0` failures, though the in-flight trailing event submitted concurrently with reader close was not drained before `StopReader()`.
2. **Enforce Mode Live Container Containment Not Exercised in G0:** Per Gate G0 non-destructive safety rules, active `kill`/`freeze` was verified via unit/race mock procfs/cgroup/pidfd tests (`go test -race`) rather than executing live process termination on WSL2.
3. **Kubernetes, Resource Telemetry, Correlation, and Comparative Work (Gates G1–G5) & Doc Alignment (CG-AUD-007):** Intentionally deferred per instruction to stop after Gate G0. Kubernetes (`temporalguard-lab-*` nodes present in Docker) was observed only in `docker ps` output and not modified or integrated.
4. **SQLite WAL Cross-User Permissions:** When `containerguard` runs as `root` with `0644` file mode, a non-root `cg-web` reader requires read access to `-shm` (or shutdown checkpointing / matching group permissions) to open WAL databases concurrently while the daemon is running.
5. **Pre-existing Tracked Binaries:** `bin/containerguard`, `bin/cg-web`, `bin/cg-top`, and `bpf/execve_events.o` remain at their pre-G0 tracked snapshots; Gate G0 hardened binaries are built into `build/bin/` and `build/bpf/` and executed by `scripts/web_demo.sh`.
