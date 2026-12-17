# ContainerGuard Gate G2 Verification Report
**Phase / Gate:** Gate G2 — Resource Telemetry & Pressure Stall Information (PSI)  
**Branch:** `first-review`  
**Base Commit (Gate G1 Closure Preserved):** `cbc67cff7fa0e5432a1e408ae98b321fabf5cb7e`  
**Earlier Preserved Commits:** Gate G1 Initial `432f6e3`, Gate G0 `48b76c9`, `master` / `origin/master` `e3834f6`, Frozen Phase I Milestone `b8f70f5`  
**Posture:** Read-only cgroup v2 telemetry, audit-only containment (`mode: audit`), loopback-only dashboard & Prometheus (`127.0.0.1`)

---

## 1. Preflight Safeguards (Gate G1 Review Follow-Ups)
1. **`CanonicalContainers()` Freshness Guard:** Updated [resolver.go](file:///home/ram/ebpf-smoke-test/internal/k8s/resolver.go) (`CanonicalContainers`) so stale, API-outage, or `MetadataTTL`-expired containers return `nil` rather than unverified cached entries. Verified in [resolver_test.go](file:///home/ram/ebpf-smoke-test/internal/k8s/resolver_test.go).
2. **Exclusive Run Directory & Safe Run ID Enforcement:** Added [runid.go](file:///home/ram/ebpf-smoke-test/internal/storage/runid.go) (`ValidateRunID`, `CreateExclusiveRunDir`) and matching checks in [gate_g1_live_smoke.sh](file:///home/ram/ebpf-smoke-test/scripts/gate_g1_live_smoke.sh) & [gate_g2_live_smoke.sh](file:///home/ram/ebpf-smoke-test/scripts/gate_g2_live_smoke.sh) rejecting unsafe characters, path traversal (`..`), and pre-existing output directories before creating any database or log files. Verified in [runid_test.go](file:///home/ram/ebpf-smoke-test/internal/storage/runid_test.go).

---

## 2. Build, Static Checks & Unit/Race Tests (Post-Edit)

All checks below ran after all source/documentation edits with zero failures and zero data races:
- `test -z "$(gofmt -l internal/ cmd/)"` -> Exit `0` (`GOFMT=CLEAN`, [gofmt_check.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/gofmt_check.log))
- `go vet ./...` -> Exit `0` ([go_vet.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/go_vet.log))
- `go test -v -race -count=1 ./...` -> Exit `0` across all **17** testable packages (`2` `[no test files]`; [go_test_race.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/go_test_race.log))
  - Includes new parser, sampler, freshness, run-ID, and web resource tests:
    - [parsers_test.go](file:///home/ram/ebpf-smoke-test/internal/resource/parsers_test.go) (`TestParseCPUStatMaxAndWeight`, `TestParseIOStatAndIOMax`, `TestParsePSIDistinguishesZeroFromUnsupported`)
    - [sampler_test.go](file:///home/ram/ebpf-smoke-test/internal/resource/sampler_test.go) (`TestSamplerRatesQuotaUnlimitedCounterResetMissingPSIAndDeduplication`, `TestSamplerStopsCleanlyOnContextCancel`)
    - [runid_test.go](file:///home/ram/ebpf-smoke-test/internal/storage/runid_test.go) (`TestValidateRunIDAndExclusiveRunDir`)
    - [main_test.go](file:///home/ram/ebpf-smoke-test/cmd/cg-web/main_test.go) (`TestWebResourceTelemetryAndFilters`)
- `./scripts/build.sh && CGO_ENABLED=0 go build -o build/bin/containerguard-static ./cmd/containerguard && go build -o build/bin/cg-web ./cmd/cg-web` -> Exit `0` ([build.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/build.log))

---

## 3. Live Bounded Resource & PSI Validation (`g2_run_20261217T_complete`)

Executed via [gate_g2_live_smoke.sh](file:///home/ram/ebpf-smoke-test/scripts/gate_g2_live_smoke.sh) on WSL2 `6.18.58.1` (`containerguard-g1` Kubernetes cluster + host Docker `cg-test-a`, `cg-test-b-event-test`) with 1s sampler interval (`-resource -resource-interval 1s`):

### 3.1 Independent Ground-Truth Comparison ([ground_truth_comparison.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_complete/ground_truth_comparison.txt))

| Workload (Pod / Runtime) | Independent Raw Cgroup v2 Reference | ContainerGuard Observed | Tolerance / Verification |
| :--- | :--- | :--- | :--- |
| **`g2-idle-pod`** (`100m` quota, `64Mi`) | `0.000530 cores` mean over 2.2s | `0.000715 cores` avg across valid idle ticks | Idle within `< 0.005 cores`; `max_nr_throttled=3` |
| **`g2-cpu-pod`** (`200m` quota, 3s spin) | `0.1944 cores` mean; `nr_throttled` delta `31` | `0.2119 cores` peak (`105.93%` of `200m` quota); `nr_throttled` delta `31`; `max_cpu_psi10=22.61%` | Window vs 1s peak within `+-0.05 cores` of `0.200`; exact `31 == 31` throttle delta |
| **`g2-mem-pod`** (`64Mi` max, 20Mi tmpfs) | `339,968 B` (`0.32 MiB`) -> `21,446,656 B` (`20.45 MiB`); `oom_kill=0` | `339,968 B` -> `21,676,032 B` (`20.67 MiB`); `oom_kill=0` | Matches 20 MiB rise within `< 0.5 MiB` (exec overhead); zero OOM kills |
| **`g2-io-pod`** (6 MiB `fsync` write) | `8:48` `wbytes` delta `6,295,552 B` | `6,295,552 B` delta; peak `WriteBytesPerSec=6,328,827.8 B/s` | Exact `6,295,552 == 6,295,552` bytes matched |
| **`cg-test-a`** (Docker baseline) | `cpu.max=max 100000`, `memory.max=max` | `19` valid samples; `unlimited_quota=true`, `unlimited_mem=true`, `quota_utilization_pct=null` | Preserved unlimited semantics without `0%` distortion |
| **`g2-idle-pod` Restart** (`crictl stop`) | `0cffee6f5528` (`ino=53535`) -> `c09f3ce80c41` (`ino=53607`) | Seq `238` (`cid=0cffee6f5528`, `is_delta_valid=1`) -> Seq `288` (`cid=c09f3ce80c41`, `is_delta_valid=0`) | Baseline reset cleanly with zero negative wraparound |

### 3.2 Pipeline Non-Interference, Sampler Overhead & Database Parity
- **Sampling Overhead:** `20` ticks executed, `297` canonical container samples collected, average read+parse duration **`506 µs` per container** (`last_tick_duration_usec = 10,041 µs`), `persistence_failures = 0`, `counter_resets = 0`, `sample_errors = 1` (single container stop window failing closed during `crictl stop`).
- **Simultaneous eBPF Event Pipeline Health:** `kernel_hook_invocations = 188`, `kernel_ringbuf_submitted = 188`, `drops = 0`, `userspace_loss_count = 0`, `sequence_gaps_detected = 0`, `events_processed = 188`, `persistence_attempted = 198`, `persistence_succeeded = 198`, `persistence_failed = 0`.
- **SQLite & JSONL Reconciliation ([sqlite_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_complete/sqlite_verification.txt)):**
  - `resource_samples`: JSONL `297` == SQLite `297` (`PRAGMA integrity_check = ok`).
  - Existing event/alert/mitigation tables remained isolated and intact (`events=188`, `alerts=5`, `mitigations=5`, all audit-only).
- **Dashboard Verification ([cg_web_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_complete/cg_web_verification.txt)):** Verified `GET /api/resources?tenant=alpha-corp` (`available=True`), `GET /api/query?preset=resources`, and `POST /api/action/simulate -> 403`.
- **Cluster Non-Interference:** `temporalguard-lab` (`control-plane`, `worker`, `worker2`) and `cg-test-a` / `cg-test-b-event-test` stayed `Up` and untouched.

---

## 4. Known Limitations
1. **Shared Virtual Block Device (`8:48`):** On WSL2, all `kind` nodes and Docker containers share virtual block device `8:48`; physical storage I/O queues are shared beneath cgroup v2 `io.stat`/`io.pressure`.
2. **Asynchronous Dirty Writeback:** Unflushed buffered page-cache writes outside `fsync`/direct I/O may be charged asynchronously or show zero block `io.stat` bytes until writeback occurs; cgroup `io.stat` reflects kernel-attributed block operations actually issued.
3. **Transition-Tick `sample_errors=1`:** When a container stops mid-tick (`crictl stop`), its cgroup directory disappears before/during sysfs reads, causing `SampleOnce` to skip and increment `sample_errors` rather than emitting partial/fabricated metrics until the next API sync updates active targets.
4. **Deferred Gates:** Cross-tenant impact correlation/scoring (Gate G3), reversible active containment (Gate G4), comparative evaluation (Gate G5), and cloud deployment remain intentionally out of scope.
