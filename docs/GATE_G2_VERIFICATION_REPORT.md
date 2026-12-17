# ContainerGuard Gate G2 Verification Report
**Phase / Gate:** Gate G2 Closure — Resource Telemetry & Pressure Stall Information (PSI)  
**Branch:** `first-review`  
**Preserved Checkpoints:** Initial Gate G2 `4207ffd06bf53a674e223e6315e41cd7a13ddeb9`, Gate G1 Closure `cbc67cff7fa0e5432a1e408ae98b321fabf5cb7e`, Gate G1 Initial `432f6e3`, Gate G0 `48b76c9`, `master` / `origin/master` `e3834f6`, Frozen Phase I Milestone `b8f70f5`  
**Posture:** Read-only cgroup v2 telemetry, audit-only containment (`mode: audit`, stage-disabled), loopback-only dashboard & Prometheus (`127.0.0.1`)

---

## 1. Closure Register (`G2-001` through `G2-006`)

| Finding | Resolution Implemented | Verification & Evidence |
| :--- | :--- | :--- |
| **G2-001 — Measurement Validity & Recovery** | [sampler.go](file:///home/ram/ebpf-smoke-test/internal/resource/sampler.go) tracks per-domain validity (`CPUValid`, `MemEvValid`, `IOValid` + `IOEverSeen`, `CPUPSISomeValid`/`FullValid`, etc.) and independent timestamps; invalidates interrupted/missing domains (`delta_status="partial"` / `"recovered"`) so recovery establishes a fresh baseline with zero fabricated spikes. | `TestSamplerValidUnavailableValidRecoveryAndMaxSamples`, `TestSamplerRatesQuotaUnlimitedCounterResetMissingPSIAndDeduplication` |
| **G2-002 — Parser Robustness** | [parsers.go](file:///home/ram/ebpf-smoke-test/internal/resource/parsers.go) rejects malformed numeric fields, bad major:minor IDs, non-finite/negative PSI (`NaN`/`Inf`/`<0`), and invalid `memory.current`/`events` while preserving genuine empty `io.stat` and genuine `0.00` PSI. | `TestParseMalformedAndNonFiniteInputsRejected` + existing parser suite |
| **G2-003 — Run Isolation & Persistence Integrity** | Added `prepareExclusiveResourcePaths` & `-run-dir` in [main.go](file:///home/ram/ebpf-smoke-test/cmd/containerguard/main.go), `O_CREATE|O_EXCL` JSONL + SQLite-first write order in [sink.go](file:///home/ram/ebpf-smoke-test/internal/resource/sink.go), and strict `INSERT` (replacing `INSERT OR IGNORE`) + `HasResourceRunID` in [sqlite.go](file:///home/ram/ebpf-smoke-test/internal/storage/sqlite.go). | `TestPrepareExclusiveResourcePathsGuardsHistoricalEvidence`, `TestResourceMultiSinkDuplicateCollisionFailureConsistencyAndWALContention`, live [preflight_collision_check.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/preflight_collision_check.txt) (`COLLISION_CHECK_EXIT=1`) |
| **G2-004 — Dashboard Correctness** | [cmd/cg-web](file:///home/ram/ebpf-smoke-test/cmd/cg-web/main.go) & [index.html](file:///home/ram/ebpf-smoke-test/cmd/cg-web/index.html) compute sample age, freshness (`is_stale`, `all_stale`), `#res-filter-container` selector, `#resources-stale-banner`, explicit `"unavailable (...)"` labels for invalid rates, and independent domain status pills. | `TestWebResourceTelemetryAndFilters`, live [cg_web_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/cg_web_verification.txt) |
| **G2-005 — Operational Bounds & Shutdown** | Bounded interval `[200ms, 60s]` (`MinSamplingInterval`/`MaxSamplingInterval`), `max_samples`/`max_duration` caps, synchronous `stopResourceSampler()` await before closing sinks, and `MaxPersistWaitUSec` contention metrics + `PRAGMA busy_timeout=5000`. | `TestSamplerValidUnavailableValidRecoveryAndMaxSamples`, `TestResourceMultiSinkDuplicateCollisionFailureConsistencyAndWALContention`, [daemon.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/daemon.log) (`max_persist_wait_usec=29073`) |
| **G2-006 — Aligned Ground-Truth & Historical Preservation** | Preserved initial [g2_run_20261217T_complete](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_complete/) untouched; executed fresh [g2_run_20261217T_closure](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/) with time-aligned windows, exact throttle/IO/PSI delta assertions, raw Docker `cg-test-a` snapshots, and 100% object-by-object JSONL/SQLite reconciliation. | Section 3 below + [ground_truth_comparison.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/ground_truth_comparison.txt) |

---

## 2. Environment, Build, Static Checks & Unit/Race Tests

- **Environment Versions ([environment_versions.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/environment_versions.txt)):** Kernel `6.18.58.1-microsoft-standard-WSL2 #1` (`x86_64`), `go1.26.8`, `kind v0.27.0`, `kubectl v1.32.2`, `sqlite3 3.46.1`, Docker `29.9.3`.
- **Checks Recorded Under [docs/evidence/gate_g2/logs/](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/):**
  - `test -z "$(gofmt -l internal/ cmd/)"` -> Exit `0`
  - `go vet ./...` -> Exit `0` ([go_vet_closure.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/go_vet_closure.txt))
  - `go test -v -race -count=1 ./...` -> Exit `0` across all **17** testable packages (`2` `[no test files]`; [go_test_race_closure.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/go_test_race_closure.txt))
  - `./scripts/build.sh && CGO_ENABLED=0 go build -o build/bin/containerguard-static ./cmd/containerguard && go build -o build/bin/cg-web ./cmd/cg-web` -> Exit `0` ([build_closure.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/logs/build_closure.txt))

---

## 3. Live Bounded Resource & PSI Validation (`g2_run_20261217T_closure`)

Both the original Gate G2 baseline run (`g2_run_20261217T_complete`, `297` resource samples) and the new closure run (`g2_run_20261217T_closure`, `327` resource samples) are preserved separately.

### 3.1 Time-Aligned Independent Ground-Truth Comparison ([ground_truth_comparison.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/ground_truth_comparison.txt))

| Workload / Target | Independent Raw Cgroup v2 Reference | ContainerGuard Observed | Verification & Tolerance |
| :--- | :--- | :--- | :--- |
| **`g2-idle-pod`** (`100m`, `64Mi`) | `0.000601 cores` mean over `[idle_t0, idle_t1]` | `0.000678 cores` avg across valid idle samples | Idle agreement within `< 0.0001 cores` |
| **`g2-cpu-pod`** (`200m`, 5s spin, steady window `[cpu_t0, cpu_t1]`) | `0.1992 cores` mean (`[cpu_t0, cpu_t1]`); `nr_throttled` delta `51`; `cpu.pressure some total` delta `4,021,129 µs` | `0.2020 cores` mean (`3` aligned samples, diff `0.0028` / `1.4%`); peak `0.2043` (`102.17%` quota); `nr_throttled` delta `51`; `cpu_pressure.some` delta `4,021,129 µs` (`available`) | Aligned mean within `+-0.03 cores`; exact `51 == 51` throttling; exact `4,021,129 == 4,021,129` CPU PSI |
| **`g2-mem-pod`** (`64Mi` max, 20Mi tmpfs) | Idle `339,968 B` (`0.32 MiB`) -> settled `21,442,560 B` (`20.45 MiB`); `oom_kill=0`; `memory.pressure` delta `0` | Settled `21,577,728 B` (`20.58 MiB`, diff `135,168 B`); peak `21,889,024 B` (`20.88 MiB`); `oom_kill=0`; `memory_pressure.status=available` | Within `<= 512 KiB` settled; `>= 19 MiB` rise; `0` OOM kills |
| **`g2-io-pod`** (6 MiB `fsync` write) | `8:48` `wbytes` delta `6,295,552 B`; `io.pressure some` delta `19,599 µs` | `6,295,552 B` delta; peak `6,182,628.4 B/s`; `io_pressure.some` delta `19,599 µs` (`available`) | Exact `6,295,552 == 6,295,552 B`; exact `19,599 == 19,599 µs` I/O PSI |
| **`cg-test-a`** (Independent Docker baseline) | Raw `docker_t0..t1`: `0.000000 cores`, `4,972,544 B`, `cpu.max=max`, `memory.max=max` | `21` valid samples: `0.000000 cores`, `4,976,640 B`, `unlimited_quota=true`, `unlimited_mem=true` | Matched raw Docker cgroup (`~4 KiB` delta), unlimited fields preserved |
| **`g2-idle-pod` Restart** (`crictl stop`) | `ad22e5868e7a` (`ino=58429`) -> `eeb9a16013e7` (`ino=58534`) | `is_delta_valid=False`, `delta_status=baseline` on first new instance sample | Zero negative wraparounds across container ID/cgroup change |

### 3.2 Pipeline Non-Interference, Contention & Persistence Reconciliation
- **Sampler Accounting & Contention ([daemon.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/daemon.log)):** `22` ticks executed, `327` samples collected (`327` in Prometheus `containerguard_resource_samples_collected_total`), avg sample duration **`509 µs`**, `last_persist_wait_usec = 103`, `max_persist_wait_usec = 29,073` (`29.1 ms`), `duplicate_collisions = 0`, `persistence_failures = 0`, `counter_resets = 0`, `sample_errors = 1` (single `crictl stop` transition tick).
- **Simultaneous eBPF Event Pipeline Health:** `kernel_hook_invocations = 248`, `kernel_ringbuf_submitted = 248`, `drops = 0`, `userspace_loss_count = 0`, `events_processed = 248`, `persistence_attempted = 258`, `persistence_succeeded = 258`, `persistence_failed = 0`.
- **100% Payload Reconciliation & Direct Collision Check:** All `327/327` JSONL objects matched SQLite `resource_samples` field-for-field alongside `248/248` events, `5/5` alerts, and `5/5` audit-only mitigations (`PRAGMA integrity_check = ok`). Direct daemon relaunch against existing `g2_run_20261217T_closure` artifacts failed closed (`COLLISION_CHECK_EXIT=1`).
- **Dashboard Verification ([cg_web_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g2/runs/g2_run_20261217T_closure/cg_web_verification.txt)):** Verified `/api/resources?tenant=alpha-corp` (`containers=16`, `all_stale=False`), `/api/resources?container_id=<g2-cpu>` (`count=3`, `first_age=1.8s`, `first_status=valid`), `/api/query?preset=resources`, and `POST /api/action/simulate -> 403`.

---

## 4. Known Limitations
1. **Live Memory PSI Stalls (`memory.pressure`):** Because host OOM and swap stress were disallowed in the shared WSL2 lab, the bounded non-OOM `20 MiB` allocation inside `64 MiB` produced genuine `memory.pressure total_usec = 0` (`status=available`). High memory-pressure reclaim stalls remain unit-tested rather than stressed to non-zero live kernel reclaim waits.
2. **Shared Virtual Block Device (`8:48`):** All `kind` nodes and Docker containers share virtual block device `8:48`; physical storage queues are shared.
3. **Transition-Tick `sample_errors=1`:** When `crictl stop` tears down a cgroup mid-tick, sysfs files vanish mid-read; the sampler skips cleanly, invalidates prior deltas on recovery (`G2-001`), and awaits API resync.
4. **Deferred Gates:** Cross-tenant impact correlation (Gate G3), reversible active containment (Gate G4), comparative evaluation (Gate G5), and cloud deployment remain out of scope.
