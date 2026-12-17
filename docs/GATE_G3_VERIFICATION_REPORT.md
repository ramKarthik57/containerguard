# ContainerGuard Gate G3 Verification Report
**Phase / Gate:** Gate G3 Closure — Cross-Tenant Impact Correlation  
**Branch:** `first-review`  
**Preserved Checkpoints:** Initial Gate G3 `276fe238246013469c4e1b60d84b0003fe1e25c9`, Gate G2 Closure `6a0edf23c7d8b5ec356d12db4900e3030549338b`, Gate G2 Initial `4207ffd`, Gate G1 Closure `cbc67cf`, Gate G1 Initial `432f6e3`, Gate G0 `48b76c9`, `master` / `origin/master` `e3834f6`, Frozen Phase I Milestone `b8f70f5`  
**Posture:** Asynchronous read-only correlation, `mode: audit`, stage-disabled containment, loopback-only dashboard & Prometheus (`127.0.0.1`)

---

## 0. Gate G3 Closure Register (`G3-001` through `G3-005`)

| Finding | Resolution Implemented | Verification & Evidence |
| :--- | :--- | :--- |
| **G3-001 — Source vs Affected Directionality** | Separated `summarizeDemandExpansion` (CPU/IO/Mem growth) from `summarizeDeprivation` (PSI/throttling/CPU-drop) in [engine.go](file:///home/ram/ebpf-smoke-test/internal/correlation/engine.go); added `SourceHypothesis` and `TargetAttributionEligible`. Pressure/throttling/CPU-drop alone never triggers `resource_anomaly` or `potential_resource_contention`. | `TestCorrelationReverseDirectionPressureOnlyNeverBlamedAndIncompleteWindow`, `g3_run_20261217T_closure` (`0` reverse contention records; `alpha->beta` `high` `0.882`) |
| **G3-002 — Observation & Recovery Completeness** | Added `WindowState` (`preliminary`, `observation_complete`, `finalized`, `incomplete_shutdown`), `RecoveryStatus` (`unknown`, `incomplete`, `observed`, `not_observed`), `LateArrivalGrace`, and `MinObservationSamples`/`MinRecoverySamples`. Incomplete windows never boost confidence or `t_alignment`. | `TestCorrelationReverseDirectionPressureOnlyNeverBlamedAndIncompleteWindow`, `g3_run_20261217T_closure` (`window_state=finalized`, `recovery_status=observed`) |
| **G3-003 — End-to-End Irreversible Run Validity** | Made `invalid_*` statuses irreversible in `UpsertRunManifest` ([sqlite.go](file:///home/ram/ebpf-smoke-test/internal/storage/sqlite.go)), propagated sink invalidations directly to `corrEngine.MarkRunInvalidated`, finalized validity after drain + queue-drop checks in [main.go](file:///home/ram/ebpf-smoke-test/cmd/containerguard/main.go), and excluded `invalid_*` runs by default in `/api/correlations` ([cg-web](file:///home/ram/ebpf-smoke-test/cmd/cg-web/main.go)). | `TestSplitWriteAfterSQLiteInvalidatesRunAndShutdownTimeoutRejects`, `run_manifests.status=valid` |
| **G3-004 — Evidence Eligibility & Sample Provenance** | Enforced `MaxSampleAge` in [baseline.go](file:///home/ram/ebpf-smoke-test/internal/correlation/baseline.go), `isTrustedTenantProvenance` in [engine.go](file:///home/ram/ebpf-smoke-test/internal/correlation/engine.go), primary CPU-rate domain completeness (`EffectivePreSamples`/`Obs`/`Rec`), and persisted `SourceSampleIDs`/`AffectedSampleIDs`. | `TestValidateEligibilityPerDomainIndependentOfGlobalFlag`, `g3_run_20261217T_closure` |
| **G3-005 — Reproducibility & Per-Pair Latency** | Preserved all three original G3 runs (`g3_run_20261217T_baseline`, `_contention`, `_cpu_contention`) untouched; added `g3_run_20261217T_closure`; fixed per-pair `pairStart := time.Now()` timing (`avg = 61.9 µs`, `max = 100 µs`). | [ground_truth_and_evaluation.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/runs/g3_run_20261217T_closure/ground_truth_and_evaluation.txt) |

---

## 1. Gate G3 Preflight Safeguards Completed

| Safeguard | Implementation | Verification |
| :--- | :--- | :--- |
| **All-Path Protection** | [main.go](file:///home/ram/ebpf-smoke-test/cmd/containerguard/main.go) (`prepareExclusiveResourcePaths`) checks `events_log`, `alerts_log`, `mitigations_log`, `resources_log`, `correlations_log`, and `sqlite.path` before sink init. | `TestPrepareExclusiveResourcePathsGuardsHistoricalEvidence`, live [preflight_collision_check.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/runs/g3_run_20261217T_cpu_contention/preflight_collision_check.txt) (`COLLISION_CHECK_EXIT=1`) |
| **Split-Write Run Invalidation** | [resource/sink.go](file:///home/ram/ebpf-smoke-test/internal/resource/sink.go), [correlation/sink.go](file:///home/ram/ebpf-smoke-test/internal/correlation/sink.go), & `run_manifests` table in [sqlite.go](file:///home/ram/ebpf-smoke-test/internal/storage/sqlite.go) detect post-SQLite JSONL failure, write `.invalid`, mark `invalid_split_write`, and reject research validity. | `TestSplitWriteAfterSQLiteInvalidatesRunAndShutdownTimeoutRejects`, `TestCorrelationMultiSinkExclusiveAndSplitWrite` |
| **Shutdown Timeout Invalidated** | [main.go](file:///home/ram/ebpf-smoke-test/cmd/containerguard/main.go) & `MarkShutdownTimedOut` in [sampler.go](file:///home/ram/ebpf-smoke-test/internal/resource/sampler.go) mark `invalid_shutdown_timeout` in `run_manifests` on drain overrun. | `TestSplitWriteAfterSQLiteInvalidatesRunAndShutdownTimeoutRejects` |
| **Positive Bounds Enforcement** | [policy.go](file:///home/ram/ebpf-smoke-test/internal/policy/policy.go) requires `max_samples > 0 || max_duration > 0` whenever `resource.require_bounds` or `correlation.enabled` is true. | `TestPrepareExclusiveResourcePathsGuardsHistoricalEvidence`, [containerguard-g3.yaml](file:///home/ram/ebpf-smoke-test/configs/containerguard-g3.yaml) (`max_samples=10000`, `max_duration=30m`) |
| **Per-Domain Eligibility Validator** | [eligibility.go](file:///home/ram/ebpf-smoke-test/internal/resource/eligibility.go) (`ValidateEligibility`) checks domain availability, delta validity, generation, freshness, interval, and run status independently of `is_delta_valid`. | `TestValidateEligibilityPerDomainIndependentOfGlobalFlag` |

---

## 2. Controlled Multi-Run Live Validation Results

Three separate, non-overlapping experimental runs (historical G3 baseline runs) are preserved under `docs/evidence/gate_g3/runs/`:
1. **`g3_run_20261217T_baseline`** *(Historical initial baseline run)*: bounded `800m` CPU + `10 MiB` fsync burst on `16`-core / NVMe host -> neighbor probe unaffected `10.8 -> 15.6 ms`, `vic_w1_throt=0`. Engine refused false accusation cleanly (`unrelated_or_independent`; `0` idle false positives).
2. **`g3_run_20261217T_contention`** *(Historical I/O burst run)*: `2.75 GB` bounded fsync write burst -> host NVMe absorbed burst at `~550 MB/s` with `vic_w1_io_psi=8,446 µs` and flat latency `12.7 -> 12.1 ms`. Engine honestly kept `unrelated_or_independent` (`s_vic=0.00`).
3. **`g3_run_20261217T_cpu_contention`** *(Historical initial shared-core CFS run, preserved untouched)*.
4. **`g3_run_20261217T_closure`** *(Gate G3 closure run with `500m` victim quota, `12s` experimental recovery phase exceeding the `5s` configured correlation recovery window + `1s` late-arrival grace, `WindowFinalized`, and `G3-001`–`G3-005` fixes)*:
   - **Co-located `beta-payments` (`g3-beta-victim-w1`, `worker`):** Probe latency `31.1 ms -> 83.6 ms` (**+168.8%**, max `110 ms`) -> **`31.1 ms`** full recovery; `potential_resource_contention` (`confidence=high`, `index=0.882`, `window_state=finalized`, `recovery_status=observed`, `target_attribution_eligible=true`), **`0`** reverse contention records.
   - **Separate-Node Control (`g3-beta-remote-w2`, `worker2`):** `30.0 ms -> 32.2 ms -> 30.5 ms` (`unrelated_or_independent`, `index=0.26`).
   - **5-Sink Parity & Per-Pair Latency:** `events=1,770`, `alerts=5`, `mitigations=5`, `resource_samples=552`, `correlations=16`, `run_manifest=valid`, per-pair `min=38 µs`, `avg=61.9 µs`, `max=100 µs`.

### 2.1 Labelled Scenario & Independent Ground-Truth Evidence (`g3_run_20261217T_cpu_contention`)

| Labelled Scenario | Independent App Ground Truth (`probe_latency.log`) | Raw Cgroup v2 / ContainerGuard Telemetry | Observed Correlation Classification |
| :--- | :--- | :--- | :--- |
| **Benign Shell Negative Control** (`g3-alpha-sibling`, `CG-RULE-003`) | Steady idle baselines | Source surge `s_src = 0.00` | `unrelated_or_independent` (`0` false contention alerts) |
| **Same-Tenant Activity** (`alpha-src` -> `alpha-sibling`) | Intra-tenant (`alpha-corp`) | Source CPU `0.036 -> 0.798 cores` (`z=4.12`), PSI `4.0% -> 90.5%` | `same_tenant_activity` (`index = 0.45`, `high`) |
| **Same-Node Co-Located Contention** (`alpha-src` -> `beta-victim-w1`, `worker`) | **Slowdown +102.7%:** `44.8 ms` -> **`90.8 ms`** (max `130 ms`) -> **`46.6 ms`** recovery | Victim `cpu_cores` dropped `0.1533 -> 0.1239` (`z = -5.88`); `cpu_psi_some` jumped `10.60% -> 29.51%` (`z = +3.98`) -> recovered `13.76%`; raw PSI delta `1,574,313 µs` | **`potential_resource_contention`** (`shared_axes=[cpu, cpu_psi]`, `recovery_observed=true`, `index = 0.815`, `medium`) |
| **Separate-Node Negative Control** (`alpha-src@worker` -> `beta-remote-w2@worker2`) | **Unaffected:** `49.8 ms` -> `49.3 ms` -> `49.4 ms` | Separate node (`shared_node=false`), steady cores & PSI | `unrelated_or_independent` (`index = 0.42`, `high`) |
| **Container Restart / Missing Window** (`crictl stop g3-alpha-sibling`) | Instance replaced | `pre=0`, `src_valid_domains=0` | `insufficient_evidence` (`index = 0.0`, `low`) |
| **Unmapped Baseline Containers** (`cg-test-a`, `cg-test-b-event-test`) | Docker baseline (`tenant=""`) | Missing verified tenant mapping | `insufficient_evidence` (`index = 0.0`, `low`) |

### 2.2 Pipeline Non-Interference, Overhead & 5-Sink Reconciliation
- **Pipeline Accounting ([daemon.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/runs/g3_run_20261217T_cpu_contention/daemon.log)):**
  - eBPF Pipeline: `kernel_hook_invocations = 1,436`, `kernel_ringbuf_submitted = 1,436`, `drops = 0`, `userspace_loss_count = 0`, `events_processed = 1,424`, `attribution_filtered_foreign_node = 12`, `persistence_succeeded = 1,434`, `persistence_failed = 0`.
  - Resource Sampler: `478` samples collected, `avg_sample_duration_usec = 510`, `max_persist_wait_usec = 30,804`, `split_write_invalidated = false`, `shutdown_timed_out = false`.
  - Correlation Engine: `478` samples ingested, `1,323` events ingested, `5` alerts ingested, `6` triggers evaluated, `21` correlations emitted, `queue_drops = 0`, `duplicate_collisions = 0`, `persistence_failures = 0`, `avg_eval_duration_usec = 209` (per-pair evaluation in [ground_truth_and_evaluation.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/runs/g3_run_20261217T_cpu_contention/ground_truth_and_evaluation.txt): `min = 45 µs`, `avg = 160.8 µs`, `max = 317 µs`).
- **5-Sink SQLite & JSONL Parity ([sqlite_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/runs/g3_run_20261217T_cpu_contention/sqlite_verification.txt)):**
  - `run_manifests`: status **`valid`**.
  - Exact object-by-object reconciliation (`PRAGMA integrity_check = ok`): `events = 1,424`, `alerts = 5`, `mitigations = 5`, `resource_samples = 478`, `correlations = 21` (100% JSONL == SQLite payload verified across all three G3 runs: `10/10`, `20/20`, `21/21` correlations).
- **Dashboard Verification ([cg_web_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/runs/g3_run_20261217T_cpu_contention/cg_web_verification.txt)):** Verified `GET /api/correlations` (`available=True`, 4 classifications present), `GET /api/query?preset=correlations`, and `POST /api/action/simulate -> 403`.

---

## 3. Build, Static Checks & Unit/Race Tests (Post-Edit)

Verified after all code and documentation edits under [docs/evidence/gate_g3/logs/](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g3/logs/):
- `test -z "$(gofmt -l internal/ cmd/)"` -> Exit `0`
- `go vet ./...` -> Exit `0`
- `go test -v -race -count=1 ./...` -> Exit `0` across all **18** testable packages (`0` failures)
- `./scripts/build.sh && CGO_ENABLED=0 go build -o build/bin/containerguard-static ./cmd/containerguard && go build -o build/bin/cg-web ./cmd/cg-web` -> Exit `0`

---

## 4. Known Limitations
1. **Undirected Symmetry on Resource Anomalies:** When a victim pod emits an autonomous `resource_anomaly` trigger due to spiked `cpu_psi_some` (`beta-payments -> alpha-corp` in the shared-core contention run), an undirected trigger evaluates the reverse direction as `potential_resource_contention` as well; distinguishing aggressor vs victim relies on inspecting `z`-score direction (`+4.12` CPU core expansion on aggressor vs `-5.88` starved cores on victim) and security alerts (`CG-RULE-002`/`003`).
2. **Controlled Single-Core Contention vs Host Hardware:** Because the WSL2 host provides 16 logical CPUs and high-throughput NVMe storage, bounded container quotas (`<= 1 core`) without shared-core pinning (`taskset`) or host saturation do not measurably stall neighbor cgroups (`g3_run_20261217T_baseline` / `_contention`).
3. **Shared WSL2 Host & Memory PSI Non-Zero Limit:** All `kind` nodes share one WSL2 Linux kernel and virtual disk (`8:48`), preventing claims of physical node/storage isolation, and non-zero live kernel `memory.pressure` stalls remain unverified under non-OOM constraints.
4. **Deferred Gates:** Gate G4 (safe reversible containment) and Gate G5 (comparative evaluation) remain intentionally out of scope.
