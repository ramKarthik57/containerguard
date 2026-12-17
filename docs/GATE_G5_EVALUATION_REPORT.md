# ContainerGuard Gate G5 — Comprehensive Evaluation Report
**Phase / Gate:** Gate G5 — Comprehensive Evaluation (Audit-Only & Dry-Run)  
**Branch:** `first-review`  
**Posture:** Audit-only & dry-run operational; real enforcement remains disabled pending independent Gate G4 Part A approval

---

## 1. Summary of Evaluated Datasets (`scripts/gate_g5_eval.py`)
Evaluated **2,295** execution events, **1,217** resource samples, **19** correlation records, and **1** end-to-end dry-run containment plan across `g2_run_20261217T_closure`, `g3_run_20261217T_closure`, and `g4_run_20261217T_e2e_dryrun` ([g5_evaluation_metrics.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g5/g5_evaluation_metrics.txt)):

| Metric Category | Measured Result | Scope / Qualification |
| :--- | :--- | :--- |
| **Correlation Accuracy (`finalized_n=13`)** | `TP=2, FP=0, TN=11, FN=0` (`Precision=1.0000`, `Recall=1.0000`, `F1=1.0000`, `FPR=0.0000`) | Controlled lab scenarios (`g3_run_20261217T_closure`, `g4_run_20261217T_e2e_dryrun`); not universal production accuracy |
| **Source Attribution Accuracy** | `2/2` (`100%`) demand-expander sources attributed; `0` reverse victim attributions | Labelled co-located CPU contention scenarios |
| **Correlation Computation Latency (`n=19`)** | `min=38 µs`, `avg=62.47 µs`, `stddev=16.83 µs`, `max=100 µs` | Per-pair evaluation latency |
| **Resource Telemetry Accuracy (`G2_closure`)** | CPU aligned diff `1.38%` (`0.1992` vs `0.2020 cores`); exact throttling (`51==51`), CPU PSI (`4,021,129 µs`), I/O write (`6,295,552 B`), I/O PSI (`19,599 µs`) | Time-aligned bounded cgroup v2 workloads |
| **Event Ingestion & Persistence** | `0` kernel ringbuf drops, `0` userspace loss, `100%` SQLite/JSONL parity | Verified across all evaluated runs |
| **Affected-Workload Latency (`W1_victim`)** | Idle: `31.14 ± 3.21 ms` (max `40 ms`); Burst: `83.60 ± 27.06 ms` (max `110 ms`); Recovery: `31.08 ± 4.00 ms` (max `40 ms`) | Independent `probe_latency.log` (`+168.5%` burst slowdown, full recovery) |
| **Separate-Node Control (`W2_remote`)** | Idle: `30.00 ± 3.05 ms`; Burst: `32.19 ± 4.20 ms`; Recovery: `30.46 ± 3.72 ms` | Independent `probe_latency.log` (`+7.3%`) |
| **Dry-Run Decision Accuracy** | `1/1` (`dry_run_planned`, `0` cgroup mutations) | `g4_run_20261217T_e2e_dryrun` |
| **Mock-Actuator SQLite Lifecycle** | `100%` pass (`intent_pending -> active -> rolled_back`, `apply_failed`, `rollback_failed -> retry -> rolled_back`, `0` PK collisions) | `TestContainmentSQLiteLifecycleWithoutPKCollisions` |

## 2. Explicitly Unverified Metrics
- **Multi-Trial Live `bounded_enforce` Containment Effectiveness:** **Unverified** (live enforcement remains disabled; historical `g4_run_20261217T_reversible` is preserved as component-level actuator evidence only).
- **Non-Zero Live `memory.pressure` Reclaim Stalls:** **Unverified** (host OOM/swap stress disallowed in shared WSL2 lab).
