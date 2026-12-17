# ContainerGuard Gate G5 — Comprehensive Evaluation Report
**Phase / Gate:** Gate G5 — Retrospective Evaluation & Review Readiness  
**Branch:** `first-review`  
**Posture:** Audit-only & dry-run operational; real enforcement remains disabled

---

## 1. Evaluated Datasets & Read-Only Verification (`scripts/gate_g5_eval.py`)
Re-evaluated **2,295** execution events, **1,217** resource samples, **19** correlation records, and **1** end-to-end dry-run containment plan across `g2_run_20261217T_closure`, `g3_run_20261217T_closure`, and `g4_run_20261217T_e2e_dryrun` using read-only SQLite connections (`?mode=ro`) and `PRAGMA integrity_check = ok` ([g5_evaluation_metrics.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g5/g5_evaluation_metrics.txt)).

## 2. Correlation Classification Breakdown (Corrected Methodology)
Out of **19** total correlation records:
- **2** `potential_resource_contention` (both co-located `g3-alpha-source -> g3-beta-victim-w1`)
- **5** `same_tenant_activity` or `unrelated_or_independent`
- **6** finalized `insufficient_evidence` (unmapped Docker baseline containers)
- **6** `incomplete_shutdown` (terminated during daemon shutdown)

**Defensible Coverage & Lab Agreement:**
- **Conclusive Classification Coverage:** **7/13 (53.85%)** of finalized records; **7/19 (36.84%)** of all records.
- **Conclusive Lab Agreement:** **7/7** (`2/2` recorded positive cases identified; **`0`** reverse victim attributions).
- *Qualification:* `insufficient_evidence` records are **not** counted as confirmed true negatives, and universal recall/F1 cannot be claimed from emitted records alone.

## 3. Latency, Telemetry & Lifecycle Summary
- **Correlation Computation Latency (`n=19`):** `min=38 µs`, `avg=62.47 µs`, `stddev=16.83 µs`, `max=100 µs`.
- **Affected-Workload Latency (`W1_victim`):** Idle `31.14 ± 3.21 ms` -> Burst `83.60 ± 27.06 ms` (`+168.5%`) -> Recovery `31.08 ± 4.00 ms` (vs `W2_remote` `30.00 ± 3.05 ms` -> `32.19 ± 4.20 ms` -> `30.46 ± 3.72 ms`).
- **Dry-Run & SQLite Lifecycle:** `1/1` end-to-end `dry_run_planned` (`g4_run_20261217T_e2e_dryrun`); `TestContainmentSQLiteLifecycleWithoutPKCollisions` verified all SQLite rows (`intent_pending`, `active`, `apply_failed`, `rollback_failed`, `rolled_back`) with `0` PK collisions.
- **Unverified Metrics:** Live multi-trial `bounded_enforce` effectiveness, non-zero `memory.pressure` reclaim stalls, daemon CPU/RSS overhead, and sustained high-rate throughput remain **Unverified**.
