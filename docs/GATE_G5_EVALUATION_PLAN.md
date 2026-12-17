# ContainerGuard Gate G5 — Comprehensive Evaluation Plan

## 1. Scope & Ground-Truth Methodology
Gate G5 evaluates ContainerGuard's complete **audit-only and dry-run** pipeline using independently captured ground-truth measurements across:
1. **Resource Telemetry Accuracy (`g2_run_20261217T_closure`):** Raw cgroup v2 sysfs snapshots (`cpu.stat`, `io.stat`, `cpu.pressure`, `io.pressure`, `memory.current`) compared against ContainerGuard's `resource_samples` SQLite/JSONL records.
2. **Cross-Tenant Correlation & Negative Controls (`g3_run_20261217T_closure`, `g4_run_20261217T_e2e_dryrun`):** Labelled scenarios covering normal idle, same-tenant activity, co-located CPU contention (`taskset -c 0`), separate-node negative controls, pressure-only reverse-direction rejection, and container restart (`insufficient_evidence`).
3. **Affected-Workload Latency:** Independent application-level `probe_latency.log` wall-clock measurements (`idle`, `burst`, `recovery`).
4. **Dry-Run & Mock-Actuator Lifecycle Reliability:** End-to-end `dry_run_planned` decision accuracy (`g4_run_20261217T_e2e_dryrun`) and real SQLite + `MockActuator` lifecycle tests (`TestContainmentSQLiteLifecycleWithoutPKCollisions`).

## 2. Explicit Boundaries
- **No Unverified Claims:** Live `bounded_enforce` containment effectiveness is **not** claimed from the dry-run pipeline or the single historical `g4_run_20261217T_reversible` actuator experiment.
- **Unverified Metrics:** Non-zero live `memory.pressure` reclaim stalls and multi-trial live `bounded_enforce` recovery distributions are explicitly marked **Unverified**.
