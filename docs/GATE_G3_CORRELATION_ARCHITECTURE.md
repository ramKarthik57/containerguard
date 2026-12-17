# ContainerGuard Gate G3 — Cross-Tenant Impact Correlation Architecture & Mathematical Methodology

## 1. Purpose & Trust Boundaries
Gate G3 adds an isolated, asynchronous, read-only correlation subsystem ([internal/correlation](file:///home/ram/ebpf-smoke-test/internal/correlation/engine.go)) integrating:
1. Committed eBPF execution events and security alerts (`detection.Alert`),
2. Administrator-verified Kubernetes & container runtime identities (`WorkloadRef`, `tenant_source`, `attribution_confidence`),
3. Gate G2 cgroup v2 resource & PSI samples (`resource.ResourceSample`),
4. Shared-node / shared-kernel topology metadata (`shared_node`, `shared_host_kernel`, `shared_block_device`).

All correlation operates strictly in `mode: audit` with containment stage-disabled (`allow_cgroup_kill_escalation: false`, loopback-only `127.0.0.1` web console and Prometheus endpoints). Neither alerts nor heuristic impact scores trigger active enforcement or classify another tenant as malicious.

---

## 2. Preflight Safeguards & Measurement Eligibility (`internal/resource/eligibility.go`)
1. **Per-Domain Eligibility Validation:** Consumers never rely on `ResourceSample.IsDeltaValid` as blanket proof that every metric is usable. [ValidateEligibility](file:///home/ram/ebpf-smoke-test/internal/resource/eligibility.go) validates each domain independently (`cpu`, `memory`, `memory_events`, `io`, `cpu_psi`, `memory_psi`, `io_psi`) for identity (`ContainerID != ""`, `CgroupID != 0`, matching `Generation`), run status (`!RunInvalidated`), freshness (`MaxAge`), positive actual sampling interval (`IntervalSeconds`), finite non-negative values, `Status == StatusAvailable`, and domain `HasValidDelta`.
2. **All-Path Isolation & Positive Bounds:** [prepareExclusiveResourcePaths](file:///home/ram/ebpf-smoke-test/cmd/containerguard/main.go) validates `events_log`, `alerts_log`, `mitigations_log`, `resources_log`, `correlations_log`, and `sqlite.path` before opening any sinks, and [policy.Validate](file:///home/ram/ebpf-smoke-test/internal/policy/policy.go) rejects Gate G3 / bounded research configs unless `max_samples > 0` or `max_duration > 0`.
3. **Split-Write & Shutdown-Timeout Run Invalidation:** [resource/sink.go](file:///home/ram/ebpf-smoke-test/internal/resource/sink.go) and [correlation/sink.go](file:///home/ram/ebpf-smoke-test/internal/correlation/sink.go) persist SQLite first and JSONL second (`O_CREATE|O_EXCL`). If JSONL write fails after SQLite succeeds, `ErrSplitWriteInvalidated` is raised, a `.invalid` sidecar file is written, and SQLite `run_manifests` marks the run `invalid_split_write`. Shutdown drain timeouts mark `invalid_shutdown_timeout`. Any invalidated run fails `IsRunValidForResearch` and collapses correlation classification to `insufficient_evidence`.

---

## 3. Baseline Modeling & Time-Window Alignment (`internal/correlation/baseline.go`)
- **Rolling Per-Container Histories:** Bounded chronological ring (`BaselineHistoryLimit = 120`) inserts delayed/out-of-order samples by timestamp and segregates samples by immutable `container_id` and `generation` so restarts never blend across incompatible baselines.
- **Interval-Overlap Time Weighting:** For rate/delta metrics covering `[t_i - dt_i, t_i]`, each window mean weights sample $i$ by exact interval overlap $w_i = |[t_i - dt_i, t_i] \cap [W_{\text{start}}, W_{\text{end}}]|$:
  $$\bar{x}_w = \frac{\sum_{i \in \mathcal{E}(d)} w_i x_i}{\sum_{i \in \mathcal{E}(d)} w_i}$$
  where $\mathcal{E}(d)$ is the set of eligible samples passing `ValidateEligibility(s, d, pol)`. Instantaneous memory gauges use samples whose timestamp lies in $[W_{\text{start}}, W_{\text{end}}]$.
- **Windows Relative to Trigger Timestamp $t_0$:**
  - **Pre-event Baseline:** $[t_0 - W_{\text{pre}}, t_0)$ (`MinBaselineSamples >= 3` required; sample standard deviation floored per unit so near-zero idle baselines avoid division-by-zero),
  - **Event-Associated Observation:** $[t_0, t_0 + W_{\text{obs}}]$,
  - **Post-event Recovery:** $(t_0 + W_{\text{obs}}, t_0 + W_{\text{obs}} + W_{\text{rec}}]$.

---

## 4. Explainable Impact Classification & Heuristic Formula (`internal/correlation/engine.go`)
Each candidate `(Source, Affected)` pair yields an explicit category:
- `insufficient_evidence`: unverified/unmapped tenant provenance, run invalidated, `< MinBaselineSamples`, or zero eligible rate domains.
- `same_tenant_activity`: verified equal non-cluster tenants (`Source.Tenant == Affected.Tenant`) with active surge or alert.
- `unrelated_or_independent`: source trigger exhibited no surge (`!srcSurged`), neighbor stayed within baseline (`!vicDegraded`), or affected workload deviated earlier (`vicOnset < t_0 - 1s` relative to early pre-window median).
- `potential_resource_contention`: cross-tenant, source surged, neighbor degraded after onset, co-located on same logical node (`SharedNode = true`), `HeuristicImpactIndex >= ScoreThreshold`, and `CompletenessRatio >= 0.6`.
- `cross_tenant_temporal_association`: cross-tenant concurrent shift on separated logical nodes or below contention threshold.

**Heuristic Impact Index Formula (Explicitly Non-Probabilistic):**
$$\text{HeuristicImpactIndex} = \text{clip}_{[0,1]}\Big(\big(0.35 \cdot S_{\text{src}} + 0.35 \cdot S_{\text{vic}} + 0.20 \cdot T_{\text{align}} + 0.10 \cdot P_{\text{prox}}\big) \cdot C_{\text{comp}}\Big)$$
where:
- $S_{\text{src}}, S_{\text{vic}} \in [0, 1]$: capped normalized maximum deviation across eligible CPU (`z/6`), throttling (`delta/10`), IO (`ratio/10`), CPU/Memory PSI (`delta_pct/25`), and IO PSI (`delta_pct/5`),
- $T_{\text{align}} \in \{0.0, 0.5, 0.75, 1.0\}$: `1.0` for `SourcePrecedesAffected && RecoveryObserved`, `0.75` for precedence without observed recovery, `0.5` for concurrent onset,
- $P_{\text{prox}} \in \{0.25, 1.0\}$: `1.0` on same logical node, `0.25` across separated logical `kind` nodes (acknowledging shared WSL2 host kernel/disk `8:48` without treating separate nodes as in-node co-scheduling),
- $C_{\text{comp}} \in [0, 1]$: eligible sample completeness across baseline + observation windows.

Every persisted `CorrelationRecord` attaches `AlternativeExplanations` and explicit WSL2 single-kernel / virtual block (`8:48`) `Limitations`.
