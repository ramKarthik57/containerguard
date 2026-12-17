# ContainerGuard Gate G4 — Safe and Reversible Containment Architecture

## 1. Design Principles & Fail-Closed Safety Posture
Gate G4 introduces bounded, reversible cgroup v2 resource-control containment (`internal/containment`) while keeping `mode: audit` as the default. No process termination (`SIGKILL`), node-wide configuration changes, or production enforcement is permitted.

## 2. Mandatory Safety Prerequisites (`Manager.EvaluateAndPlan`)
Every containment evaluation must pass **all** of the following checks before planning or acting:
1. **Explicit Mode & Operator Authorization:** `ModeAudit` always rejects; `ModeDryRun` plans without mutating cgroups; `ModeBoundedEnforce` requires `Enabled=true` AND `OperatorApproved=true`.
2. **Irreversible Run Validity:** Rejected if `runInvalidated` is true (`MarkRunInvalidated`).
3. **Finalized Correlation & Verified Precedence:** Requires `WindowState == WindowFinalized`, `Classification == ClassPotentialResourceContention`, `SourceHypothesis == "demand_expander"`, `TargetAttributionEligible == true`, `SourcePrecedesAffected == true` (with non-zero `srcOnset` & `vicOnset`), `len(SharedAxes) > 0`, and `HeuristicImpactIndex >= MinImpactIndex`. Pressure-only victims (`pressure_only_victim`) are **never** targeted.
4. **Trusted Tenant Provenance & Disposable Allowlist:** Requires non-cluster, non-UNMAPPED tenant with trusted `TenantSource` and `AttributionConfidence != "low"`, plus explicit prefix/name match in `Policy.AllowedWorkloads`.
5. **Duplicate/Concurrent Prevention & Runtime Revalidation:** Rejects concurrent active actions or cooldown violations on the same `ContainerID`, and invokes `RuntimeIdentityProvider.VerifyContainerIdentity` + cgroup inode verification (`CgroupV2Actuator.resolveAndVerify`) immediately before writing `cpu.max`.

## 3. Reversible Actuation & Rollback
- **Pre-Action Snapshot:** `CgroupV2Actuator.Snapshot` reads and stores `OriginalSnapshot.CPUMaxRaw` (e.g. `100000 100000`).
- **Bounded TTL & Shutdown Rollback:** `ExpireAndRollback()` restores `OriginalSnapshot` once `ActionTTL` elapses; `RollbackAll()` restores all active containments on daemon shutdown.
- **Audit Trail:** Every rejection, dry-run plan, active throttle, rollback, or rollback failure is persisted to `containment_actions` (SQLite) and `containment_actions.jsonl` and exposed read-only at `GET /api/containment`.
