# ContainerGuard Gate G4 Final Safety Report
**Phase / Gate:** Gate G4 Final Targeted Safety Closure  
**Branch:** `first-review`  
**Base Commit:** `8884ed574d67ee3d24751dd137956bca79ee8458`  
**Posture:** Audit-only & dry-run operational; real enforcement (`ModeBoundedEnforce`) remains disabled pending operator authorization

---

## 1. Targeted Safety Corrections Completed (Part A, Items 1–12)

1. **SQLite Lifecycle Primary-Key Collision Fixed:** Separated stable `LifecycleID` (`<runID>-lc-<seq>`) from unique per-event `ActionID` (`<runID>-lc-<seq>-intent`, `-active`, `-apply-failed`, `-rb-<seq>`) in [types.go](file:///home/ram/ebpf-smoke-test/internal/containment/types.go) and [manager.go](file:///home/ram/ebpf-smoke-test/internal/containment/manager.go).
2. **Real SQLite + MockActuator Integration Tests:** Added [sqlite_lifecycle_test.go](file:///home/ram/ebpf-smoke-test/internal/containment/sqlite_lifecycle_test.go) (`TestContainmentSQLiteLifecycleWithoutPKCollisions`) verifying `intent_pending -> active -> rolled_back`, `apply_failed`, and `rollback_failed -> retry -> rolled_back` against actual SQLite.
3. **Mandatory Sink & Identity Provider:** `ModeBoundedEnforce` rejects `nil` `RuntimeIdentityProvider` or `nil` `Sink`.
4. **Mandatory Immutable Workload Binding:** `matchesApprovedBinding` requires all 7 fields (`ContainerID`, `PodUID`, `Namespace`, `NodeName`, `Tenant`, `CgroupPath`, `CgroupID != 0`) to be non-empty and exact-matched.
5. **CPU Quota-to-Period Ratio Comparison:** `parseCPUMaxRatio` compares `origQuota/origPeriod <= proposedQuota/proposedPeriod` so stricter pre-existing restrictions are never relaxed.
6. **Restoration Readback Verification:** `rollbackRecord` calls `ReadCPUMax` after `Restore` and marks `StatusRollbackFailed` (preserving `active` for retry) if readback does not match `OriginalSnapshot.CPUMaxRaw`.
7. **Timestamp & RunID Validation:** Rejects missing, future-dated (`> now + 5s`), or stale (`> MaxCorrelationAge`) correlations and empty `RunID`.
8. **Run Invalidation Propagation:** [main.go](file:///home/ram/ebpf-smoke-test/cmd/containerguard/main.go) propagates both `resSink` and `corrSink` invalidations directly to `g4Mgr.MarkRunInvalidated(reason)`.
9. **Watchdog Crash-Survival Boundary:** Documented explicitly that `StartWatchdog` is an in-process goroutine and does **not** survive `SIGKILL` process termination; recovery after an unexpected crash relies on `ReconcilePendingRollbacks` at daemon restart.
