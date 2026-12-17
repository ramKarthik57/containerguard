# ContainerGuard Gate G4 Verification Report
**Phase / Gate:** Gate G4 — Safe and Reversible Containment  
**Branch:** `first-review`  
**Preserved Checkpoints:** Gate G3 Closure `8965a20200ae4e707205d28fc0414ecb7ad49499`, Gate G3 Initial `276fe23`, Gate G2 Closure `6a0edf2`, Gate G1 Closure `cbc67cf`, Gate G0 `48b76c9`, `master` / `origin/master` `e3834f6`, Frozen Phase I Milestone `b8f70f5`  
**Posture:** `mode: audit` default, reversible cgroup v2 `cpu.max` throttling only on explicitly allowlisted disposable workloads with operator approval

---

## 1. Gate G3 Residual Prerequisites Resolved
- **Temporal Precedence (`internal/correlation/engine.go`):** Corrected `SourcePrecedesAffected` to require `!srcOnset.IsZero() && !vicOnset.IsZero() && !vicOnset.Before(srcOnset)` so missing source onset can never qualify as verified precedence.
- **G3 Documentation Clarification (`docs/GATE_G3_VERIFICATION_REPORT.md`):** Labeled original G3 runs as historical and distinguished the `12s` experimental recovery phase from the `5s` configured correlation recovery window.

---

## 2. Unit & Race Regression Suite (`internal/containment/manager_test.go`)
All **19** testable packages (`105` total test & subtest runs) passed with `-race` and exit code `0`:
- `TestContainmentAllSafetyPrerequisitesAndRejectionCases`: Verifies audit-only default, pressure-only victim rejection, missing/simultaneous onset rejection, missing resource-axis rejection, incomplete window rejection, untrusted tenant rejection, non-allowlisted workload rejection, missing operator approval rejection, stale/recreated container identity rejection, and invalidated run rejection.
- `TestContainmentDryRunApplyExpirationRollbackAndFailure`: Verifies dry-run zero-mutation planning, bounded `cpu.max` enforcement preserving pre-existing `50000 100000` snapshot, duplicate/concurrent rejection, TTL expiration rollback, rollback failure recording (`StatusRollbackFailed`), and audit sink parity.

---

## 3. Controlled Live Reversible Validation (`g4_run_20261217T_reversible`)
Executed via [gate_g4_live_smoke.sh](file:///home/ram/ebpf-smoke-test/scripts/gate_g4_live_smoke.sh) + [cmd/cg-g4-verify](file:///home/ram/ebpf-smoke-test/cmd/cg-g4-verify/main.go) on disposable allowlisted pod `g4-disposable-noisy` (`alpha-corp`, `worker`):
- **Pre-Action `cpu.max`:** `100000 100000`
- **Dry-Run:** `status=dry_run_planned`, `orig_cpu_max="100000 100000"` (zero mutation)
- **Authorized Bounded Throttle (`TTL=4s`):** `status=active`, `proposed="10000 100000"`, `live_during="10000 100000"`
- **TTL Expiration Rollback:** `status=rolled_back`, `restored="100000 100000"`, `live_after="100000 100000"` (`PRE_ACTION_CPU_MAX == RESTORED_CPU_MAX`)
- **SQLite & JSONL Parity:** `PRAGMA integrity_check = ok`; `3/3` `containment_actions` records matched 100% between SQLite and `containment_actions.jsonl`.

---

## 4. Known Limitations
1. **Single-Metric Actuation Scope:** Live Gate G4 validation exercised reversible `cpu.max` throttling; `io.max` throttling remains represented in the type model and deferred if needed.
2. **Deferred Gate:** Gate G5 (comparative evaluation) remains out of scope until Gate G4 is independently verified.
