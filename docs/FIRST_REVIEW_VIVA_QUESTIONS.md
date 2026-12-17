# ContainerGuard — First Review Viva Questions & Answers

1. **Q: Does ContainerGuard achieve 100% detection accuracy in production?**
   **A:** No. In our controlled lab runs (`g3_run_20261217T_closure`, `g4_run_20261217T_e2e_dryrun`), **7/7** conclusive classifications agreed with labelled scenarios (`2/2` positive contention, `0` reverse victim attributions), while **6/19** were `insufficient_evidence` and **6/19** were `incomplete_shutdown`. Universal recall cannot be claimed from emitted records alone.
2. **Q: Why was `potential_resource_contention` not triggered on the victim in reverse?**
   **A:** Gate G3 separates **demand expansion** (CPU cores / IO write growth) from **resource deprivation** (PSI / throttling / CPU drop). A starved victim never qualifies as a contention source.
3. **Q: Is live enforcement enabled?**
   **A:** No. `mode: audit` is the default, and `dry_run` is demonstrated end-to-end. `ModeBoundedEnforce` requires explicit operator approval, immutable 7-field workload binding, `Sink`, and `RuntimeIdentityProvider`, and remains disabled pending independent safety sign-off.
4. **Q: Does the expiration watchdog survive `SIGKILL`?**
   **A:** No. `StartWatchdog` is an in-process goroutine; crash recovery relies on `ReconcilePendingRollbacks` at daemon restart (not yet wired into `main.go` startup).
