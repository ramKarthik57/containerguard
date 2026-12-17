# ContainerGuard — Limitations and Future Work

1. **Real Enforcement Disabled:** `ModeBoundedEnforce` remains disabled in production/lab defaults. The single historical `g4_run_20261217T_reversible` run is component-level actuator evidence only and does not establish generalizable live containment effectiveness.
2. **In-Process Watchdog & Restart Reconciliation:** `StartWatchdog` is an in-process goroutine and does not survive `SIGKILL` crashes; `ReconcilePendingRollbacks` is implemented and unit-tested but not yet wired into daemon startup.
3. **Shared WSL2 Host & Memory PSI:** All `kind` nodes share one Linux kernel and virtual block device (`8:48`), and non-zero `memory.pressure` reclaim stalls remain unverified under non-OOM lab constraints.
4. **Unverified Benchmarks:** Multi-trial statistical evaluation, daemon CPU/RSS overhead, and sustained high-rate event throughput remain future work.
