# ContainerGuard Gate G2 — Resource Telemetry & Pressure Stall Information (PSI) Architecture

## 1. Overview & Architectural Isolation
Gate G2 adds read-only cgroup v2 CPU, Memory, Block I/O, and Linux Pressure Stall Information (`some`/`full` PSI) telemetry alongside Gate G1's execution-event attribution pipeline without altering active containment (`mode: audit`, stage-disabled containment) or Gate G0/G1 security boundaries.

- **Preferred Mode:** Unified single-kernel host collector ([HybridResolver](file:///home/ram/ebpf-smoke-test/internal/k8s/hybrid_resolver.go)) on the shared WSL2 kernel.
- **Decoupled Bounded Sampler Goroutine:** [Sampler](file:///home/ram/ebpf-smoke-test/internal/resource/sampler.go) enforces bounded intervals (`[200ms, 60s]`, `1s` default) and optional `max_samples` / `max_duration` operational caps (without deleting historical evidence), reading read-only sysfs/cgroup files and persisting via its own [MultiSink](file:///home/ram/ebpf-smoke-test/internal/resource/sink.go) (`resource_samples.jsonl` + `resource_samples` SQLite table).
- **Orderly Synchronous Shutdown:** `cmd/containerguard` stops the sampler context and awaits full completion (`stopResourceSampler()`) BEFORE closing SQLite/JSONL sinks so no late sample writes race against sink shutdown.
- **Single-Pass Canonical Deduplication:** Sampler targets `TargetProvider.CanonicalContainers()`, which enforces `K8sResolver` freshness checks (`MetadataTTL`), excludes stale/expired pods, excludes descendant child sub-cgroups from double-counting, excludes `kind` node containers from workload sums, and deduplicates `CgroupID`/`ContainerID` once per interval.

---

## 2. Collected Cgroup v2 & PSI Signals (`internal/resource`)

| Domain | Cgroup v2 Files | Key Metrics & Derived Rates | Validity, Baseline & Availability Semantics |
| :--- | :--- | :--- | :--- |
| **CPU** | `cpu.stat`, `cpu.max`, `cpu.weight`, `cpu.pressure` | `usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`, `cores_consumed`, `percent_single_cpu`, `quota_utilization_pct` | `unlimited_quota: true` and `quota_utilization_pct: null` when `cpu.max` starts with `max`; per-domain `CPUValid` prevents zero-baseline spikes after interruptions |
| **Memory** | `memory.current`, `memory.max`, `memory.high`, `memory.stat`, `memory.events`, `memory.pressure` | Instantaneous `current_bytes`, `anon`/`file`/`kernel`/`slab`/`pagetables`/`shmem`/`sock`, cumulative `memory.events` (`low`/`high`/`max`/`oom`/`oom_kill`) + interval deltas | `unlimited_max: true` and `limit_utilization_pct: null` when `memory.max == "max"`; `MemEvValid` tracked independently of CPU/IO |
| **Block I/O** | `io.stat`, `io.max`, `io.pressure` | Per `major:minor` `rbytes`, `wbytes`, `rios`, `wios`, `dbytes`, `dios`; interval throughput `read_bytes_per_sec`, `write_bytes_per_sec`; configured `io.max` limits | Strict key/device parsing (`ParseIOStat`); empty pre-I/O file vs disappearing/reappearing device (`IOEverSeen`) handled explicitly; shared WSL2 disk (`8:48`) provides no physical disk isolation |
| **PSI** | `cpu.pressure`, `memory.pressure`, `io.pressure` | `some` and optional `full` windows: `avg10` (%), `avg60` (%), `avg300` (%), cumulative `total_usec`, interval `delta_total_usec` & `interval_pressure_pct` | Validates finite non-negative floats and `total` integers; `some`/`full` baselines tracked per category; valid zero pressure stays `"available"` while missing/malformed/error never becomes zero |

---

## 3. Correctness, Recovery & Collision-Resistant Run Isolation
1. **Preflight Freshness Guard:** `K8sResolver.CanonicalContainers()` checks `isMetadataFreshLocked(now)` and returns `nil` if the Kubernetes API is unreachable or stale beyond `metadata_ttl`.
2. **Independent Domain Recovery & Resets:** Each prior state (`CPUValid`, `MemEvValid`, `IOValid`, `CPUPSISomeValid`/`FullValid`, etc.) invalidates immediately on read/parse errors (`delta_status="partial"` / `"recovered"`) so returning from an unavailable tick establishes a fresh baseline rather than diffing against `0`. Container restarts (`container_id`/`cgroup_id` changes) reset cleanly to `delta_status="baseline"`.
3. **Exclusive Run Initialization & Collision Accounting:** Both [runid.go](file:///home/ram/ebpf-smoke-test/internal/storage/runid.go), `prepareExclusiveResourcePaths` in `cmd/containerguard`, and `MultiSink` (`O_CREATE|O_EXCL`, SQLite strict `INSERT` before JSONL write) fail closed before opening pre-existing DBs/logs or duplicate `sample_id`s, surfacing `duplicate_collisions` and `persistence_failures`.

---

## 4. Dashboard & Storage Integration
- **SQLite Table:** Separate `resource_samples` table ([sqlite.go](file:///home/ram/ebpf-smoke-test/internal/storage/sqlite.go)) with `WAL` + `busy_timeout=5000` preserving existing `events`, `alerts`, and `mitigations` schemas unchanged.
- **Web API & UI ([cmd/cg-web](file:///home/ram/ebpf-smoke-test/cmd/cg-web/main.go)):** Read-only `GET /api/resources` (`?tenant=`, `?namespace=`, `?pod=`, `?container_id=` + `containers` selector, `age_seconds`, `is_stale`, `all_stale`), allowlisted `?preset=resources`, and light-theme UI showing explicit `"unavailable"` rates (never zero when invalid) and stale historical banners while preserving loopback-only binding.
