# ContainerGuard Gate G2 — Resource Telemetry & Pressure Stall Information (PSI) Architecture

## 1. Overview & Architectural Isolation
Gate G2 adds read-only cgroup v2 CPU, Memory, Block I/O, and Linux Pressure Stall Information (`some`/`full` PSI) telemetry alongside Gate G1's execution-event attribution pipeline without altering active containment (`mode: audit`, stage-disabled containment) or Gate G0/G1 security boundaries.

- **Preferred Mode:** Unified single-kernel host collector ([HybridResolver](file:///home/ram/ebpf-smoke-test/internal/k8s/hybrid_resolver.go)) on the shared WSL2 kernel.
- **Decoupled Sampler Goroutine:** [Sampler](file:///home/ram/ebpf-smoke-test/internal/resource/sampler.go) runs on its own configurable interval (`1s` default) reading read-only sysfs/cgroup files and persisting via its own [MultiSink](file:///home/ram/ebpf-smoke-test/internal/resource/sink.go) (`resource_samples.jsonl` + `resource_samples` SQLite table), so periodic sysfs reads or disk flushes cannot slow or stall eBPF ring-buffer ingestion.
- **Single-Pass Canonical Deduplication:** Sampler targets `TargetProvider.CanonicalContainers()`, which enforces `K8sResolver` freshness checks (`MetadataTTL`), excludes stale/expired pods, excludes descendant child sub-cgroups from double-counting, excludes `kind` node containers from workload sums, and deduplicates `CgroupID`/`ContainerID` once per interval.

---

## 2. Collected Cgroup v2 & PSI Signals (`internal/resource`)

| Domain | Cgroup v2 Files | Key Metrics & Derived Rates | Availability / Unlimited Representation |
| :--- | :--- | :--- | :--- |
| **CPU** | `cpu.stat`, `cpu.max`, `cpu.weight`, `cpu.pressure` | `usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`, `cores_consumed`, `percent_single_cpu`, `quota_utilization_pct` | `unlimited_quota: true` and `quota_utilization_pct: null` when `cpu.max` starts with `max`; never reports `0%` for unlimited quota |
| **Memory** | `memory.current`, `memory.max`, `memory.high`, `memory.stat`, `memory.events`, `memory.pressure` | Instantaneous `current_bytes`, `anon`/`file`/`kernel`/`slab`/`pagetables`/`shmem`/`sock`, cumulative `memory.events` (`low`/`high`/`max`/`oom`/`oom_kill`) + interval deltas | `unlimited_max: true` and `limit_utilization_pct: null` when `memory.max == "max"`; gauges vs cumulative event counters strictly separated |
| **Block I/O** | `io.stat`, `io.max`, `io.pressure` | Per `major:minor` `rbytes`, `wbytes`, `rios`, `wios`, `dbytes`, `dios`; interval throughput `read_bytes_per_sec`, `write_bytes_per_sec`; configured `io.max` limits | Empty `io.stat` prior to first I/O treated as `0` baseline only for subsequent ticks on the SAME tracked container instance. Shared WSL2 virtual disk (`8:48`) cannot guarantee physical I/O isolation across tenants. |
| **PSI** | `cpu.pressure`, `memory.pressure`, `io.pressure` | `some` and optional `full` windows: `avg10` (%), `avg60` (%), `avg300` (%), cumulative `total_usec`, interval `delta_total_usec` & `interval_pressure_pct` | Valid zero pressure stays `status: "available"`; missing/EOPNOTSUPP/EACCES/error return `status: "unsupported"/"unavailable"/"permission_denied"/"error"` with `null` windows—never fabricated |

---

## 3. Correctness & Collision-Resistant Run Isolation
1. **Preflight Freshness Guard:** `K8sResolver.CanonicalContainers()` checks `isMetadataFreshLocked(now)` and returns `nil` if the Kubernetes API is unreachable or stale beyond `metadata_ttl`.
2. **Container Restart & Counter Reset Handling:** Baseline state is keyed strictly by immutable `container_id`. If `cgroup_id` changes, `container_id` changes, or any cumulative counter (`usage_usec` or per-device `io.stat`) decreases across samples, interval deltas are suppressed (`is_delta_valid=false`), `generation` increments, and negative wraparounds are never emitted.
3. **Exclusive Run Directories:** Both [runid.go](file:///home/ram/ebpf-smoke-test/internal/storage/runid.go) (`ValidateRunID`, `CreateExclusiveRunDir`) and `scripts/gate_g{1,2}_live_smoke.sh` validate run identifiers and fail closed if an output directory already exists, preventing accidental deletion or SQLite overwrite across experimental runs. Each `ResourceSample` uses `sample_id = "<run_id>-<seq>-<cid12>"` as primary key.

---

## 4. Dashboard & Storage Integration
- **SQLite Table:** Separate `resource_samples` table ([sqlite.go](file:///home/ram/ebpf-smoke-test/internal/storage/sqlite.go)) preserving existing `events`, `alerts`, and `mitigations` schemas unchanged.
- **Web API & UI ([cmd/cg-web](file:///home/ram/ebpf-smoke-test/cmd/cg-web/main.go)):** Read-only `GET /api/resources` (with safe parameterized `?tenant=`, `?namespace=`, `?pod=`, `?container_id=` filtering), allowlisted `?preset=resources`, and light-theme Resource & PSI table displaying utilization, limits, throttling, I/O throughput, PSI status badges, and stale/baseline indicators while preserving loopback-only binding and read-only defaults.
