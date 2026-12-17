# ContainerGuard

**Resilient eBPF Runtime Security Monitoring, Multi-Tenant Resource Telemetry, and Cross-Tenant Contention Correlation for Linux Containers & Kubernetes**

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20eBPF%20%2F%20CO--RE-informational?style=flat-square&logo=linux&logoColor=white)](https://ebpf.io/)
[![Status](https://img.shields.io/badge/Status-First%20Review%20Research%20Prototype-amber?style=flat-square)](#research-limitations)
[![Mode](https://img.shields.io/badge/Default%20Mode-Audit--Only%20%2B%20Dry--Run-success?style=flat-square)](#security--safety-defaults)

> **Important Prototype Notice:** ContainerGuard is an academic **First Review research prototype** (20CYS499 Project Phase II). **Audit-only and dry-run modes are verified; real destructive enforcement remains disabled by default.** It is not a production-ready enforcement system.

---

## Overview & Research Motivation

Existing container runtime security tools typically focus on **either** syscall/process auditing **or** coarse resource monitoring, without linking security-relevant execution anomalies to **cross-tenant resource contention** (noisy-neighbor interference) under a verifiable telemetry loss accounting model.

**ContainerGuard** addresses this gap by combining:
1. **Loss-Aware eBPF Execution Telemetry:** Kernel ring-buffer accounting (`Hooks = Submissions + Drops`) across 5 tracepoints (`execve`, `execveat`, `sched_process_exec`, `sys_exit_execve`, `sys_exit_execveat`).
2. **Trusted Workload & Tenant Attribution:** Cgroup v2 inode + container ID + Kubernetes pod/namespace/tenant resolution.
3. **Cgroup v2 Resource & PSI Telemetry:** Per-container CPU, memory, I/O, and Pressure Stall Information (PSI) sampling.
4. **Cross-Tenant Impact Correlation & Dry-Run Planning:** Heuristic correlation of source demand spikes with co-located victim latency/PSI degradation, producing audit-only dry-run containment plans (`cpu.max` quota reduction) without mutating workloads.

---

## System Architecture

```mermaid
flowchart LR
    K["Linux Kernel (5 eBPF Tracepoints + 16 MiB RingBuf)"] --> C["Go Collector & Loss Invariant (H = S + D)"]
    C --> A["K8s & Docker Attribution (Cgroup v2 + Trusted Tenant)"]
    CG["Cgroup v2 (/sys/fs/cgroup: CPU, Mem, IO, PSI)"] --> R["Resource Telemetry Sampler (1s)"]
    A --> D["Detection Engine (CG-RULE-001..007)"]
    A --> CORR["Cross-Tenant Impact Correlation (Gate G3)"]
    R --> CORR
    D --> CORR
    CORR --> DRY["Dry-Run Containment Planner (Gate G4, Audit-Only)"]
    D --> STORE["SQLite WAL + JSONL Sinks (100% Parity)"]
    R --> STORE
    CORR --> STORE
    DRY --> STORE
    STORE --> WEB["cg-web Read-Only Dashboard (127.0.0.1:8080)"]
    C --> PROM["Prometheus Exporter (127.0.0.1:9115/metrics)"]
```

---

## Verified Experimental Results

The following results were independently reproduced from the archived Gate G2–G4 datasets (`3,532` total records via `scripts/gate_g5_eval.py`) and Gate G1–G5 verification cycles:

| Metric | Independently Verified Result | Scope & Conditions |
| :--- | :--- | :--- |
| **Retrospective Evaluation Dataset** | `2,295` events, `1,217` resource samples, `19` correlations, `1` dry-run plan | Archived G2–G4 SQLite databases (`PRAGMA integrity_check = ok`) |
| **Kubernetes Attribution** | `9/9` labelled probes (`100%` on labelled probes) | Local 3-node `kind` cluster (`containerguard-g1`) |
| **Affected-Workload Latency** | `+168.5%` burst slowdown (`31.14 ms` -> `83.60 ms`) | Controlled co-located CPU contention experiment |
| **Correlation Computation Time** | `62.47 µs` average (`38–100 µs`, `n=19`) | Retrospective Gate G5 evaluation |
| **Correlation Classification** | `2/2` positive cases, `0` reverse attributions (`7/13` conclusive finalized) | Remaining `12/19` were `insufficient_evidence` or incomplete shutdown |

*Note: ContainerGuard does not claim universal 100% detection accuracy or causal attribution accuracy across arbitrary workloads.*

---

## Dashboard Screenshots

### 1. Live Runtime Monitoring & Negative-Control Correlation (Rehearsal 1)
![Live Runtime Monitoring Dashboard](docs/assets/dashboard_live_rehearsal_1.png)
*Captured during live `containerguard-g1` rehearsal (`rehearsal_1_20261217T140108`): live eBPF events, `CG-RULE-003` / `CG-RULE-006` alerts on `cg-tenant-alpha/alpha-worker1-a`, 1s resource/PSI telemetry, and negative-control correlation (`unrelated_or_independent`).*

### 2. Historical Positive Contention & Dry-Run Containment (Gate G4 Archive)
![Historical Gate G4 Dry-Run Dashboard](docs/assets/dashboard_offline_g4.png)
*Captured in offline historical playback mode (`g4_run_20261217T_e2e_dryrun`): `alpha-corp -> beta-payments` positive contention (Impact Index `1.000`) and `dry_run_planned` (`cpu.max 100000 100000 -> 10000 100000`).*

---

## Quick Start

### Prerequisites
- Linux kernel with eBPF & BTF (`/sys/kernel/btf/vmlinux`), Go `1.26+`, `clang`, `llvm`, `sqlite3`, `python3`
- Optional for live Kubernetes demo: `docker`, `kind`, `kubectl`

### Build & Test (Unprivileged)
```bash
./scripts/build.sh
go build -o build/bin/cg-web ./cmd/cg-web
go test -v -race -count=1 ./...
```

### Offline Historical Playback (Requires Preserved Gate G4 Dataset)
> **Note:** Private experimental SQLite databases (`docs/evidence/gate_g4/...`) are intentionally excluded from the public GitHub branch. To run offline playback, place the preserved `containerguard_g4_run_20261217T_e2e_dryrun.db` in `docs/evidence/gate_g4/runs/g4_run_20261217T_e2e_dryrun/` first:
```bash
./scripts/first_review_demo.sh offline
# Open http://127.0.0.1:8080
```

### Live Audit-Only & Dry-Run Demonstration (`containerguard-g1`)
```bash
./scripts/first_review_demo.sh live
# Open http://127.0.0.1:8080
```

### Retrospective Evaluation Reproduction
```bash
python3 scripts/gate_g5_eval.py --dataset-dir docs/evidence
```

---

## Security & Safety Defaults
- **Audit-Only Lock:** `-mode audit` is enforced across `SIGHUP` policy reloads; `active_containment_stage_enabled: false`.
- **Loopback-Only Read-Only Dashboard:** `cg-web` binds to `127.0.0.1:8080` with read-only endpoints.
- **Prometheus Metrics:** Bound to `127.0.0.1:9115/metrics` by default.

## Research Limitations
- **Real enforcement remains disabled** pending Final Review crash-surviving watchdog and automatic restart reconciliation.
- **Sustained throughput and monitoring overhead** require multi-trial benchmarking in Final Review.
- **Positive contention and dry-run planning** are demonstrated using verified historical Gate G4 evidence; live `demo-tenants.yaml` schedules `alpha` and `beta` on separate nodes (negative-control).
- **Cloud deployment** is deferred to Final Review.
