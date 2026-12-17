# ContainerGuard

**ContainerGuard** is an eBPF-backed runtime security monitoring, multi-tenant resource telemetry, and cross-tenant contention correlation prototype for Linux containers and local Kubernetes (`kind`) clusters.

> **Current Review Status (First Review Prototype):**
> - **Verified Operational Mode:** **Audit-only and dry-run** (`-mode audit`, `-containment-mode dry_run`).
> - **Real Enforcement Status:** **Disabled by default and unverified in live enforcement.** Active destructive containment (`SIGKILL` / `cgroup.kill` / live `cpu.max` throttling in production) remains disabled pending safety and crash-recovery verification in future phases.
> - **Scope:** Academic First Review research prototype validated on a local WSL2 Linux environment (`kind` 3-node logical cluster + Docker). Not production-ready.

---

## Implemented vs. Verified Functionality

| Capability | Implementation Status | Verification Status (First Review) | Reference |
| :--- | :--- | :--- | :--- |
| **Phase I Core (eBPF Ring Buffer & Loss Invariant)** | Implemented | **Verified** (`125 = 125 + 0` live archive; `milestone-50-percent-verified`) | `bpf/execve_events.c`, `internal/ebpf/` |
| **Kubernetes & Docker Attribution** | Implemented | **Verified on 9/9 labelled probes** (`kind` 3-node logical cluster) | `internal/k8s/`, `internal/enrichment/` |
| **CPU, Memory, I/O & PSI Telemetry** | Implemented | **Independently Reproduced** (2,942 arithmetic checks; CPU/IO/PSI deltas) | `internal/resource/` |
| **Cross-Tenant Contention Correlation** | Implemented | **Independently Reproduced** (2/2 positive cases, 0 reverse attributions; 7/13 conclusive finalized records) | `internal/correlation/` |
| **Dry-Run Containment Planning** | Implemented | **Verified** (End-to-end G4 dry-run plan persisted without resource mutation) | `internal/containment/` |
| **Web Dashboard (`cg-web`)** | Implemented | **Verified** (Loopback-only `127.0.0.1:8080`, read-only endpoints, live + historical SQLite parity) | `cmd/cg-web/` |
| **Live Reversible CPU Enforcement** | Implemented | **Untested in live enforcement** (Isolated actuator test only; disabled by default) | `internal/containment/` |
| **Crash-Surviving Watchdog & Restart Reconciliation** | Not Implemented | **Not Implemented** (In-goroutine watchdog only; documented limitation) | `docs/FINAL_COVERAGE_MATRIX.csv` |
| **Sustained Throughput & Monitoring Overhead** | N/A | **Unverified** (Multi-trial overhead and sustained throughput benchmarks pending) | `docs/FINAL_COVERAGE_MATRIX.csv` |

---

## Safety & Security Defaults

- **Audit-Only Lock:** The daemon enforces audit-only mode across SIGHUP policy reloads unless explicitly unlocked at startup.
- **Loopback-Only Read-Only Services:** `cg-web` binds to `127.0.0.1:8080` and exposes read-only API endpoints (`/api/telemetry`, `/api/alerts`, `/api/k8s`, `/api/resources`, `/api/correlations`, `/api/containment`).
- **Prometheus Metrics:** Bound to `127.0.0.1:9115/metrics` by default.
- **Deterministic Run Isolation:** `CG_RUN_ID` enforces isolated evidence directories and SQLite WAL + JSONL parity.

---

## Quick Start (Build & Test)

### Prerequisites
- Linux kernel with eBPF / BTF support (tested on WSL2 `6.18.58.1`)
- Go `1.26+`, `clang`, `llvm`, `libbpf-dev`
- `sqlite3`, `python3`
- Optional for live Kubernetes demo: `docker`, `kind`, `kubectl`

### Build & Run Unit Tests
```bash
# Build eBPF object, containerguard daemon, and cg-web dashboard
./scripts/build.sh

# Run full regression suite with race detector
go test -v -race -count=1 ./...
```

### Offline & Live Demonstrations
See [docs/FIRST_REVIEW_DEMO_GUIDE.md](docs/FIRST_REVIEW_DEMO_GUIDE.md) for:
1. **Offline Historical Playback** (no root or cluster required, using preserved Gate G4/G5 SQLite evidence).
2. **Live Audit-Only Demonstration** (requires `sudo` for eBPF probes and `kind` cluster).

---

## Documentation & Evaluation

- [First Review Demo Guide](docs/FIRST_REVIEW_DEMO_GUIDE.md) — Step-by-step live and offline demonstration runbook.
- [First Review Presentation Content](docs/FIRST_REVIEW_PRESENTATION_CONTENT.md) — Architecture diagrams, Phase I vs. First Review progress, and limitations.
- [First Review Viva Questions](docs/FIRST_REVIEW_VIVA_QUESTIONS.md) — Expected panel questions and empirically grounded answers.
- [Final Coverage Matrix](docs/FINAL_COVERAGE_MATRIX.csv) — Exact verification status of all 12 research capabilities.
- [Gate G5 Evaluation Script](scripts/gate_g5_eval.py) — Reproducible retrospective evaluation over archived G2–G4 datasets.
