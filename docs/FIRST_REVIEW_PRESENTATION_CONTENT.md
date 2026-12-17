# ContainerGuard — First Review Presentation Content

## 1. System Architecture & Module Interaction
```mermaid
flowchart LR
  K["eBPF Kernel Probes (5 Tracepoints)"] -->|RingBuf H=S+D| C["Collector + Attribution Pipeline"]
  K8S["K8s API + Containerd /proc/cgroup"] --> C
  C --> D["Detection Engine (7 Rules)"]
  R["Cgroup v2 Resource & PSI Sampler (1s)"] --> S["SQLite WAL + JSONL Sinks"]
  C --> S
  D --> S
  C --> G3["Gate G3 Correlation Engine"]
  R --> G3
  G3 -->|Finalized Correlation| G4["Gate G4 Containment Manager (Audit / Dry-Run)"]
  G4 --> S
  S --> W["cg-web Read-Only Dashboard (127.0.0.1)"]
```

## 2. Phase I vs First Review Progress
- **Phase I (Frozen `b8f70f5`):** eBPF `execve` ring-buffer collection, `H = S + D` loss accounting, lineage, 7 detection rules, Docker attribution.
- **First Review (Gates G0–G5):** Audit-only hardening (`G0`), 3-node local Kubernetes & admin tenant attribution (`G1`), cgroup v2 CPU/Memory/IO/PSI telemetry (`G2`), asynchronous cross-tenant impact correlation (`G3`), dry-run & SQLite-verified reversible containment lifecycle (`G4`), and read-only retrospective evaluation (`G5`).
