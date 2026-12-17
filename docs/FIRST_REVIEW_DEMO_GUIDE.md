# ContainerGuard — First Review Demonstration Guide

This runbook provides **two repeatable demonstration modes** for the First Review:
1. **Offline Historical Playback** (recommended for safe, zero-privilege presentations using preserved Gate G4/G5 SQLite evidence).
2. **Live Audit-Only & Dry-Run Demonstration** (requires `sudo` for eBPF probes and a local `kind` cluster).

> **Live vs. Historical Distinction:**
> - **Offline Historical Playback** reads archived SQLite databases from `docs/evidence/` and displays **historical** telemetry, correlations, and dry-run plans.
> - **Live Demonstration** attaches eBPF probes to the live WSL2 kernel, generates **live** events/resources/correlations, and never mutates production workloads (audit-only + dry-run).

---

## 1. Environment & Prerequisites

- **OS / Kernel:** Linux with eBPF & BTF (`/sys/kernel/btf/vmlinux`), tested on WSL2 `6.18.58.1`
- **Toolchain:** Go `1.26+`, `clang`, `llvm`, `sqlite3`, `python3`
- **Live Demo Only:** Docker Engine, `kind` (`v0.27.0+`), `kubectl` (`v1.32+`), `sudo` privileges
- **Portable Workspace Root:**
  ```bash
  export REPO_ROOT="${REPO_ROOT:-$(pwd)}"
  cd "$REPO_ROOT"
  ```

---

## 2. Offline Historical Demonstration (No Root Required, ~2 Minutes)

Use this mode if `sudo`, Docker, or `kind` are unavailable during the review.

1. **Build `cg-web` (if not already built):**
   ```bash
   go build -o bin/cg-web ./cmd/cg-web
   ```
2. **Start `cg-web` pointing to the preserved Gate G4 End-to-End Dry-Run SQLite database:**
   ```bash
   ./bin/cg-web \
     -sqlite "$REPO_ROOT/docs/evidence/g4_run_20261217T_e2e_dryrun/containerguard.db" \
     -listen 127.0.0.1:8080
   ```
   - **Expected Output:** `cg-web listening on http://127.0.0.1:8080 (read-only)`
   - **Timing:** Instant (< 1 second).
3. **Open the Dashboard:** Navigate to `http://127.0.0.1:8080` in your browser.
   - Verify **277 execution events**, **338 resource samples**, **3 correlation records** (`alpha-corp` -> `beta-payments`, Impact Index `1.000`), and **1 dry-run containment plan** (`dry_run_planned`).
4. **Reproduce Retrospective Evaluation (Optional, ~2 seconds):**
   ```bash
   python3 "$REPO_ROOT/scripts/gate_g5_eval.py" --dataset-dir "$REPO_ROOT/docs/evidence"
   ```
   - **Expected Output:** Reproduces `3,532` total records across G2/G3/G4, `+168.5%` co-located latency increase, and `62.47 µs` average correlation computation time.
5. **Graceful Shutdown:** Press `Ctrl+C` in the `cg-web` terminal.

---

## 3. Live Audit-Only & Dry-Run Demonstration (~5 Minutes)

### Step 3.1: Unique Run Identifier & Output Directory
```bash
export CG_RUN_ID="demo_$(date +%Y%m%dT%H%M%S)"
export DEMO_OUT="$REPO_ROOT/build/demo_runs/$CG_RUN_ID"
mkdir -p "$DEMO_OUT"
```

### Step 3.2: Verify Local `kind` Cluster (~10 seconds)
```bash
kubectl get nodes -o wide
```
- **Expected Output:** 3 logical nodes (`control-plane`, `worker`, `worker2`) in `Ready` state.

### Step 3.3: Deploy Approved Disposable Workloads (~20 seconds)
Deploy isolated `alpha-corp` (CPU-burst source) and `beta-payments` (victim) pods in dedicated namespaces without touching existing workloads:
```bash
kubectl apply -f "$REPO_ROOT/deployments/k8s/demo-workloads.yaml"
kubectl wait --for=condition=Ready pod -l app=cg-demo -A --timeout=60s
```

### Step 3.4: Start ContainerGuard in Audit-Only + Dry-Run Mode (~5 seconds)
```bash
sudo "$REPO_ROOT/bin/containerguard" \
  -config "$REPO_ROOT/configs/containerguard.yaml" \
  -mode audit \
  -containment-mode dry_run \
  -run-id "$CG_RUN_ID" \
  -sqlite "$DEMO_OUT/containerguard.db" \
  -jsonl "$DEMO_OUT/events.jsonl" \
  > "$DEMO_OUT/daemon.log" 2>&1 &
DAEMON_PID=$!
```
- **Expected Output in `daemon.log`:** eBPF probes attached, Kubernetes resolver synced, Prometheus metrics listening on `127.0.0.1:9115/metrics`.

### Step 3.5: Start Live Dashboard (~2 seconds)
```bash
"$REPO_ROOT/bin/cg-web" \
  -sqlite "$DEMO_OUT/containerguard.db" \
  -listen 127.0.0.1:8080 &
WEB_PID=$!
```
Open `http://127.0.0.1:8080` to observe live events, resource telemetry, and dry-run containment plans.

### Step 3.6: Graceful Shutdown & Cleanup (~15 seconds)
```bash
sudo kill -INT "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
kill "$WEB_PID" 2>/dev/null || true
kubectl delete -f "$REPO_ROOT/deployments/k8s/demo-workloads.yaml" --ignore-not-found
```
- **Verify Zero-Loss Shutdown:**
  ```bash
  sqlite3 "$DEMO_OUT/containerguard.db" "PRAGMA integrity_check;"
  ```
  - **Expected Output:** `ok`
