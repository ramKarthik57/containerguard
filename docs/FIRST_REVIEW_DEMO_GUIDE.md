# ContainerGuard — First Review Demonstration Guide

This runbook provides **two repeatable demonstration modes** for the First Review:
1. **Offline Historical Playback** (recommended for safe, zero-privilege presentations using preserved Gate G4/G5 SQLite evidence).
2. **Live Audit-Only & Dry-Run Demonstration** (requires `sudo` for eBPF probes and the `containerguard-g1` `kind` cluster).

> **Live vs. Historical Distinction:**
> - **Offline Historical Playback** reads archived SQLite databases from `docs/evidence/` and displays **historical** telemetry, correlations, and dry-run plans.
> - **Live Demonstration** attaches eBPF probes to the live WSL2 kernel, generates **live** events/resources/correlations, and never mutates production workloads (audit-only + dry-run).
> - **Package Note:** `ContainerGuard_First_Review_Final_Corrected_Package.zip` is a supplementary source and documentation package that relies on the previously preserved evidence archive and full repository checkout.

---

## 1. Environment & Prerequisites

- **OS / Kernel:** Linux with eBPF & BTF (`/sys/kernel/btf/vmlinux`), tested on WSL2 `6.18.58.1`
- **Toolchain:** Go `1.26+`, `clang`, `llvm`, `sqlite3`, `python3`
- **Live Demo Only:** Docker Engine, `kind` (`v0.27.0+`), `kubectl` (`v1.32+`), `sudo` privileges
- **Portable Workspace Root & Build:**
  ```bash
  export REPO_ROOT="${REPO_ROOT:-$(pwd)}"
  cd "$REPO_ROOT"
  ./scripts/build.sh
  go build -o build/bin/cg-web ./cmd/cg-web
  ```

---

## 2. Offline Historical Demonstration (No Root Required, ~2 Minutes)

Use this mode if `sudo`, Docker, or `kind` are unavailable during the review, or to demonstrate the verified Gate G4 positive contention & dry-run containment case.

1. **Start `cg-web` pointing to the preserved Gate G4 End-to-End Dry-Run SQLite database:**
   ```bash
   ./build/bin/cg-web \
     -db "$REPO_ROOT/docs/evidence/gate_g4/runs/g4_run_20261217T_e2e_dryrun/containerguard_g4_run_20261217T_e2e_dryrun.db" \
     -bind 127.0.0.1 \
     -port 8080 \
     -config "$REPO_ROOT/configs/containerguard-g3.yaml" \
     -root "$REPO_ROOT"
   ```
   - **Expected Output:** `Listening on http://127.0.0.1:8080 (read_only=true, controls_enabled=false, daemon_controls=disabled)`
2. **Open the Dashboard:** Navigate to `http://127.0.0.1:8080` in your browser.
   - Verify **277 execution events**, **338 resource samples**, **3 correlation records** (`alpha-corp` -> `beta-payments`, Impact Index `1.000`), and **1 dry-run containment plan** (`dry_run_planned`).
3. **Reproduce Retrospective Evaluation (Optional, ~1 second):**
   ```bash
   python3 "$REPO_ROOT/scripts/gate_g5_eval.py" --dataset-dir "$REPO_ROOT/docs/evidence"
   ```
4. **Graceful Shutdown:** Press `Ctrl+C` in the `cg-web` terminal.

---

## 3. Live Audit-Only & Dry-Run Demonstration (~5 Minutes)

### Step 3.1: Unique Run Identifier, Output Directory & Run-Specific Config
```bash
export CG_RUN_ID="demo_$(date +%Y%m%dT%H%M%S)"
export DEMO_OUT="$REPO_ROOT/build/demo_runs/$CG_RUN_ID"
mkdir -p "$DEMO_OUT"
sed "s|docs/evidence/containerguard_evidence.db|$DEMO_OUT/containerguard.db|g" \
  "$REPO_ROOT/configs/containerguard-g3.yaml" > "$DEMO_OUT/containerguard.yaml"
```

### Step 3.2: Verify Local `kind` Cluster (~10 seconds)
```bash
export KUBECONFIG=/home/ram/.kube/containerguard-g1.kubeconfig
kubectl get nodes -o wide
```
- **Expected Output:** 3 logical nodes (`containerguard-g1-control-plane`, `containerguard-g1-worker`, `containerguard-g1-worker2`) in `Ready` state.

### Step 3.3: Deploy Approved Disposable Workloads (~20 seconds)
Deploy isolated `cg-tenant-alpha` and `cg-tenant-beta` disposable pods without touching existing workloads:
```bash
kubectl apply -f "$REPO_ROOT/deployments/k8s/demo-tenants.yaml"
kubectl wait --for=condition=Ready pod/alpha-worker1-a -n cg-tenant-alpha --timeout=60s
kubectl wait --for=condition=Ready pod/beta-worker2-a -n cg-tenant-beta --timeout=60s
```

### Step 3.4: Start ContainerGuard in Audit-Only + Dry-Run Mode (~5 seconds)
```bash
sudo "$REPO_ROOT/build/bin/containerguard" \
  -bpf "$REPO_ROOT/build/bpf/execve_events.o" \
  -config "$DEMO_OUT/containerguard.yaml" \
  -mode audit \
  -k8s \
  -kubeconfig "$KUBECONFIG" \
  -k8s-cluster-name containerguard-g1 \
  -resource \
  -resource-interval 1s \
  -correlate \
  -containment-mode dry_run \
  -containment-allow alpha-worker1-a \
  -run-id "$CG_RUN_ID" \
  -events-log "$DEMO_OUT/events.jsonl" \
  -alerts-log "$DEMO_OUT/alerts.jsonl" \
  -mitigations-log "$DEMO_OUT/mitigations.jsonl" \
  -resources-log "$DEMO_OUT/resource_samples.jsonl" \
  -correlations-log "$DEMO_OUT/correlations.jsonl" \
  > "$DEMO_OUT/daemon.log" 2>&1 &
DAEMON_PID=$!
```

### Step 3.5: Trigger Synthetic Workload & Start Live Dashboard (~20 seconds)
```bash
sleep 8
kubectl exec -n cg-tenant-alpha alpha-worker1-a -- sh -c "id; i=0; while [ \$i -lt 500000 ]; do i=\$((i+1)); done" >/dev/null 2>&1 || true
sleep 15

"$REPO_ROOT/build/bin/cg-web" \
  -db "$DEMO_OUT/containerguard.db" \
  -bind 127.0.0.1 \
  -port 8080 \
  -config "$DEMO_OUT/containerguard.yaml" \
  -root "$REPO_ROOT" &
WEB_PID=$!
```
Open `http://127.0.0.1:8080` to observe current-run events, alerts, resource telemetry, and correlation records.

### Step 3.6: Graceful Shutdown & Cleanup (~15 seconds)
```bash
sudo kill -INT "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
kill "$WEB_PID" 2>/dev/null || true
kubectl delete -f "$REPO_ROOT/deployments/k8s/demo-tenants.yaml" --ignore-not-found
sqlite3 "$DEMO_OUT/containerguard.db" "PRAGMA integrity_check;"
```
- **Expected Output:** `ok`
