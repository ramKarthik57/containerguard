# ContainerGuard — First Review Demonstration Guide

## 1. Live Demonstration Runbook (~5 Minutes)
1. **Verify Cluster & Build:**
   ```bash
   KUBECONFIG=/home/ram/.kube/containerguard-g1.kubeconfig kubectl get nodes
   ./scripts/build.sh && go build -o build/bin/cg-web ./cmd/cg-web
   ```
2. **Start ContainerGuard (Audit + Dry-Run Mode):**
   ```bash
   sudo build/bin/containerguard \
     -config configs/containerguard-g3.yaml \
     -bpf build/bpf/execve_events.o \
     -k8s -kubeconfig /home/ram/.kube/containerguard-g1.kubeconfig \
     -k8s-cluster-name containerguard-g1 \
     -resource -correlate -resource-interval 1s \
     -containment-mode dry_run -containment-allow g3-alpha-source \
     -run-dir docs/evidence/demo_runs -run-id demo_live_1 -mode audit
   ```
3. **Start Read-Only Dashboard (`127.0.0.1:8080`):**
   ```bash
   build/bin/cg-web -db docs/evidence/demo_runs/demo_live_1/containerguard_demo_live_1.db -port 8080
   ```
4. **Trigger Synthetic Contention & Observe:**
   - Launch `g3-alpha-source` (`alpha-corp`) and `g3-beta-victim-w1` (`beta-payments`) on `worker`.
   - Execute `taskset -c 0 timeout 5 yes` in `g3-alpha-source`, then wait `12s` for `WindowFinalized`.
   - Show on `http://127.0.0.1:8080`: eBPF events, `CG-RULE-003` audit alert, CPU/PSI telemetry, `potential_resource_contention`, and `dry_run_planned` decision.
5. **Reproduce Evaluation & Graceful Shutdown:**
   - Press `Ctrl+C` on `containerguard` (verify `0` ringbuf drops) and run `python3 scripts/gate_g5_eval.py --dataset-dir docs/evidence`.

## 2. Offline Historical Playback Fallback
If the live cluster is unavailable, launch `cg-web` against the preserved `g4_run_20261217T_e2e_dryrun` database (clearly labeled as **Historical Playback**):
```bash
build/bin/cg-web -db docs/evidence/gate_g4/runs/g4_run_20261217T_e2e_dryrun/containerguard_g4_run_20261217T_e2e_dryrun.db -port 8080
```
