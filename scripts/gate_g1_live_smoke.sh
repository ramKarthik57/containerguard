#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="/home/ram/.local/bin:$PATH"

KUBECONFIG_PATH="/home/ram/.kube/containerguard-g1.kubeconfig"
OUT_DIR="docs/evidence/gate_g1/live_smoke"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

export KUBECONFIG="$KUBECONFIG_PATH"

echo "[1/6] Ensuring DaemonSet is stopped during unified single-kernel host benchmark (zero tracepoint duplication)..."
kubectl delete -f deployments/k8s/containerguard-daemonset.yaml --ignore-not-found --wait=true >/dev/null 2>&1 || true

echo "[2/6] Verifying disposable multi-node tenant pods..."
kubectl wait --for=condition=Ready pod --all -n cg-tenant-alpha --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod --all -n cg-tenant-beta --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod --all -n cg-unmapped-lab --timeout=60s >/dev/null

OLD_ALPHA_UID=$(kubectl get pod -n cg-tenant-alpha alpha-worker1-a -o jsonpath='{.metadata.uid}')
BETA_UID=$(kubectl get pod -n cg-tenant-beta beta-worker2-a -o jsonpath='{.metadata.uid}')
ALPHA_B_UID=$(kubectl get pod -n cg-tenant-alpha alpha-worker1-b -o jsonpath='{.metadata.uid}')
CP_UID=$(kubectl get pod -n cg-tenant-alpha cp-canary -o jsonpath='{.metadata.uid}')
UNMAPPED_UID=$(kubectl get pod -n cg-unmapped-lab unmapped-workload -o jsonpath='{.metadata.uid}')

echo "[3/6] Starting audit-only ContainerGuard unified K8s+Docker collector..."
DAEMON_LOG="$OUT_DIR/daemon.log"
setsid build/bin/containerguard \
  -config configs/containerguard-g1.yaml \
  -bpf build/bpf/execve_events.o \
  -k8s \
  -kubeconfig "$KUBECONFIG_PATH" \
  -k8s-cluster-name containerguard-g1 \
  -mode audit \
  >"$DAEMON_LOG" 2>&1 &
DAEMON_PID=$!

cleanup() {
  if kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill -INT "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

for _ in $(seq 1 30); do
  if grep -q "Telemetry pipeline active" "$DAEMON_LOG" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 2

echo "[4/6] Executing labelled ground-truth probes across K8s nodes/tenants, recreated pod, Docker, and host..."

kubectl exec -n cg-tenant-alpha cp-canary -- /bin/sh -c "printf '#!/bin/sh\necho cp-ok\n' > /tmp/gt_cp_canary.sh && chmod +x /tmp/gt_cp_canary.sh && /tmp/gt_cp_canary.sh && rm -f /tmp/gt_cp_canary.sh"
kubectl exec -n cg-tenant-alpha alpha-worker1-a -- /bin/sh -c "printf '#!/bin/sh\necho w1a-ok\n' > /tmp/gt_w1_alpha_a.sh && chmod +x /tmp/gt_w1_alpha_a.sh && /tmp/gt_w1_alpha_a.sh && rm -f /tmp/gt_w1_alpha_a.sh"
kubectl exec -n cg-tenant-alpha alpha-worker1-b -- /bin/sh -c "printf '#!/bin/sh\necho w1b-ok\n' > /tmp/gt_w1_alpha_b.sh && chmod +x /tmp/gt_w1_alpha_b.sh && /tmp/gt_w1_alpha_b.sh && rm -f /tmp/gt_w1_alpha_b.sh"
kubectl exec -n cg-tenant-beta beta-worker2-a -- /bin/sh -c "printf '#!/bin/sh\necho w2b-ok\n' > /tmp/gt_w2_beta.sh && chmod +x /tmp/gt_w2_beta.sh && /tmp/gt_w2_beta.sh && rm -f /tmp/gt_w2_beta.sh"
kubectl exec -n cg-unmapped-lab unmapped-workload -- /bin/sh -c "printf '#!/bin/sh\necho w2u-ok\n' > /tmp/gt_w2_unmapped.sh && chmod +x /tmp/gt_w2_unmapped.sh && /tmp/gt_w2_unmapped.sh && rm -f /tmp/gt_w2_unmapped.sh"

# Pod recreation test: same namespace + same pod name ("alpha-worker1-a"), NEW PodUID
kubectl delete pod alpha-worker1-a -n cg-tenant-alpha --wait=true >/dev/null
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: alpha-worker1-a
  namespace: cg-tenant-alpha
  labels:
    app: alpha-api
    containerguard.io/tenant: alpha-corp
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Never
  containers:
    - name: api
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 600"]
      resources:
        requests:
          cpu: "25m"
          memory: "32Mi"
        limits:
          cpu: "100m"
          memory: "64Mi"
EOF
kubectl wait --for=condition=Ready pod/alpha-worker1-a -n cg-tenant-alpha --timeout=60s >/dev/null
NEW_ALPHA_UID=$(kubectl get pod -n cg-tenant-alpha alpha-worker1-a -o jsonpath='{.metadata.uid}')
sleep 2
kubectl exec -n cg-tenant-alpha alpha-worker1-a -- /bin/sh -c "printf '#!/bin/sh\necho w1a-new-ok\n' > /tmp/gt_w1_recreated.sh && chmod +x /tmp/gt_w1_recreated.sh && /tmp/gt_w1_recreated.sh && rm -f /tmp/gt_w1_recreated.sh"

# Existing Docker baseline container (benign read-only check; zero impact)
docker exec cg-test-a /bin/uname -a >/dev/null

# Host WSL2 non-container command check
/bin/uname -r >/dev/null

sleep 2
curl -sf http://127.0.0.1:9115/metrics > "$OUT_DIR/prometheus_metrics.txt" || true

echo "[5/6] Triggering orderly shutdown & ring-buffer drain..."
kill -INT "$DAEMON_PID"
wait "$DAEMON_PID" || true
trap - EXIT

cat > "$OUT_DIR/ground_truth_uids.json" <<EOF
{
  "cp-canary": {"namespace": "cg-tenant-alpha", "node": "containerguard-g1-control-plane", "tenant": "alpha-corp", "uid": "$CP_UID", "exec": "/tmp/gt_cp_canary.sh"},
  "alpha-worker1-a-orig": {"namespace": "cg-tenant-alpha", "node": "containerguard-g1-worker", "tenant": "alpha-corp", "uid": "$OLD_ALPHA_UID", "exec": "/tmp/gt_w1_alpha_a.sh"},
  "alpha-worker1-b": {"namespace": "cg-tenant-alpha", "node": "containerguard-g1-worker", "tenant": "alpha-corp", "uid": "$ALPHA_B_UID", "exec": "/tmp/gt_w1_alpha_b.sh"},
  "beta-worker2-a": {"namespace": "cg-tenant-beta", "node": "containerguard-g1-worker2", "tenant": "beta-payments", "uid": "$BETA_UID", "exec": "/tmp/gt_w2_beta.sh"},
  "unmapped-workload": {"namespace": "cg-unmapped-lab", "node": "containerguard-g1-worker2", "tenant": "UNMAPPED", "uid": "$UNMAPPED_UID", "exec": "/tmp/gt_w2_unmapped.sh"},
  "alpha-worker1-a-recreated": {"namespace": "cg-tenant-alpha", "node": "containerguard-g1-worker", "tenant": "alpha-corp", "uid": "$NEW_ALPHA_UID", "exec": "/tmp/gt_w1_recreated.sh"}
}
EOF

echo "[6/6] Running SQLite & JSONL verification queries..."
DB="$OUT_DIR/containerguard_g1_evidence.db"
sqlite3 "$DB" "PRAGMA integrity_check;" > "$OUT_DIR/sqlite_verification.txt"
{
  echo "=== TABLE COUNTS ==="
  sqlite3 "$DB" "SELECT 'events', COUNT(*) FROM events; SELECT 'alerts', COUNT(*) FROM alerts; SELECT 'mitigations', COUNT(*) FROM mitigations;"
  echo "=== STATE BREAKDOWN ==="
  sqlite3 "$DB" "SELECT state, COUNT(*) FROM events GROUP BY state;"
  echo "=== KUBERNETES GROUND TRUTH ROWS ==="
  sqlite3 -header -column "$DB" "SELECT seq_num, filename, runtime, node_name, namespace, pod_name, pod_uid, tenant, state FROM events WHERE filename LIKE '/tmp/gt_%' ORDER BY seq_num;"
  echo "=== DOCKER BASELINE ROW ==="
  sqlite3 -header -column "$DB" "SELECT seq_num, filename, runtime, container_name, container_id, state FROM events WHERE container_name LIKE '%cg-test-a%' ORDER BY seq_num LIMIT 5;"
} >> "$OUT_DIR/sqlite_verification.txt"

cat "$OUT_DIR/sqlite_verification.txt"
