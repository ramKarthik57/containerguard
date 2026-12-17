#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="/home/ram/.local/bin:$PATH"

KUBECONFIG_PATH="/home/ram/.kube/containerguard-g1.kubeconfig"
RUN_ID="${CG_RUN_ID:-g4_run_$(date -u +%Y%m%dT%H%M%SZ)_$$}"
OUT_DIR="docs/evidence/gate_g4/runs/${RUN_ID}"
if [ -e "$OUT_DIR" ]; then
  echo "ERROR: refusing to reuse existing evidence directory '$OUT_DIR'" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
export KUBECONFIG="$KUBECONFIG_PATH"

find_cgroup_for_cid() {
  local cid="$1"
  find /sys/fs/cgroup -name "cri-containerd-${cid}.scope" -print -quit 2>/dev/null || true
}

echo "[1/5] Creating disposable Gate G4 pods (g4-disposable-noisy, g4-beta-victim)..."
kubectl delete pod g4-disposable-noisy -n cg-tenant-alpha --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl delete pod g4-beta-victim -n cg-tenant-beta --ignore-not-found --wait=true >/dev/null 2>&1 || true

kubectl apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: g4-disposable-noisy
  namespace: cg-tenant-alpha
  labels:
    app: g4-disposable-noisy
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Never
  containers:
    - name: noisy
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["taskset", "-c", "0", "sh", "-c", "yes > /dev/null"]
      resources:
        requests:
          cpu: "100m"
          memory: "16Mi"
        limits:
          cpu: "1000m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: g4-beta-victim
  namespace: cg-tenant-beta
  labels:
    app: g4-beta-victim
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Never
  containers:
    - name: victim
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command:
        - "taskset"
        - "-c"
        - "0"
        - "sh"
        - "-c"
        - "while true; do t0=$(awk '{print int($1*1000)}' /proc/uptime); i=0; while [ $i -lt 25000 ]; do i=$((i+1)); done; t1=$(awk '{print int($1*1000)}' /proc/uptime); echo \"$(date -u +%Y-%m-%dT%H:%M:%SZ) dur_ms=$((t1-t0))\" >> /tmp/probe_latency.log; sleep 0.15; done"
      resources:
        requests:
          cpu: "50m"
          memory: "16Mi"
        limits:
          cpu: "500m"
          memory: "64Mi"
EOF

kubectl wait --for=condition=Ready pod/g4-disposable-noisy -n cg-tenant-alpha --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod/g4-beta-victim -n cg-tenant-beta --timeout=60s >/dev/null

CID_NOISY=$(kubectl get pod -n cg-tenant-alpha g4-disposable-noisy -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CG_NOISY_ABS=$(find_cgroup_for_cid "$CID_NOISY")
CG_NOISY_REL="${CG_NOISY_ABS#/sys/fs/cgroup}"
CG_NOISY_INO=$(stat -c '%i' "$CG_NOISY_ABS")

echo "[2/5] Capturing pre-action baseline & cgroup cpu.max..."
PRE_CPU_MAX=$(cat "$CG_NOISY_ABS/cpu.max")
echo "PRE_ACTION_CPU_MAX=$PRE_CPU_MAX" > "$OUT_DIR/cgroup_config_snapshots.txt"
sleep 3.0
echo "PHASE_DURING_CONTENTION=$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$OUT_DIR/phase_markers.txt"

echo "[3/5] Executing Gate G4 Dry-Run + Authorized Bounded Reversible Throttle (TTL=4s)..."
DB_PATH="$OUT_DIR/containerguard_${RUN_ID}.db"
JSONL_PATH="$OUT_DIR/containment_actions.jsonl"

build/bin/cg-g4-verify \
  -run-id "$RUN_ID" \
  -db "$DB_PATH" \
  -jsonl "$JSONL_PATH" \
  -cid "$CID_NOISY" \
  -cg-rel "$CG_NOISY_REL" \
  -cg-ino "$CG_NOISY_INO" > "$OUT_DIR/g4_actuator_trace.txt"

AFTER_CPU_MAX=$(cat "$CG_NOISY_ABS/cpu.max")
echo "RESTORED_CPU_MAX=$AFTER_CPU_MAX" >> "$OUT_DIR/cgroup_config_snapshots.txt"
test "$PRE_CPU_MAX" = "$AFTER_CPU_MAX"

echo "[4/5] Capturing affected-workload latency & verifying SQLite/JSONL parity..."
kubectl exec -n cg-tenant-beta g4-beta-victim -- cat /tmp/probe_latency.log > "$OUT_DIR/victim_latency.log"
kubectl delete pod g4-disposable-noisy -n cg-tenant-alpha --ignore-not-found --wait=false >/dev/null 2>&1 || true
kubectl delete pod g4-beta-victim -n cg-tenant-beta --ignore-not-found --wait=false >/dev/null 2>&1 || true

sqlite3 "$DB_PATH" "PRAGMA integrity_check;" > "$OUT_DIR/sqlite_verification.txt"
sqlite3 -header -column "$DB_PATH" "SELECT action_id, mode, status, target_pod, orig_cpu_max, proposed_cpu_max, restored_cpu_max, rollback_reason FROM containment_actions ORDER BY sequence;" >> "$OUT_DIR/sqlite_verification.txt"

python3 - "$DB_PATH" "$JSONL_PATH" <<'PY' >> "$OUT_DIR/sqlite_verification.txt"
import json, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
rows = [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
db_rows = {r[0]: json.loads(r[1]) for r in db.execute("SELECT action_id, raw_json FROM containment_actions").fetchall()}
assert len(rows) == len(db_rows) == 3, f"Expected 3 records (dry_run, active, rolled_back), got jsonl={len(rows)} db={len(db_rows)}"
for r in rows:
    assert db_rows[r["action_id"]] == r, f"Mismatch on {r['action_id']}"
print(f"CONTAINMENT_PARITY_VERIFIED: {len(rows)}/{len(db_rows)} records matched 100%")
PY

echo "[5/5] Verifying read-only cg-web /api/containment..."
setsid build/bin/cg-web -db "$DB_PATH" -port 18084 >/tmp/cg-web-g4.log 2>&1 &
WPID=$!
for _ in $(seq 1 20); do
  if curl -sf "http://127.0.0.1:18084/api/containment" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
curl -sf "http://127.0.0.1:18084/api/containment" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("cg_web_containment_available=",d["available"],"count=",d["count"])' > "$OUT_DIR/cg_web_verification.txt"
kill "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
rm -f /tmp/cg-web-g4.log

cat "$OUT_DIR/g4_actuator_trace.txt"
cat "$OUT_DIR/cgroup_config_snapshots.txt"
cat "$OUT_DIR/sqlite_verification.txt"
cat "$OUT_DIR/cg_web_verification.txt"
