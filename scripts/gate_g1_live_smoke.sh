#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="/home/ram/.local/bin:$PATH"

KUBECONFIG_PATH="/home/ram/.kube/containerguard-g1.kubeconfig"
RUN_ID="${CG_RUN_ID:-run_$(date -u +%Y%m%dT%H%M%SZ)_$$}"
if ! echo "$RUN_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$' || echo "$RUN_ID" | grep -q '\.\.'; then
  echo "ERROR: invalid unsafe CG_RUN_ID='$RUN_ID'" >&2
  exit 1
fi
OUT_DIR="docs/evidence/gate_g1/runs/${RUN_ID}"
if [ -e "$OUT_DIR" ]; then
  echo "ERROR: refusing to reuse existing run directory '$OUT_DIR'" >&2
  exit 1
fi
mkdir -p docs/evidence/gate_g1/runs
mkdir "$OUT_DIR"

export KUBECONFIG="$KUBECONFIG_PATH"

find_cgroup_for_cid() {
  local cid="$1"
  local match
  match=$(find /sys/fs/cgroup -name "cri-containerd-${cid}.scope" -print -quit 2>/dev/null || true)
  if [ -n "$match" ]; then
    local rel="${match#/sys/fs/cgroup}"
    local ino
    ino=$(stat -c '%i' "$match")
    echo "${ino}|${rel}"
  else
    echo "0|"
  fi
}

echo "[1/7] Run directory (non-destructive, unique): $OUT_DIR"
kubectl delete -f deployments/k8s/containerguard-daemonset.yaml --ignore-not-found --wait=true >/dev/null 2>&1 || true

# Prepare run-isolated YAML configuration with unique JSONL and SQLite WAL database paths
RUN_CFG="$OUT_DIR/containerguard-run.yaml"
python3 - "$ROOT_DIR/configs/containerguard-g1.yaml" "$RUN_CFG" "$OUT_DIR" "$RUN_ID" <<'PY'
import sys
src, dst, out_dir, run_id = sys.argv[1:]
txt = open(src).read()
txt = txt.replace("docs/evidence/gate_g1/live_smoke/exec_paths_events.jsonl", f"{out_dir}/exec_paths_events.jsonl")
txt = txt.replace("docs/evidence/gate_g1/live_smoke/exec_paths_alerts.jsonl", f"{out_dir}/exec_paths_alerts.jsonl")
txt = txt.replace("docs/evidence/gate_g1/live_smoke/exec_paths_mitigations.jsonl", f"{out_dir}/exec_paths_mitigations.jsonl")
txt = txt.replace("docs/evidence/gate_g1/live_smoke/containerguard_g1_evidence.db", f"{out_dir}/containerguard_{run_id}.db")
open(dst, "w").write(txt)
PY

echo "[2/7] Deploying fresh disposable multi-node tenant pods + restart & spoof pods..."
kubectl delete pod alpha-restart-probe alpha-spoof-probe -n cg-tenant-alpha --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl delete -f deployments/k8s/demo-tenants.yaml --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl apply -f deployments/k8s/demo-tenants.yaml >/dev/null
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: alpha-restart-probe
  namespace: cg-tenant-alpha
  labels:
    app: alpha-restart
    containerguard.io/tenant: alpha-corp
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Always
  containers:
    - name: worker
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "while true; do sleep 1; done"]
      resources:
        requests:
          cpu: "25m"
          memory: "32Mi"
        limits:
          cpu: "100m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: alpha-spoof-probe
  namespace: cg-tenant-alpha
  labels:
    app: alpha-spoof
    containerguard.io/tenant: hijacked-other-tenant
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-2
  restartPolicy: Never
  containers:
    - name: spoof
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

kubectl wait --for=condition=Ready pod --all -n cg-tenant-alpha --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod --all -n cg-tenant-beta --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod --all -n cg-unmapped-lab --timeout=60s >/dev/null

# Ensure alpha-restart-probe has restartCount=0 at test start (or note current baseline cid)
record_pod_gt() {
  local ns="$1" pod="$2" cname="$3"
  local raw uid node cid_raw cid cginfo ino cpath
  uid=$(kubectl get pod -n "$ns" "$pod" -o jsonpath='{.metadata.uid}')
  node=$(kubectl get pod -n "$ns" "$pod" -o jsonpath='{.spec.nodeName}')
  cid_raw=$(kubectl get pod -n "$ns" "$pod" -o jsonpath="{.status.containerStatuses[?(@.name==\"$cname\")].containerID}")
  cid="${cid_raw#containerd://}"
  cginfo=$(find_cgroup_for_cid "$cid")
  ino="${cginfo%%|*}"
  cpath="${cginfo#*|}"
  echo "${uid}|${node}|${cid}|${ino}|${cpath}"
}

GT_CP=$(record_pod_gt cg-tenant-alpha cp-canary canary)
GT_ALPHA_A_ORIG=$(record_pod_gt cg-tenant-alpha alpha-worker1-a api)
GT_ALPHA_B=$(record_pod_gt cg-tenant-alpha alpha-worker1-b cache)
GT_BETA=$(record_pod_gt cg-tenant-beta beta-worker2-a ledger)
GT_UNMAPPED=$(record_pod_gt cg-unmapped-lab unmapped-workload runner)
GT_SPOOF=$(record_pod_gt cg-tenant-alpha alpha-spoof-probe spoof)
GT_RESTART_V0=$(record_pod_gt cg-tenant-alpha alpha-restart-probe worker)

DOCKER_A_ID=$(docker inspect --format '{{.Id}}' cg-test-a)
DOCKER_A_PID=$(docker inspect --format '{{.State.Pid}}' cg-test-a)
DOCKER_A_CGROUP=$(sed -n 's/^0:://p' "/proc/${DOCKER_A_PID}/cgroup")
DOCKER_A_INO=$(stat -c '%i' "/sys/fs/cgroup${DOCKER_A_CGROUP}")

echo "[3/7] Starting audit-only ContainerGuard unified K8s+Docker collector..."
DAEMON_LOG="$OUT_DIR/daemon.log"
setsid build/bin/containerguard \
  -config "$RUN_CFG" \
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

for _ in $(seq 1 40); do
  if grep -q "Telemetry pipeline active" "$DAEMON_LOG" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 2

echo "[4/7] Executing labelled ground-truth probes across K8s nodes, spoof label, container restart, pod recreation, Docker, and host..."
kubectl exec -n cg-tenant-alpha cp-canary -- /bin/sh -c "printf '#!/bin/sh\necho cp-ok\n' > /tmp/gt_cp_canary.sh && chmod +x /tmp/gt_cp_canary.sh && /tmp/gt_cp_canary.sh && rm -f /tmp/gt_cp_canary.sh"
kubectl exec -n cg-tenant-alpha alpha-worker1-a -- /bin/sh -c "printf '#!/bin/sh\necho w1a-ok\n' > /tmp/gt_w1_alpha_a.sh && chmod +x /tmp/gt_w1_alpha_a.sh && /tmp/gt_w1_alpha_a.sh && rm -f /tmp/gt_w1_alpha_a.sh"
kubectl exec -n cg-tenant-alpha alpha-worker1-b -- /bin/sh -c "printf '#!/bin/sh\necho w1b-ok\n' > /tmp/gt_w1_alpha_b.sh && chmod +x /tmp/gt_w1_alpha_b.sh && /tmp/gt_w1_alpha_b.sh && rm -f /tmp/gt_w1_alpha_b.sh"
kubectl exec -n cg-tenant-beta beta-worker2-a -- /bin/sh -c "printf '#!/bin/sh\necho w2b-ok\n' > /tmp/gt_w2_beta.sh && chmod +x /tmp/gt_w2_beta.sh && /tmp/gt_w2_beta.sh && rm -f /tmp/gt_w2_beta.sh"
kubectl exec -n cg-unmapped-lab unmapped-workload -- /bin/sh -c "printf '#!/bin/sh\necho w2u-ok\n' > /tmp/gt_w2_unmapped.sh && chmod +x /tmp/gt_w2_unmapped.sh && /tmp/gt_w2_unmapped.sh && rm -f /tmp/gt_w2_unmapped.sh"
kubectl exec -n cg-tenant-alpha alpha-spoof-probe -- /bin/sh -c "printf '#!/bin/sh\necho spoof-ok\n' > /tmp/gt_spoof_pod.sh && chmod +x /tmp/gt_spoof_pod.sh && /tmp/gt_spoof_pod.sh && rm -f /tmp/gt_spoof_pod.sh"

# Container restart test (SAME PodUID, new containerID & new cgroup inode)
kubectl exec -n cg-tenant-alpha alpha-restart-probe -- /bin/sh -c "printf '#!/bin/sh\necho restart-v0\n' > /tmp/gt_restart_v0.sh && chmod +x /tmp/gt_restart_v0.sh && /tmp/gt_restart_v0.sh && rm -f /tmp/gt_restart_v0.sh"
RESTART_BEFORE=$(kubectl get pod -n cg-tenant-alpha alpha-restart-probe -o jsonpath='{.status.containerStatuses[0].restartCount}')
RESTART_CID_V0="${GT_RESTART_V0#*|*|}"
RESTART_CID_V0="${RESTART_CID_V0%%|*}"
# Stop containerd task inside worker node using crictl to trigger genuine Kubernetes container restart with same PodUID
docker exec containerguard-g1-worker crictl stop "$RESTART_CID_V0" >/dev/null
for _ in $(seq 1 40); do
  cur_cnt=$(kubectl get pod -n cg-tenant-alpha alpha-restart-probe -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null || echo "0")
  ready=$(kubectl get pod -n cg-tenant-alpha alpha-restart-probe -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || echo "false")
  if [ "$cur_cnt" -gt "$RESTART_BEFORE" ] && [ "$ready" = "true" ]; then
    break
  fi
  sleep 0.5
done
GT_RESTART_V1=$(record_pod_gt cg-tenant-alpha alpha-restart-probe worker)
sleep 2
kubectl exec -n cg-tenant-alpha alpha-restart-probe -- /bin/sh -c "printf '#!/bin/sh\necho restart-v1\n' > /tmp/gt_restart_v1.sh && chmod +x /tmp/gt_restart_v1.sh && /tmp/gt_restart_v1.sh && rm -f /tmp/gt_restart_v1.sh"

# Pod recreation test (same name alpha-worker1-a, NEW PodUID + NEW containerID + NEW cgroup)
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
GT_ALPHA_A_NEW=$(record_pod_gt cg-tenant-alpha alpha-worker1-a api)
sleep 2
kubectl exec -n cg-tenant-alpha alpha-worker1-a -- /bin/sh -c "printf '#!/bin/sh\necho w1a-new-ok\n' > /tmp/gt_w1_recreated.sh && chmod +x /tmp/gt_w1_recreated.sh && /tmp/gt_w1_recreated.sh && rm -f /tmp/gt_w1_recreated.sh"

# Preserved Docker baseline + Host exclusion probes
docker exec cg-test-a /bin/uname -a >/dev/null
/bin/uname -r >/dev/null

sleep 2
# Sample Prometheus before SIGINT (note: subsequent SIGINT cleanup waits on curl completion already done)
curl -sf http://127.0.0.1:9115/metrics > "$OUT_DIR/prometheus_metrics.txt" || true

echo "[5/7] Stopping daemon with orderly shutdown drain..."
kill -INT "$DAEMON_PID"
wait "$DAEMON_PID" || true
trap - EXIT

echo "[6/7] Recording independent runtime + K8s ground truth JSON..."
python3 - "$OUT_DIR/ground_truth_expected.json" \
  "$GT_CP" "$GT_ALPHA_A_ORIG" "$GT_ALPHA_B" "$GT_BETA" "$GT_UNMAPPED" "$GT_SPOOF" \
  "$GT_RESTART_V0" "$GT_RESTART_V1" "$GT_ALPHA_A_NEW" \
  "$DOCKER_A_ID" "$DOCKER_A_INO" "$DOCKER_A_CGROUP" <<'PY'
import json, sys
out_path = sys.argv[1]
def parse(raw, ns, pod, exp_tenant, exe):
    uid, node, cid, ino, cpath = raw.split("|", 4)
    return {
        "namespace": ns, "pod_name": pod, "pod_uid": uid, "node_name": node,
        "container_id": cid, "cgroup_inode": int(ino), "cgroup_path": cpath,
        "expected_tenant": exp_tenant, "exec": exe, "runtime": "containerd",
    }

data = {
    "k8s_probes": {
        "cp-canary": parse(sys.argv[2], "cg-tenant-alpha", "cp-canary", "alpha-corp", "/tmp/gt_cp_canary.sh"),
        "alpha-worker1-a-orig": parse(sys.argv[3], "cg-tenant-alpha", "alpha-worker1-a", "alpha-corp", "/tmp/gt_w1_alpha_a.sh"),
        "alpha-worker1-b": parse(sys.argv[4], "cg-tenant-alpha", "alpha-worker1-b", "alpha-corp", "/tmp/gt_w1_alpha_b.sh"),
        "beta-worker2-a": parse(sys.argv[5], "cg-tenant-beta", "beta-worker2-a", "beta-payments", "/tmp/gt_w2_beta.sh"),
        "unmapped-workload": parse(sys.argv[6], "cg-unmapped-lab", "unmapped-workload", "UNMAPPED", "/tmp/gt_w2_unmapped.sh"),
        "alpha-spoof-probe": parse(sys.argv[7], "cg-tenant-alpha", "alpha-spoof-probe", "alpha-corp", "/tmp/gt_spoof_pod.sh"),
        "alpha-restart-v0": parse(sys.argv[8], "cg-tenant-alpha", "alpha-restart-probe", "alpha-corp", "/tmp/gt_restart_v0.sh"),
        "alpha-restart-v1": parse(sys.argv[9], "cg-tenant-alpha", "alpha-restart-probe", "alpha-corp", "/tmp/gt_restart_v1.sh"),
        "alpha-worker1-a-recreated": parse(sys.argv[10], "cg-tenant-alpha", "alpha-worker1-a", "alpha-corp", "/tmp/gt_w1_recreated.sh"),
    },
    "docker_baseline": {
        "container_name": "cg-test-a",
        "container_id": sys.argv[11],
        "cgroup_inode": int(sys.argv[12]),
        "cgroup_path": sys.argv[13],
        "exec": "/bin/uname",
        "runtime": "docker",
    },
}
open(out_path, "w").write(json.dumps(data, indent=2) + "\n")
PY

# Clean up disposable closure helper pods (leaving core cluster and baseline containers intact)
kubectl delete pod alpha-restart-probe alpha-spoof-probe -n cg-tenant-alpha --ignore-not-found --wait=false >/dev/null 2>&1 || true

echo "[7/7] Verifying SQLite integrity, JSONL parity, and full ground-truth matching..."
DB="$OUT_DIR/containerguard_${RUN_ID}.db"
sqlite3 "$DB" "PRAGMA integrity_check;" > "$OUT_DIR/sqlite_verification.txt"
{
  echo "RUN_ID=$RUN_ID"
  echo "=== TABLE COUNTS ==="
  sqlite3 "$DB" "SELECT 'events', COUNT(*) FROM events; SELECT 'alerts', COUNT(*) FROM alerts; SELECT 'mitigations', COUNT(*) FROM mitigations;"
  echo "=== STATE BREAKDOWN ==="
  sqlite3 "$DB" "SELECT state, COUNT(*) FROM events GROUP BY state;"
  echo "=== KUBERNETES GROUND TRUTH ROWS ==="
  sqlite3 -header -column "$DB" "SELECT seq_num, filename, cgroup_id, substr(container_id,1,12) AS cid12, node_name, namespace, pod_name, pod_uid, tenant, attribution_confidence, state FROM events WHERE filename LIKE '/tmp/gt_%' ORDER BY seq_num;"
  echo "=== DOCKER BASELINE ROW ==="
  sqlite3 -header -column "$DB" "SELECT seq_num, filename, cgroup_id, runtime, container_name, substr(container_id,1,12) AS cid12, state FROM events WHERE container_name = 'cg-test-a' AND filename = '/bin/uname' ORDER BY seq_num;"
} >> "$OUT_DIR/sqlite_verification.txt"

python3 - "$OUT_DIR" "$DB" <<'PY'
import json, sqlite3, sys
out_dir, db_path = sys.argv[1], sys.argv[2]
gt = json.load(open(f"{out_dir}/ground_truth_expected.json"))
events = [json.loads(l) for l in open(f"{out_dir}/exec_paths_events.jsonl") if l.strip()]
alerts = [json.loads(l) for l in open(f"{out_dir}/exec_paths_alerts.jsonl") if l.strip()]
mitigs = [json.loads(l) for l in open(f"{out_dir}/exec_paths_mitigations.jsonl") if l.strip()]
db = sqlite3.connect(db_path)

ec, ac, mc = db.execute("SELECT COUNT(*) FROM events").fetchone()[0], db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], db.execute("SELECT COUNT(*) FROM mitigations").fetchone()[0]
print(f"Parity JSONL vs SQLite: events {len(events)}=={ec}, alerts {len(alerts)}=={ac}, mitigations {len(mitigs)}=={mc}")
assert len(events) == ec and len(alerts) == ac and len(mitigs) == mc

matched = 0
k8s_probes = gt["k8s_probes"]
for name, exp in k8s_probes.items():
    hits = [e for e in events if e.get("filename") == exp["exec"]]
    ok = False
    if len(hits) == 1:
        h = hits[0]
        ok = (
            h.get("node_name") == exp["node_name"]
            and h.get("namespace") == exp["namespace"]
            and h.get("pod_name") == exp["pod_name"]
            and h.get("pod_uid") == exp["pod_uid"]
            and h.get("container_id") == exp["container_id"]
            and h.get("cgroup_id") == exp["cgroup_inode"]
            and h.get("tenant") == exp["expected_tenant"]
            and h.get("attribution_state") == "RESOLVED"
        )
    if ok:
        matched += 1
    print(f"Probe {name}: hits={len(hits)}, full_match={ok}")

# Verify container restart kept SAME PodUID while changing containerID and cgroup_inode
r0, r1 = k8s_probes["alpha-restart-v0"], k8s_probes["alpha-restart-v1"]
assert r0["pod_uid"] == r1["pod_uid"], "restart probe should share PodUID"
assert r0["container_id"] != r1["container_id"] and r0["cgroup_inode"] != r1["cgroup_inode"], "restart must produce new containerID and cgroup inode"
print(f"Restart verified: same PodUID={r0['pod_uid']}, cid changed {r0['container_id'][:12]}->{r1['container_id'][:12]}, inode {r0['cgroup_inode']}->{r1['cgroup_inode']}")

# Verify recreated pod changed PodUID, containerID, and cgroup_inode
p0, p1 = k8s_probes["alpha-worker1-a-orig"], k8s_probes["alpha-worker1-a-recreated"]
assert p0["pod_uid"] != p1["pod_uid"] and p0["container_id"] != p1["container_id"]
print(f"Pod recreation verified: uid {p0['pod_uid']}->{p1['pod_uid']}, cid {p0['container_id'][:12]}->{p1['container_id'][:12]}")

# Verify spoof pod label rejected with conflicted confidence while retaining alpha-corp
spoof_ev = [e for e in events if e.get("filename") == "/tmp/gt_spoof_pod.sh"][0]
print(f"Spoof probe provenance: tenant={spoof_ev.get('tenant')}, source={spoof_ev.get('tenant_source')}, confidence={spoof_ev.get('attribution_confidence')}")
assert spoof_ev.get("tenant") == "alpha-corp" and spoof_ev.get("attribution_confidence") == "conflicted"

# Verify Docker baseline match
d = gt["docker_baseline"]
dhits = [e for e in events if e.get("filename") == d["exec"] and e.get("container_id") == d["container_id"]]
assert len(dhits) == 1 and dhits[0]["cgroup_id"] == d["cgroup_inode"] and dhits[0]["runtime"] == "docker"
print(f"Docker baseline verified: {d['container_name']} id={d['container_id'][:12]} ino={d['cgroup_inode']}")
print(f"TOTAL K8S GROUND TRUTH ACCURACY: {matched}/{len(k8s_probes)} ({100.0*matched/len(k8s_probes):.2f}%)")
PY
cat "$OUT_DIR/sqlite_verification.txt"
