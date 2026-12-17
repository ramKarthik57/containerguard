#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="/home/ram/.local/bin:$PATH"

KUBECONFIG_PATH="/home/ram/.kube/containerguard-g1.kubeconfig"
RUN_ID="${CG_RUN_ID:-g2_run_$(date -u +%Y%m%dT%H%M%SZ)_$$}"
if ! echo "$RUN_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$' || echo "$RUN_ID" | grep -q '\.\.'; then
  echo "ERROR: unsafe or invalid CG_RUN_ID='$RUN_ID'" >&2
  exit 1
fi
OUT_DIR="docs/evidence/gate_g2/runs/${RUN_ID}"
if [ -e "$OUT_DIR" ]; then
  echo "ERROR: refusing to reuse existing evidence directory '$OUT_DIR'" >&2
  exit 1
fi
mkdir -p docs/evidence/gate_g2/runs
mkdir "$OUT_DIR"

export KUBECONFIG="$KUBECONFIG_PATH"

find_cgroup_for_cid() {
  local cid="$1"
  find /sys/fs/cgroup -name "cri-containerd-${cid}.scope" -print -quit 2>/dev/null || true
}

snap_raw_cgroup() {
  local label="$1" cgdir="$2" outfile="$3"
  local ts
  ts=$(date -u +%s.%N)
  {
    echo "=== SNAPSHOT label=$label ts_epoch=$ts cgdir=$cgdir ==="
    for f in cpu.stat cpu.max cpu.weight cpu.pressure memory.current memory.max memory.high memory.events memory.pressure io.stat io.max io.pressure; do
      echo "--- $f ---"
      if [ -r "$cgdir/$f" ]; then
        cat "$cgdir/$f"
      else
        echo "UNAVAILABLE"
      fi
    done
  } >> "$outfile"
}

echo "[1/7] Run directory (exclusive): $OUT_DIR"
kubectl delete -f deployments/k8s/containerguard-daemonset.yaml --ignore-not-found --wait=true >/dev/null 2>&1 || true

# Isolated run config with unique DB & resource JSONL paths
RUN_CFG="$OUT_DIR/containerguard-g2-run.yaml"
python3 - "$ROOT_DIR/configs/containerguard-g2.yaml" "$RUN_CFG" "$OUT_DIR" "$RUN_ID" <<'PY'
import sys
src, dst, out_dir, run_id = sys.argv[1:]
txt = open(src).read()
txt = txt.replace('  events_log: "exec_paths_events.jsonl"', f'  events_log: "{out_dir}/exec_paths_events.jsonl"')
txt = txt.replace('  alerts_log: "exec_paths_alerts.jsonl"', f'  alerts_log: "{out_dir}/exec_paths_alerts.jsonl"')
txt = txt.replace('  mitigations_log: "exec_paths_mitigations.jsonl"', f'  mitigations_log: "{out_dir}/exec_paths_mitigations.jsonl"')
txt = txt.replace('  resources_log: "resource_samples.jsonl"', f'  resources_log: "{out_dir}/resource_samples.jsonl"')
txt = txt.replace('  path: "docs/evidence/containerguard_evidence.db"', f'  path: "{out_dir}/containerguard_{run_id}.db"')
open(dst, "w").write(txt)
PY

echo "[2/7] Creating bounded disposable Gate G2 workload pods..."
kubectl delete pod g2-idle-pod g2-cpu-pod -n cg-tenant-alpha --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl delete pod g2-mem-pod g2-io-pod -n cg-tenant-beta --ignore-not-found --wait=true >/dev/null 2>&1 || true

kubectl apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: g2-idle-pod
  namespace: cg-tenant-alpha
  labels:
    app: g2-idle
    containerguard.io/tenant: alpha-corp
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    containerguard.io/node-role: control-plane
  tolerations:
    - key: node-role.kubernetes.io/control-plane
      operator: Exists
      effect: NoSchedule
  restartPolicy: Always
  containers:
    - name: idle
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "while true; do sleep 2; done"]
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
  name: g2-cpu-pod
  namespace: cg-tenant-alpha
  labels:
    app: g2-cpu
    containerguard.io/tenant: alpha-corp
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Never
  containers:
    - name: cpu
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 600"]
      resources:
        requests:
          cpu: "50m"
          memory: "32Mi"
        limits:
          cpu: "200m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: g2-mem-pod
  namespace: cg-tenant-beta
  labels:
    app: g2-mem
    containerguard.io/tenant: beta-payments
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-2
  restartPolicy: Never
  containers:
    - name: mem
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 600"]
      resources:
        requests:
          cpu: "50m"
          memory: "32Mi"
        limits:
          cpu: "250m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: g2-io-pod
  namespace: cg-tenant-beta
  labels:
    app: g2-io
    containerguard.io/tenant: beta-payments
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-2
  restartPolicy: Never
  containers:
    - name: io
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 600"]
      resources:
        requests:
          cpu: "50m"
          memory: "32Mi"
        limits:
          cpu: "250m"
          memory: "64Mi"
EOF

kubectl wait --for=condition=Ready pod/g2-idle-pod pod/g2-cpu-pod -n cg-tenant-alpha --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod/g2-mem-pod pod/g2-io-pod -n cg-tenant-beta --timeout=60s >/dev/null

CID_IDLE=$(kubectl get pod -n cg-tenant-alpha g2-idle-pod -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CID_CPU=$(kubectl get pod -n cg-tenant-alpha g2-cpu-pod -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CID_MEM=$(kubectl get pod -n cg-tenant-beta g2-mem-pod -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CID_IO=$(kubectl get pod -n cg-tenant-beta g2-io-pod -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')

CG_IDLE=$(find_cgroup_for_cid "$CID_IDLE")
CG_CPU=$(find_cgroup_for_cid "$CID_CPU")
CG_MEM=$(find_cgroup_for_cid "$CID_MEM")
CG_IO=$(find_cgroup_for_cid "$CID_IO")
RAW_GT="$OUT_DIR/raw_cgroup_ground_truth.txt"

echo "[3/7] Starting ContainerGuard unified collector + 1s Gate G2 resource & PSI sampler..."
DAEMON_LOG="$OUT_DIR/daemon.log"
setsid build/bin/containerguard \
  -config "$RUN_CFG" \
  -bpf build/bpf/execve_events.o \
  -k8s -kubeconfig "$KUBECONFIG_PATH" -k8s-cluster-name containerguard-g1 \
  -resource -resource-interval 1s -run-id "$RUN_ID" \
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
  if grep -q "resource & PSI sampler active" "$DAEMON_LOG" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 2.5

echo "[4/7] Running bounded Idle, CPU-throttled, Memory (non-OOM), I/O, and container-restart workloads..."

# A. Idle baseline
snap_raw_cgroup "idle_t0" "$CG_IDLE" "$RAW_GT"
sleep 2.2
snap_raw_cgroup "idle_t1" "$CG_IDLE" "$RAW_GT"

# B. Bounded 3.2s CPU spin (200m limit -> ~0.20 cores + real nr_throttled + CPU PSI)
snap_raw_cgroup "cpu_t0" "$CG_CPU" "$RAW_GT"
kubectl exec -n cg-tenant-alpha g2-cpu-pod -- /bin/sh -c "timeout 3 yes > /dev/null 2>&1 || true"
snap_raw_cgroup "cpu_t1" "$CG_CPU" "$RAW_GT"
sleep 1.2

# C. Bounded 20 MiB tmpfs memory allocation inside 64Mi limit (no OOM kill)
snap_raw_cgroup "mem_t0" "$CG_MEM" "$RAW_GT"
kubectl exec -n cg-tenant-beta g2-mem-pod -- /bin/sh -c "dd if=/dev/zero of=/dev/shm/g2_mem_20m.bin bs=1M count=20 >/dev/null 2>&1 && sleep 2.5"
snap_raw_cgroup "mem_during_20m" "$CG_MEM" "$RAW_GT"
kubectl exec -n cg-tenant-beta g2-mem-pod -- /bin/sh -c "rm -f /dev/shm/g2_mem_20m.bin"
sleep 1.2

# D. Bounded 6 MiB fsync I/O burst
snap_raw_cgroup "io_t0" "$CG_IO" "$RAW_GT"
kubectl exec -n cg-tenant-beta g2-io-pod -- /bin/sh -c "dd if=/dev/zero of=/tmp/g2_io_burst.bin bs=256k count=24 conv=fsync >/dev/null 2>&1 && sync && rm -f /tmp/g2_io_burst.bin"
snap_raw_cgroup "io_t1" "$CG_IO" "$RAW_GT"
sleep 1.5

# E. Trigger clean container restart on g2-idle-pod to verify instance reset & non-negative deltas
docker exec containerguard-g1-control-plane crictl stop "$CID_IDLE" >/dev/null
for _ in $(seq 1 30); do
  cur_rc=$(kubectl get pod -n cg-tenant-alpha g2-idle-pod -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null || echo "0")
  ready=$(kubectl get pod -n cg-tenant-alpha g2-idle-pod -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || echo "false")
  if [ "$cur_rc" -ge 1 ] && [ "$ready" = "true" ]; then
    break
  fi
  sleep 0.5
done
sleep 2.5

# F. Capture Prometheus metrics before shutdown
curl -sf http://127.0.0.1:9115/metrics > "$OUT_DIR/prometheus_metrics.txt" || true

echo "[5/7] Stopping daemon with orderly shutdown..."
kill -INT "$DAEMON_PID"
wait "$DAEMON_PID" || true
trap - EXIT

echo "[6/7] Verifying SQLite integrity, JSONL parity, and independent raw cgroup comparisons..."
DB="$OUT_DIR/containerguard_${RUN_ID}.db"
sqlite3 "$DB" "PRAGMA integrity_check;" > "$OUT_DIR/sqlite_verification.txt"
{
  echo "RUN_ID=$RUN_ID"
  echo "=== TABLE COUNTS ==="
  sqlite3 "$DB" "SELECT 'events', COUNT(*) FROM events; SELECT 'alerts', COUNT(*) FROM alerts; SELECT 'mitigations', COUNT(*) FROM mitigations; SELECT 'resource_samples', COUNT(*) FROM resource_samples;"
  echo "=== RESOURCE SAMPLES SUMMARY BY WORKLOAD ==="
  sqlite3 -header -column "$DB" "SELECT pod_name, tenant, COUNT(*) AS samples, ROUND(MIN(cpu_cores_consumed),4) AS min_cores, ROUND(MAX(cpu_cores_consumed),4) AS max_cores, ROUND(MAX(cpu_quota_util_pct),2) AS max_quota_pct, MAX(cpu_nr_throttled) AS max_nr_throt, ROUND(MAX(memory_current_bytes)/1048576.0,2) AS max_mem_mib, ROUND(MAX(io_write_bps)/1024.0,1) AS max_io_wkib_s, ROUND(MAX(cpu_psi_some_avg10),2) AS max_cpu_psi10 FROM resource_samples GROUP BY pod_name, tenant ORDER BY pod_name;"
  echo "=== G2-IDLE CONTAINER RESTART INSTANCE TRANSITION ==="
  sqlite3 -header -column "$DB" "SELECT sequence, substr(container_id,1,12) AS cid12, cgroup_id, generation, is_delta_valid, timestamp FROM resource_samples WHERE pod_name='g2-idle-pod' ORDER BY sequence;"
} >> "$OUT_DIR/sqlite_verification.txt"

python3 - "$OUT_DIR" "$DB" "$CID_IDLE" "$CID_CPU" "$CID_MEM" "$CID_IO" <<'PY' > "$OUT_DIR/ground_truth_comparison.txt"
import json, re, sqlite3, sys

out_dir, db_path, cid_idle, cid_cpu, cid_mem, cid_io = sys.argv[1:]
raw_txt = open(f"{out_dir}/raw_cgroup_ground_truth.txt").read()
samples = [json.loads(l) for l in open(f"{out_dir}/resource_samples.jsonl") if l.strip()]
db = sqlite3.connect(db_path)

db_res_cnt = db.execute("SELECT COUNT(*) FROM resource_samples").fetchone()[0]
assert len(samples) == db_res_cnt, f"Resource parity mismatch: JSONL {len(samples)} != SQLite {db_res_cnt}"
assert db_res_cnt > 0

def extract_snap(label):
    m = re.search(rf"=== SNAPSHOT label={label} ts_epoch=([0-9.]+) cgdir=(\S+) ===\n(.*?)(?=\n=== SNAPSHOT|\Z)", raw_txt, re.S)
    assert m, f"Missing raw snapshot {label}"
    ts = float(m.group(1))
    body = m.group(3)
    def sec(name):
        sm = re.search(rf"--- {re.escape(name)} ---\n(.*?)(?=\n--- |\Z)", body, re.S)
        return sm.group(1).strip() if sm else ""
    def kv(text):
        out = {}
        for line in text.splitlines():
            p = line.split()
            if len(p) == 2 and p[1].isdigit():
                out[p[0]] = int(p[1])
        return out
    def io_totals(text):
        rb = wb = 0
        for line in text.splitlines():
            for tok in line.split()[1:]:
                if tok.startswith("rbytes="): rb += int(tok.split("=")[1])
                elif tok.startswith("wbytes="): wb += int(tok.split("=")[1])
        return rb, wb
    def psi_total(text):
        pm = re.search(r"some .* total=(\d+)", text)
        return int(pm.group(1)) if pm else 0
    return {
        "ts": ts,
        "cpu_stat": kv(sec("cpu.stat")),
        "mem_cur": int(sec("memory.current").splitlines()[0]),
        "mem_events": kv(sec("memory.events")),
        "io_rw": io_totals(sec("io.stat")),
        "cpu_psi_total": psi_total(sec("cpu.pressure")),
    }

idle0, idle1 = extract_snap("idle_t0"), extract_snap("idle_t1")
cpu0, cpu1 = extract_snap("cpu_t0"), extract_snap("cpu_t1")
mem0, mem1 = extract_snap("mem_t0"), extract_snap("mem_during_20m")
io0, io1 = extract_snap("io_t0"), extract_snap("io_t1")

ref_idle_cores = ((idle1["cpu_stat"]["usage_usec"] - idle0["cpu_stat"]["usage_usec"]) / 1e6) / (idle1["ts"] - idle0["ts"])
ref_cpu_cores = ((cpu1["cpu_stat"]["usage_usec"] - cpu0["cpu_stat"]["usage_usec"]) / 1e6) / (cpu1["ts"] - cpu0["ts"])
ref_cpu_throt_delta = cpu1["cpu_stat"]["nr_throttled"] - cpu0["cpu_stat"]["nr_throttled"]
ref_io_wbytes_delta = io1["io_rw"][1] - io0["io_rw"][1]

obs_idle = [s for s in samples if s["container_id"] == cid_idle and s["is_delta_valid"]]
obs_cpu = [s for s in samples if s["container_id"] == cid_cpu and s["is_delta_valid"]]
obs_mem = [s for s in samples if s["container_id"] == cid_mem]
obs_io = [s for s in samples if s["container_id"] == cid_io and s["is_delta_valid"]]
obs_docker = [s for s in samples if s["container_name"] == "cg-test-a" and s["is_delta_valid"]]

peak_cpu_obs = max(s["cpu"]["cores_consumed"] for s in obs_cpu)
max_quota_obs = max((s["cpu"]["quota_utilization_pct"] or 0.0) for s in obs_cpu)
max_throt_obs = max(s["cpu"]["nr_throttled"] for s in obs_cpu) - min(s["cpu"]["nr_throttled"] for s in obs_cpu)
min_mem_obs = min(s["memory"]["current_bytes"] for s in obs_mem)
peak_mem_obs = max(s["memory"]["current_bytes"] for s in obs_mem)
tot_io_w_delta_obs = max(s["io"]["total_write_bytes"] for s in obs_io) - min(s["io"]["total_write_bytes"] for s in obs_io)
max_io_wbps_obs = max(s["io"]["write_bytes_per_sec"] for s in obs_io)

print(f"PARITY: JSONL {len(samples)} == SQLite {db_res_cnt}")
print(f"IDLE_REF_CORES={ref_idle_cores:.6f} | OBS_AVG_IDLE_CORES={sum(s['cpu']['cores_consumed'] for s in obs_idle)/len(obs_idle):.6f}")
print(f"CPU_REF_WINDOW_CORES={ref_cpu_cores:.4f} (200m quota limit=0.2000) | OBS_PEAK_CORES={peak_cpu_obs:.4f} | OBS_MAX_QUOTA_PCT={max_quota_obs:.2f}% | REF_THROT_DELTA={ref_cpu_throt_delta} OBS_THROT_DELTA={max_throt_obs}")
print(f"MEM_RAW_IDLE={mem0['mem_cur']} ({mem0['mem_cur']/1048576:.2f}MiB) -> RAW_20M={mem1['mem_cur']} ({mem1['mem_cur']/1048576:.2f}MiB) | OBS_MIN={min_mem_obs} -> OBS_PEAK={peak_mem_obs} ({peak_mem_obs/1048576:.2f}MiB) | OOM_KILLS={max(s['memory']['events']['oom_kill'] for s in obs_mem)}")
print(f"IO_RAW_WRITE_DELTA={ref_io_wbytes_delta}B | OBS_WRITE_DELTA={tot_io_w_delta_obs}B | OBS_PEAK_WRITE_BPS={max_io_wbps_obs:.1f}")
print(f"DOCKER_BASELINE_UNLIMITED: samples={len(obs_docker)}, unlimited_quota={all(s['cpu']['unlimited_quota'] for s in obs_docker)}, unlimited_mem={all(s['memory']['unlimited_max'] for s in obs_docker)}")

assert abs(ref_cpu_cores - 0.20) <= 0.05, f"CPU burst reference {ref_cpu_cores} not near 0.20 quota"
assert abs(peak_cpu_obs - 0.20) <= 0.05, f"Observed peak cores {peak_cpu_obs} not near 0.20 quota"
assert max_throt_obs > 0 and ref_cpu_throt_delta > 0, "Expected throttling counts on 200m CPU-limited container"
assert (peak_mem_obs - min_mem_obs) >= 15 * 1024 * 1024, f"Expected >=15MiB observed memory increase, got {peak_mem_obs - min_mem_obs}"
assert tot_io_w_delta_obs >= 5 * 1024 * 1024 and max_io_wbps_obs > 0, "Expected >=5MiB I/O write burst observed"
assert all(s["memory"]["events"]["oom_kill"] == 0 for s in obs_mem), "Unexpected OOM kill!"

# Verify g2-idle-pod saw both old cid_idle and new post-restart cid cleanly without negative deltas
idle_all = [s for s in samples if s.get("pod_name") == "g2-idle-pod"]
unique_cids = {s["container_id"] for s in idle_all}
assert len(unique_cids) >= 2, f"Expected container restart transition on g2-idle-pod, saw cids={unique_cids}"
new_cids = [c for c in unique_cids if c != cid_idle]
first_new = min((s for s in idle_all if s["container_id"] == new_cids[0]), key=lambda x: x["sequence"])
assert first_new["is_delta_valid"] is False, "First sample after container restart MUST have is_delta_valid=False"
print(f"RESTART_TRANSITION_VERIFIED: old_cid={cid_idle[:12]} -> new_cid={new_cids[0][:12]}, first_new_delta_valid={first_new['is_delta_valid']}")
PY

# Clean up disposable Gate G2 workload pods cleanly (keeping cluster & cg-test-a/b intact)
kubectl delete pod g2-idle-pod g2-cpu-pod -n cg-tenant-alpha --ignore-not-found --wait=false >/dev/null 2>&1 || true
kubectl delete pod g2-mem-pod g2-io-pod -n cg-tenant-beta --ignore-not-found --wait=false >/dev/null 2>&1 || true

echo "[7/7] Capturing live cg-web verification against Gate G2 DB..."
setsid build/bin/cg-web -db "$DB" -metrics-url http://127.0.0.1:9115/metrics -port 18082 >/tmp/cg-web-g2.log 2>&1 &
WPID=$!
for _ in $(seq 1 20); do
  if curl -sf "http://127.0.0.1:18082/api/status" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
{
  echo "=== /api/resources?tenant=alpha-corp ==="
  curl -sf "http://127.0.0.1:18082/api/resources?tenant=alpha-corp&limit=5" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("available=",d["available"],"count=",d["count"],"tenants=",d["tenants"],"pods=",d["pods"])'
  echo "=== /api/query?preset=resources ==="
  curl -sf "http://127.0.0.1:18082/api/query?preset=resources&limit=6"
  echo ""
  curl -s -o /dev/null -w "POST /api/action/simulate status=%{http_code}\n" -X POST http://127.0.0.1:18082/api/action/simulate
} > "$OUT_DIR/cg_web_verification.txt"
kill "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
rm -f /tmp/cg-web-g2.log

cat "$OUT_DIR/sqlite_verification.txt"
cat "$OUT_DIR/ground_truth_comparison.txt"
cat "$OUT_DIR/cg_web_verification.txt"
