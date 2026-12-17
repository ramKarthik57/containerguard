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

find_cgroup_for_docker() {
  local cid="$1"
  find /sys/fs/cgroup \( -name "docker-${cid}.scope" -o -name "${cid}" \) -print -quit 2>/dev/null || true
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
CID_DOCKER=$(docker inspect -f '{{.Id}}' cg-test-a)

CG_IDLE=$(find_cgroup_for_cid "$CID_IDLE")
CG_CPU=$(find_cgroup_for_cid "$CID_CPU")
CG_MEM=$(find_cgroup_for_cid "$CID_MEM")
CG_IO=$(find_cgroup_for_cid "$CID_IO")
CG_DOCKER=$(find_cgroup_for_docker "$CID_DOCKER")
RAW_GT="$OUT_DIR/raw_cgroup_ground_truth.txt"
echo "CGROUP_PATHS: idle=$CG_IDLE cpu=$CG_CPU mem=$CG_MEM io=$CG_IO docker=$CG_DOCKER" > "$OUT_DIR/cgroup_paths.txt"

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

# A. Idle baseline + Independent Docker cg-test-a reference baseline
snap_raw_cgroup "docker_t0" "$CG_DOCKER" "$RAW_GT"
snap_raw_cgroup "idle_t0" "$CG_IDLE" "$RAW_GT"
sleep 2.2
snap_raw_cgroup "idle_t1" "$CG_IDLE" "$RAW_GT"
snap_raw_cgroup "docker_t1" "$CG_DOCKER" "$RAW_GT"

# B. Bounded 5s steady-state CPU spin (200m limit) with BOTH full window & aligned steady-state window [cpu_t0, cpu_t1]
snap_raw_cgroup "cpu_full_t0" "$CG_CPU" "$RAW_GT"
kubectl exec -n cg-tenant-alpha g2-cpu-pod -- /bin/sh -c "timeout 5 yes > /dev/null 2>&1 || true" &
CPU_EXEC_PID=$!
sleep 0.9
snap_raw_cgroup "cpu_t0" "$CG_CPU" "$RAW_GT"
sleep 3.0
snap_raw_cgroup "cpu_t1" "$CG_CPU" "$RAW_GT"
wait "$CPU_EXEC_PID" || true
sleep 1.3
snap_raw_cgroup "cpu_full_t1" "$CG_CPU" "$RAW_GT"

# C. Bounded 20 MiB tmpfs memory allocation inside 64Mi limit (no OOM kill)
snap_raw_cgroup "mem_t0" "$CG_MEM" "$RAW_GT"
kubectl exec -n cg-tenant-beta g2-mem-pod -- /bin/sh -c "dd if=/dev/zero of=/dev/shm/g2_mem_20m.bin bs=1M count=20 >/dev/null 2>&1 && sleep 2.5"
snap_raw_cgroup "mem_during_20m" "$CG_MEM" "$RAW_GT"
kubectl exec -n cg-tenant-beta g2-mem-pod -- /bin/sh -c "rm -f /dev/shm/g2_mem_20m.bin"
sleep 1.2

# D. Bounded 6 MiB fsync I/O burst (sleep 1.5s after so sampler flushes final io.stat counters)
snap_raw_cgroup "io_t0" "$CG_IO" "$RAW_GT"
kubectl exec -n cg-tenant-beta g2-io-pod -- /bin/sh -c "dd if=/dev/zero of=/tmp/g2_io_burst.bin bs=256k count=24 conv=fsync >/dev/null 2>&1 && sync && rm -f /tmp/g2_io_burst.bin"
sleep 1.5
snap_raw_cgroup "io_t1" "$CG_IO" "$RAW_GT"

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

python3 - "$OUT_DIR" "$DB" "$CID_IDLE" "$CID_CPU" "$CID_MEM" "$CID_IO" "$CID_DOCKER" <<'PY' > "$OUT_DIR/ground_truth_comparison.txt"
import datetime, json, re, sqlite3, sys

out_dir, db_path, cid_idle, cid_cpu, cid_mem, cid_io, cid_docker = sys.argv[1:]
raw_txt = open(f"{out_dir}/raw_cgroup_ground_truth.txt").read()
samples = [json.loads(l) for l in open(f"{out_dir}/resource_samples.jsonl") if l.strip()]
events = [json.loads(l) for l in open(f"{out_dir}/exec_paths_events.jsonl") if l.strip()]
alerts = [json.loads(l) for l in open(f"{out_dir}/exec_paths_alerts.jsonl") if l.strip()]
mits = [json.loads(l) for l in open(f"{out_dir}/exec_paths_mitigations.jsonl") if l.strip()]
db = sqlite3.connect(db_path)

# 1. Exact record-by-record SQLite <-> JSONL reconciliation across ALL sinks
db_res_rows = {r[0]: r for r in db.execute("SELECT sample_id, sequence, container_id, cgroup_id, is_delta_valid, raw_json FROM resource_samples").fetchall()}
assert len(samples) == len(db_res_rows) > 0, f"Resource count mismatch JSONL={len(samples)} DB={len(db_res_rows)}"
for s in samples:
    row = db_res_rows.get(s["sample_id"])
    assert row is not None, f"Missing sample_id {s['sample_id']} in SQLite"
    assert row[1] == s["sequence"] and row[2] == s["container_id"] and row[3] == s["cgroup_id"]
    assert bool(row[4]) == bool(s["is_delta_valid"])
    assert json.loads(row[5]) == s, f"JSON payload mismatch on sample_id={s['sample_id']}"

db_ev_cnt = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
db_al_cnt = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
db_mt_cnt = db.execute("SELECT COUNT(*) FROM mitigations").fetchone()[0]
assert len(events) == db_ev_cnt and len(alerts) == db_al_cnt and len(mits) == db_mt_cnt
ev_seq = [e["raw"]["SeqNum"] for e in events]
assert len(ev_seq) == len(set(ev_seq)), "Duplicate event sequences!"

def to_epoch(ts_str):
    # Handle Go RFC3339Nano trailing Z
    if ts_str.endswith("Z"):
        ts_str = ts_str[:-1] + "+00:00"
    if "." in ts_str:
        head, tail = ts_str.split(".", 1)
        frac, tz = (tail.split("+", 1)[0], "+" + tail.split("+", 1)[1]) if "+" in tail else (tail.split("-", 1)[0], "-" + tail.split("-", 1)[1])
        ts_str = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    return datetime.datetime.fromisoformat(ts_str).timestamp()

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
    def psi_totals(text):
        some = re.search(r"some .* total=(\d+)", text)
        full = re.search(r"full .* total=(\d+)", text)
        return (int(some.group(1)) if some else 0), (int(full.group(1)) if full else 0)
    return {
        "ts": ts,
        "cpu_stat": kv(sec("cpu.stat")),
        "mem_cur": int(sec("memory.current").splitlines()[0]),
        "mem_events": kv(sec("memory.events")),
        "io_rw": io_totals(sec("io.stat")),
        "cpu_psi": psi_totals(sec("cpu.pressure")),
        "mem_psi": psi_totals(sec("memory.pressure")),
        "io_psi": psi_totals(sec("io.pressure")),
    }

idle0, idle1 = extract_snap("idle_t0"), extract_snap("idle_t1")
cpu0, cpu1 = extract_snap("cpu_t0"), extract_snap("cpu_t1")
cpu_f0, cpu_f1 = extract_snap("cpu_full_t0"), extract_snap("cpu_full_t1")
mem0, mem1 = extract_snap("mem_t0"), extract_snap("mem_during_20m")
io0, io1 = extract_snap("io_t0"), extract_snap("io_t1")
doc0, doc1 = extract_snap("docker_t0"), extract_snap("docker_t1")

ref_idle_cores = ((idle1["cpu_stat"]["usage_usec"] - idle0["cpu_stat"]["usage_usec"]) / 1e6) / (idle1["ts"] - idle0["ts"])
ref_cpu_aligned_cores = ((cpu1["cpu_stat"]["usage_usec"] - cpu0["cpu_stat"]["usage_usec"]) / 1e6) / (cpu1["ts"] - cpu0["ts"])
ref_cpu_throt_delta = cpu_f1["cpu_stat"]["nr_throttled"] - cpu_f0["cpu_stat"]["nr_throttled"]
ref_cpu_psi_some_delta = cpu_f1["cpu_psi"][0] - cpu_f0["cpu_psi"][0]
ref_io_wbytes_delta = io1["io_rw"][1] - io0["io_rw"][1]
ref_io_psi_some_delta = io1["io_psi"][0] - io0["io_psi"][0]
ref_doc_cores = ((doc1["cpu_stat"]["usage_usec"] - doc0["cpu_stat"]["usage_usec"]) / 1e6) / (doc1["ts"] - doc0["ts"])

obs_idle = [s for s in samples if s["container_id"] == cid_idle and s["is_delta_valid"]]
obs_cpu = [s for s in samples if s["container_id"] == cid_cpu and s["is_delta_valid"]]
obs_cpu_aligned = [s for s in obs_cpu if (cpu0["ts"] + 0.4) <= to_epoch(s["timestamp"]) <= (cpu1["ts"] + 0.4)]
obs_mem = [s for s in samples if s["container_id"] == cid_mem]
obs_io = [s for s in samples if s["container_id"] == cid_io and s["is_delta_valid"]]
obs_docker = [s for s in samples if s["container_id"] == cid_docker and s["is_delta_valid"]]
obs_docker_aligned = [s for s in obs_docker if (doc0["ts"] + 0.4) <= to_epoch(s["timestamp"]) <= (doc1["ts"] + 0.4)]

aligned_cpu_mean = sum(s["cpu"]["cores_consumed"] for s in obs_cpu_aligned) / len(obs_cpu_aligned)
peak_cpu_obs = max(s["cpu"]["cores_consumed"] for s in obs_cpu)
max_quota_obs = max((s["cpu"]["quota_utilization_pct"] or 0.0) for s in obs_cpu)
obs_throt_delta = max(s["cpu"]["nr_throttled"] for s in obs_cpu) - min(s["cpu"]["nr_throttled"] for s in obs_cpu)
obs_cpu_psi_delta = max(s["cpu_pressure"]["some"]["total_usec"] for s in obs_cpu) - min(s["cpu_pressure"]["some"]["total_usec"] for s in obs_cpu)
min_mem_obs = min(s["memory"]["current_bytes"] for s in obs_mem)
peak_mem_obs = max(s["memory"]["current_bytes"] for s in obs_mem)
settled_mem_sample = min(obs_mem, key=lambda s: abs(to_epoch(s["timestamp"]) - (mem1["ts"] - 0.5)))
settled_mem_obs = settled_mem_sample["memory"]["current_bytes"]
tot_io_w_delta_obs = max(s["io"]["total_write_bytes"] for s in obs_io) - min(s["io"]["total_write_bytes"] for s in obs_io)
max_io_wbps_obs = max(s["io"]["write_bytes_per_sec"] for s in obs_io)
obs_io_psi_delta = max(s["io_pressure"]["some"]["total_usec"] for s in obs_io) - min(s["io_pressure"]["some"]["total_usec"] for s in obs_io)
doc_mean_cores = sum(s["cpu"]["cores_consumed"] for s in obs_docker_aligned) / len(obs_docker_aligned) if obs_docker_aligned else 0.0

print(f"PARITY_ALL_SINKS: resource_samples JSONL={len(samples)}==SQLite={len(db_res_rows)} (100% payload matched), events={len(events)}=={db_ev_cnt}, alerts={len(alerts)}=={db_al_cnt}, mitigations={len(mits)}=={db_mt_cnt}")
print(f"IDLE_REF_CORES={ref_idle_cores:.6f} | OBS_AVG_IDLE_CORES={sum(s['cpu']['cores_consumed'] for s in obs_idle)/len(obs_idle):.6f}")
print(f"CPU_ALIGNED_WINDOW: ref={ref_cpu_aligned_cores:.4f} cores | obs_mean({len(obs_cpu_aligned)} samples)={aligned_cpu_mean:.4f} cores | diff={abs(aligned_cpu_mean-ref_cpu_aligned_cores):.4f} | obs_peak={peak_cpu_obs:.4f} | max_quota={max_quota_obs:.2f}%")
print(f"CPU_THROTTLING_EXACT: ref_delta={ref_cpu_throt_delta} | obs_delta={obs_throt_delta}")
print(f"CPU_PSI_SOME_TOTAL_USEC: ref_delta={ref_cpu_psi_some_delta} | obs_delta={obs_cpu_psi_delta} (cpu_psi_status={obs_cpu[-1]['cpu_pressure']['status']})")
print(f"MEM_NON_OOM: raw_idle={mem0['mem_cur']} ({mem0['mem_cur']/1048576:.2f}MiB) -> raw_settled_20m={mem1['mem_cur']} ({mem1['mem_cur']/1048576:.2f}MiB) | obs_settled={settled_mem_obs} ({settled_mem_obs/1048576:.2f}MiB, diff={abs(settled_mem_obs-mem1['mem_cur'])}B) | obs_peak={peak_mem_obs} ({peak_mem_obs/1048576:.2f}MiB) | oom_kill={max(s['memory']['events']['oom_kill'] for s in obs_mem)} | mem_psi_status={obs_mem[-1]['memory_pressure']['status']} (raw_mem_psi_delta={mem1['mem_psi'][0]-mem0['mem_psi'][0]})")
print(f"IO_WRITE_EXACT: ref_delta={ref_io_wbytes_delta}B | obs_delta={tot_io_w_delta_obs}B | obs_peak_wbps={max_io_wbps_obs:.1f} | io_psi_some_ref_delta={ref_io_psi_some_delta}us | obs_delta={obs_io_psi_delta}us (io_psi_status={obs_io[-1]['io_pressure']['status']})")
print(f"DOCKER_BASELINE_CG_TEST_A: cid={cid_docker[:12]} samples={len(obs_docker)} ref_cores={ref_doc_cores:.6f} obs_mean_cores={doc_mean_cores:.6f} raw_mem={doc1['mem_cur']}B obs_mem={obs_docker[-1]['memory']['current_bytes']}B unlimited_quota={all(s['cpu']['unlimited_quota'] for s in obs_docker)} unlimited_mem={all(s['memory']['unlimited_max'] for s in obs_docker)}")

assert abs(ref_cpu_aligned_cores - 0.20) <= 0.03, f"CPU aligned ref {ref_cpu_aligned_cores} off 0.20"
assert abs(aligned_cpu_mean - ref_cpu_aligned_cores) <= 0.03, f"Aligned obs mean {aligned_cpu_mean} vs ref {ref_cpu_aligned_cores} outside +-0.03 tolerance"
assert obs_throt_delta == ref_cpu_throt_delta and ref_cpu_throt_delta > 0, f"Expected exact throttling agreement: obs={obs_throt_delta} ref={ref_cpu_throt_delta}"
assert tot_io_w_delta_obs == ref_io_wbytes_delta and ref_io_wbytes_delta >= 5 * 1024 * 1024, f"Expected exact I/O write byte agreement: obs={tot_io_w_delta_obs} ref={ref_io_wbytes_delta}"
assert abs(settled_mem_obs - mem1["mem_cur"]) <= 512 * 1024, f"Settled memory {settled_mem_obs} vs raw {mem1['mem_cur']} outside 512 KiB tolerance"
assert (peak_mem_obs - min_mem_obs) >= 19 * 1024 * 1024, f"Expected >=19MiB memory increase, got {peak_mem_obs - min_mem_obs}"
assert all(s["memory"]["events"]["oom_kill"] == 0 for s in obs_mem), "Unexpected OOM kill!"
assert len(obs_docker) >= 3 and all(s["cpu"]["unlimited_quota"] for s in obs_docker), "Expected Docker baseline cg-test-a unlimited quota"

# Verify g2-idle-pod saw both old cid_idle and new post-restart cid cleanly without negative deltas
idle_all = [s for s in samples if s.get("pod_name") == "g2-idle-pod"]
unique_cids = {s["container_id"] for s in idle_all}
assert len(unique_cids) >= 2, f"Expected container restart transition on g2-idle-pod, saw cids={unique_cids}"
new_cids = [c for c in unique_cids if c != cid_idle]
first_new = min((s for s in idle_all if s["container_id"] == new_cids[0]), key=lambda x: x["sequence"])
assert first_new["is_delta_valid"] is False, "First sample after container restart MUST have is_delta_valid=False"
assert first_new["delta_status"] == "baseline", f"Expected delta_status=baseline, got {first_new['delta_status']}"
print(f"RESTART_TRANSITION_VERIFIED: old_cid={cid_idle[:12]} -> new_cid={new_cids[0][:12]}, first_new_delta_valid={first_new['is_delta_valid']} delta_status={first_new['delta_status']}")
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
  curl -sf "http://127.0.0.1:18082/api/resources?tenant=alpha-corp&limit=5" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("available=",d["available"],"count=",d["count"],"all_stale=",d.get("all_stale"),"containers=",len(d.get("containers",[])),"tenants=",d["tenants"],"pods=",d["pods"])'
  echo "=== /api/resources?container_id=${CID_CPU} ==="
  curl -sf "http://127.0.0.1:18082/api/resources?container_id=${CID_CPU}&limit=3" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("count=",d["count"],"all_stale=",d.get("all_stale"),"first_age=",d["samples"][0].get("age_seconds") if d["samples"] else None,"first_status=",d["samples"][0].get("delta_status") if d["samples"] else None)'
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
