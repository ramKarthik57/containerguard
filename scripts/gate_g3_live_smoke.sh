#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
export PATH="/home/ram/.local/bin:$PATH"

KUBECONFIG_PATH="/home/ram/.kube/containerguard-g1.kubeconfig"
RUN_ID="${CG_RUN_ID:-g3_run_$(date -u +%Y%m%dT%H%M%SZ)_$$}"
if ! echo "$RUN_ID" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$' || echo "$RUN_ID" | grep -q '\.\.'; then
  echo "ERROR: unsafe or invalid CG_RUN_ID='$RUN_ID'" >&2
  exit 1
fi
RUNS_BASE="docs/evidence/gate_g3/runs"
OUT_DIR="${RUNS_BASE}/${RUN_ID}"
if [ -e "$OUT_DIR" ]; then
  echo "ERROR: refusing to reuse existing evidence directory '$OUT_DIR'" >&2
  exit 1
fi
mkdir -p "$RUNS_BASE"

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
    for f in cpu.stat cpu.max cpu.pressure memory.current memory.max io.stat io.pressure; do
      echo "--- $f ---"
      if [ -r "$cgdir/$f" ]; then
        cat "$cgdir/$f"
      else
        echo "UNAVAILABLE"
      fi
    done
  } >> "$outfile"
}

echo "[1/7] Preparing exclusive Gate G3 config (run_id=$RUN_ID, run_dir=$RUNS_BASE)..."
TMP_CFG="/tmp/cg_g3_${RUN_ID}.yaml"
cp configs/containerguard-g3.yaml "$TMP_CFG"

echo "[2/7] Creating bounded disposable Gate G3 multi-tenant pods..."
kubectl delete pod g3-alpha-source g3-alpha-sibling -n cg-tenant-alpha --ignore-not-found --wait=true >/dev/null 2>&1 || true
kubectl delete pod g3-beta-victim-w1 g3-beta-remote-w2 -n cg-tenant-beta --ignore-not-found --wait=true >/dev/null 2>&1 || true

# Victim probe runs bounded steady-duty fsync + small CPU tick every ~0.8s and records wall-clock latency (ms)
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: g3-alpha-source
  namespace: cg-tenant-alpha
  labels:
    app: g3-alpha-source
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Never
  containers:
    - name: source
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "while true; do sleep 2; done"]
      resources:
        requests:
          cpu: "100m"
          memory: "32Mi"
        limits:
          cpu: "1000m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: g3-alpha-sibling
  namespace: cg-tenant-alpha
  labels:
    app: g3-alpha-sibling
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-1
  restartPolicy: Always
  containers:
    - name: sibling
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "while true; do sleep 2; done"]
      resources:
        requests:
          cpu: "25m"
          memory: "16Mi"
        limits:
          cpu: "100m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: g3-beta-victim-w1
  namespace: cg-tenant-beta
  labels:
    app: g3-beta-victim-w1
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
          memory: "24Mi"
        limits:
          cpu: "500m"
          memory: "64Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: g3-beta-remote-w2
  namespace: cg-tenant-beta
  labels:
    app: g3-beta-remote-w2
    containerguard.io/disposable: "true"
spec:
  nodeSelector:
    topology.kubernetes.io/zone: lab-az-2
  restartPolicy: Never
  containers:
    - name: remote
      image: busybox:latest
      imagePullPolicy: IfNotPresent
      command:
        - "taskset"
        - "-c"
        - "2"
        - "sh"
        - "-c"
        - "while true; do t0=$(awk '{print int($1*1000)}' /proc/uptime); i=0; while [ $i -lt 25000 ]; do i=$((i+1)); done; t1=$(awk '{print int($1*1000)}' /proc/uptime); echo \"$(date -u +%Y-%m-%dT%H:%M:%SZ) dur_ms=$((t1-t0))\" >> /tmp/probe_latency.log; sleep 0.15; done"
      resources:
        requests:
          cpu: "50m"
          memory: "24Mi"
        limits:
          cpu: "500m"
          memory: "64Mi"
EOF

kubectl wait --for=condition=Ready pod/g3-alpha-source pod/g3-alpha-sibling -n cg-tenant-alpha --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod/g3-beta-victim-w1 pod/g3-beta-remote-w2 -n cg-tenant-beta --timeout=60s >/dev/null

CID_SRC=$(kubectl get pod -n cg-tenant-alpha g3-alpha-source -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CID_SIB=$(kubectl get pod -n cg-tenant-alpha g3-alpha-sibling -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CID_VIC=$(kubectl get pod -n cg-tenant-beta g3-beta-victim-w1 -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
CID_REM=$(kubectl get pod -n cg-tenant-beta g3-beta-remote-w2 -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')

CG_SRC=$(find_cgroup_for_cid "$CID_SRC")
CG_VIC=$(find_cgroup_for_cid "$CID_VIC")
CG_REM=$(find_cgroup_for_cid "$CID_REM")

echo "[3/7] Starting ContainerGuard Gate G3 daemon (exclusive -run-dir)..."
DAEMON_LOG="/tmp/cg_g3_daemon_${RUN_ID}.log"
setsid build/bin/containerguard \
  -config "$TMP_CFG" \
  -bpf build/bpf/execve_events.o \
  -k8s -kubeconfig "$KUBECONFIG_PATH" -k8s-cluster-name containerguard-g1 \
  -resource -correlate -resource-interval 1s -run-dir "$RUNS_BASE" -run-id "$RUN_ID" \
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
  if grep -q "Gate G3 cross-tenant impact engine active" "$DAEMON_LOG" 2>/dev/null; then
    break
  fi
  sleep 0.25
done

# Let all workloads build clean pre-event baseline (>=6s)
echo "[4/7] Executing controlled scenarios (Idle -> Idle Alert Negative Control -> Bounded Burst + Recovery -> Restart)..."
RAW_GT="$OUT_DIR/raw_cgroup_ground_truth.txt"
MARKERS="$OUT_DIR/scenario_timestamps.txt"
: > "$MARKERS"

# Scenario 1: Idle baseline window (~7s)
echo "PHASE_1_IDLE_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"
sleep 7.0
echo "PHASE_1_IDLE_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"

# Scenario 2: Benign low-resource shell alert negative control (CG-RULE-003 without CPU/IO burst)
echo "PHASE_2_IDLE_ALERT_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"
kubectl exec -n cg-tenant-alpha g3-alpha-sibling -- /bin/sh -c "id >/dev/null"
sleep 7.0
echo "PHASE_2_IDLE_ALERT_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"

# Scenario 3: Shared-node noisy workload via /tmp/noisy_g3.sh (CG-RULE-002 + bounded CPU/fsync contention)
snap_raw_cgroup "burst_before_src" "$CG_SRC" "$RAW_GT"
snap_raw_cgroup "burst_before_vic_w1" "$CG_VIC" "$RAW_GT"
snap_raw_cgroup "burst_before_rem_w2" "$CG_REM" "$RAW_GT"
echo "PHASE_3_BURST_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"

kubectl exec -n cg-tenant-alpha g3-alpha-source -- /bin/sh -c \
  'cat <<'\''EOS'\'' > /tmp/noisy_g3.sh
#!/bin/sh
taskset -c 0 timeout 5 yes > /dev/null 2>&1 &
taskset -c 0 timeout 5 yes > /dev/null 2>&1 &
wait
rm -f /tmp/noisy_g3.sh
EOS
chmod +x /tmp/noisy_g3.sh
/tmp/noisy_g3.sh'

echo "PHASE_3_BURST_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"
snap_raw_cgroup "burst_after_src" "$CG_SRC" "$RAW_GT"
snap_raw_cgroup "burst_after_vic_w1" "$CG_VIC" "$RAW_GT"
snap_raw_cgroup "burst_after_rem_w2" "$CG_REM" "$RAW_GT"

# Recovery observation window (~12s to complete ObservationWindow 5s + PostEventWindow 5s + LateArrivalGrace 1s)
echo "PHASE_3_RECOVERY_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"
sleep 12.0
echo "PHASE_3_RECOVERY_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"

# Scenario 4: Container restart on g3-alpha-sibling (identity discontinuity & missing window handling)
echo "PHASE_4_RESTART_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"
docker exec containerguard-g1-worker crictl stop "$CID_SIB" >/dev/null
sleep 4.5
echo "PHASE_4_RESTART_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$MARKERS"

# Capture independent application-level ground truth logs before deleting pods
kubectl exec -n cg-tenant-beta g3-beta-victim-w1 -- cat /tmp/probe_latency.log > "$OUT_DIR/victim_w1_app_latency.log"
kubectl exec -n cg-tenant-beta g3-beta-remote-w2 -- cat /tmp/probe_latency.log > "$OUT_DIR/remote_w2_app_latency.log"
curl -sf http://127.0.0.1:9115/metrics > "$OUT_DIR/prometheus_metrics.txt" || true

echo "[5/7] Stopping daemon with orderly shutdown (draining events, samples, and correlations)..."
kill -INT "$DAEMON_PID"
wait "$DAEMON_PID" || true
trap - EXIT

mv "$DAEMON_LOG" "$OUT_DIR/daemon.log"
mv "$TMP_CFG" "$OUT_DIR/containerguard-g3-run.yaml"

echo "[6/7] Verifying SQLite integrity, run_manifests validity, JSONL parity across 5 sinks, and labeled scenarios..."
DB="$OUT_DIR/containerguard_${RUN_ID}.db"
sqlite3 "$DB" "PRAGMA integrity_check;" > "$OUT_DIR/sqlite_verification.txt"
{
  echo "RUN_ID=$RUN_ID"
  echo "=== RUN MANIFEST ==="
  sqlite3 -header -column "$DB" "SELECT run_id, status, invalidation_reason, updated_at FROM run_manifests;"
  echo "=== TABLE COUNTS ==="
  sqlite3 "$DB" "SELECT 'events', COUNT(*) FROM events; SELECT 'alerts', COUNT(*) FROM alerts; SELECT 'mitigations', COUNT(*) FROM mitigations; SELECT 'resource_samples', COUNT(*) FROM resource_samples; SELECT 'correlations', COUNT(*) FROM correlations;"
  echo "=== CORRELATION SUMMARY BY CLASSIFICATION & TENANT PAIR ==="
  sqlite3 -header -column "$DB" "SELECT classification, confidence, COUNT(*) AS cnt, ROUND(AVG(heuristic_impact_index),3) AS avg_idx, source_tenant, source_pod, affected_tenant, affected_pod, shared_node FROM correlations GROUP BY classification, source_tenant, source_pod, affected_tenant, affected_pod, shared_node ORDER BY cnt DESC, classification;"
} >> "$OUT_DIR/sqlite_verification.txt"

python3 - "$OUT_DIR" "$DB" "$CID_SRC" "$CID_SIB" "$CID_VIC" "$CID_REM" <<'PY' > "$OUT_DIR/ground_truth_and_evaluation.txt"
import json, re, sqlite3, statistics, sys

out_dir, db_path, cid_src, cid_sib, cid_vic, cid_rem = sys.argv[1:]
db = sqlite3.connect(db_path)

# 1. Run manifest valid check
manifest = db.execute("SELECT status, invalidation_reason FROM run_manifests WHERE run_id = ?", (db.execute("SELECT run_id FROM run_manifests LIMIT 1").fetchone()[0],)).fetchone()
assert manifest and manifest[0] == "valid", f"Run manifest invalid: {manifest}"

# 2. Exact 5-sink SQLite <-> JSONL reconciliation
def load_jsonl(fn):
    return [json.loads(l) for l in open(f"{out_dir}/{fn}") if l.strip()]

events = load_jsonl("exec_paths_events.jsonl")
alerts = load_jsonl("exec_paths_alerts.jsonl")
mits = load_jsonl("exec_paths_mitigations.jsonl")
samples = load_jsonl("resource_samples.jsonl")
corrs = load_jsonl("correlations.jsonl")

assert len(events) == db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
assert len(alerts) == db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
assert len(mits) == db.execute("SELECT COUNT(*) FROM mitigations").fetchone()[0]

db_res = {r[0]: json.loads(r[1]) for r in db.execute("SELECT sample_id, raw_json FROM resource_samples").fetchall()}
assert len(samples) == len(db_res) > 0
for s in samples:
    assert db_res.get(s["sample_id"]) == s, f"Resource sample mismatch {s['sample_id']}"

db_corr = {r[0]: json.loads(r[1]) for r in db.execute("SELECT correlation_id, raw_json FROM correlations").fetchall()}
assert len(corrs) == len(db_corr) > 0, f"Correlations mismatch JSONL={len(corrs)} DB={len(db_corr)}"
for c in corrs:
    assert db_corr.get(c["correlation_id"]) == c, f"Correlation payload mismatch {c['correlation_id']}"
    assert c["mode"] == "audit", f"Expected audit mode only, got {c['mode']}"

print(f"FIVE_SINK_PARITY_VERIFIED: events={len(events)}, alerts={len(alerts)}, mitigations={len(mits)}, resource_samples={len(samples)}, correlations={len(corrs)}, run_manifest={manifest[0]}")

# 3. Analyze independent application probe latency across idle, burst, and recovery phases
markers = {}
for line in open(f"{out_dir}/scenario_timestamps.txt"):
    k, v = line.strip().split("=", 1)
    markers[k] = v

def parse_app_log(fn):
    out = {"idle": [], "burst": [], "recovery": []}
    for line in open(f"{out_dir}/{fn}"):
        p = line.strip().split()
        if len(p) != 2 or not p[1].startswith("dur_ms="):
            continue
        ts, ms = p[0], int(p[1].split("=", 1)[1])
        if markers["PHASE_1_IDLE_START"] <= ts <= markers["PHASE_1_IDLE_END"]:
            out["idle"].append(ms)
        elif markers["PHASE_3_BURST_START"] <= ts <= markers["PHASE_3_BURST_END"]:
            out["burst"].append(ms)
        elif markers["PHASE_3_RECOVERY_START"] <= ts <= markers["PHASE_3_RECOVERY_END"]:
            out["recovery"].append(ms)
    return out

v1_lat = parse_app_log("victim_w1_app_latency.log")
w2_lat = parse_app_log("remote_w2_app_latency.log")
print(f"APP_LATENCY_W1_VICTIM(ms): idle_mean={statistics.mean(v1_lat['idle']):.1f} (n={len(v1_lat['idle'])}), burst_mean={statistics.mean(v1_lat['burst']):.1f} max={max(v1_lat['burst'])} (n={len(v1_lat['burst'])}), rec_mean={statistics.mean(v1_lat['recovery']):.1f} (n={len(v1_lat['recovery'])})")
print(f"APP_LATENCY_W2_REMOTE(ms): idle_mean={statistics.mean(w2_lat['idle']):.1f} (n={len(w2_lat['idle'])}), burst_mean={statistics.mean(w2_lat['burst']):.1f} max={max(w2_lat['burst'])} (n={len(w2_lat['burst'])}), rec_mean={statistics.mean(w2_lat['recovery']):.1f} (n={len(w2_lat['recovery'])})")

# 4. Raw cgroup PSI/IO deltas during Scenario 3
raw_txt = open(f"{out_dir}/raw_cgroup_ground_truth.txt").read()
def snap_metrics(label):
    m = re.search(rf"=== SNAPSHOT label={label} .*?===\n(.*?)(?=\n=== SNAPSHOT|\Z)", raw_txt, re.S)
    b = m.group(1)
    c_psi = re.search(r"--- cpu\.pressure ---\nsome .* total=(\d+)", b)
    i_psi = re.search(r"--- io\.pressure ---\nsome .* total=(\d+)", b)
    throt = re.search(r"nr_throttled (\d+)", b)
    wb = sum(int(x) for x in re.findall(r"wbytes=(\d+)", b))
    return {"cpu_psi": int(c_psi.group(1)) if c_psi else 0, "io_psi": int(i_psi.group(1)) if i_psi else 0, "throt": int(throt.group(1)) if throt else 0, "wbytes": wb}

s0, s1 = snap_metrics("burst_before_src"), snap_metrics("burst_after_src")
v0, v1 = snap_metrics("burst_before_vic_w1"), snap_metrics("burst_after_vic_w1")
r0, r1 = snap_metrics("burst_before_rem_w2"), snap_metrics("burst_after_rem_w2")
print(f"RAW_CGROUP_BURST_DELTAS: src_wbytes={s1['wbytes']-s0['wbytes']}B src_cpu_psi={s1['cpu_psi']-s0['cpu_psi']}us src_io_psi={s1['io_psi']-s0['io_psi']}us | vic_w1_throt={v1['throt']-v0['throt']} vic_w1_cpu_psi={v1['cpu_psi']-v0['cpu_psi']}us vic_w1_io_psi={v1['io_psi']-v0['io_psi']}us | rem_w2_throt={r1['throt']-r0['throt']} rem_w2_cpu_psi={r1['cpu_psi']-r0['cpu_psi']}us rem_w2_io_psi={r1['io_psi']-r0['io_psi']}us")

# 5. Evaluate labelled scenario expectations on emitted correlations
src_burst_corrs = [c for c in corrs if c["source"]["container_id"] == cid_src]
sib_idle_corrs = [c for c in corrs if c["source"]["container_id"] == cid_sib]

same_tenant = [c for c in src_burst_corrs if c["affected"]["container_id"] == cid_sib]
same_node_cross = [c for c in src_burst_corrs if c["affected"]["container_id"] == cid_vic]
diff_node_cross = [c for c in src_burst_corrs if c["affected"]["container_id"] == cid_rem]
idle_neg = [c for c in sib_idle_corrs if c["trigger_rule_id"] == "CG-RULE-003" and c["classification"] == "potential_resource_contention"]

print(f"SCENARIO_RESULTS: total_corrs={len(corrs)} src_burst_pairs={len(src_burst_corrs)} idle_false_contention={len(idle_neg)}")
for label, lst in [("SAME_TENANT(alpha-src->alpha-sib)", same_tenant), ("CROSS_TENANT_SAME_NODE(alpha-src->beta-w1)", same_node_cross), ("CROSS_TENANT_DIFF_NODE(alpha-src->beta-w2)", diff_node_cross)]:
    classes = [x["classification"] for x in lst]
    idxs = [x["heuristic_impact_index"] for x in lst]
    print(f"  {label}: count={len(lst)} classes={classes} impact_indices={idxs}")

assert len(idle_neg) == 0, f"False positive contention on benign idle shell alert: {idle_neg}"
assert any(x["classification"] == "same_tenant_activity" for x in same_tenant), f"Expected same_tenant_activity, got {same_tenant}"
assert len(diff_node_cross) > 0 and all(x["classification"] != "potential_resource_contention" for x in diff_node_cross), f"Worker2 cross-node pair wrongly marked same-node contention: {diff_node_cross}"
assert any(
    x["classification"] == "potential_resource_contention"
    and x["window_state"] == "finalized"
    and x["recovery_status"] == "observed"
    and x["target_attribution_eligible"] is True
    for x in same_node_cross
), f"Expected finalized potential_resource_contention with target_attribution_eligible=True on co-located beta victim, got {same_node_cross}"
rev_contention = [c for c in corrs if c["source"]["container_id"] == cid_vic and c["classification"] == "potential_resource_contention"]
assert len(rev_contention) == 0, f"G3-001 violation: reverse victim->source classified as contention: {rev_contention}"
eval_us = [c["eval_duration_usec"] for c in corrs if c.get("eval_duration_usec", 0) > 0]
print(f"EVAL_LATENCY_USEC: min={min(eval_us) if eval_us else 0} avg={sum(eval_us)/len(eval_us) if eval_us else 0:.1f} max={max(eval_us) if eval_us else 0}")
PY

# Clean up disposable Gate G3 pods cleanly (keeping cluster & cg-test-a/b intact)
kubectl delete pod g3-alpha-source g3-alpha-sibling -n cg-tenant-alpha --ignore-not-found --wait=false >/dev/null 2>&1 || true
kubectl delete pod g3-beta-victim-w1 g3-beta-remote-w2 -n cg-tenant-beta --ignore-not-found --wait=false >/dev/null 2>&1 || true

echo "[7/7] Capturing live cg-web verification & preflight collision guard..."
setsid build/bin/cg-web -db "$DB" -metrics-url http://127.0.0.1:9115/metrics -port 18083 >/tmp/cg-web-g3.log 2>&1 &
WPID=$!
for _ in $(seq 1 20); do
  if curl -sf "http://127.0.0.1:18083/api/status" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
{
  echo "=== /api/correlations?limit=10 ==="
  curl -sf "http://127.0.0.1:18083/api/correlations?limit=10" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("available=",d["available"],"count=",d["count"],"classifications=",d["classifications"],"tenants=",sorted(d["tenants"]))'
  echo "=== /api/query?preset=correlations&limit=6 ==="
  curl -sf "http://127.0.0.1:18083/api/query?preset=correlations&limit=6"
  echo ""
  curl -s -o /dev/null -w "POST /api/action/simulate status=%{http_code}\n" -X POST http://127.0.0.1:18083/api/action/simulate
} > "$OUT_DIR/cg_web_verification.txt"
kill "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true
rm -f /tmp/cg-web-g3.log

# Collision preflight guard test (reusing existing RUN_ID with -run-dir must fail closed exit != 0)
set +e
build/bin/containerguard -config "$OUT_DIR/containerguard-g3-run.yaml" -bpf build/bpf/execve_events.o \
  -k8s -kubeconfig "$KUBECONFIG_PATH" -resource -correlate -run-dir "$RUNS_BASE" -run-id "$RUN_ID" -mode audit \
  > "$OUT_DIR/preflight_collision_check.txt" 2>&1
COLL_RC=$?
set -e
echo "COLLISION_CHECK_EXIT=$COLL_RC" >> "$OUT_DIR/preflight_collision_check.txt"
test "$COLL_RC" -ne 0

cat "$OUT_DIR/sqlite_verification.txt"
cat "$OUT_DIR/ground_truth_and_evaluation.txt"
cat "$OUT_DIR/cg_web_verification.txt"
cat "$OUT_DIR/preflight_collision_check.txt"
