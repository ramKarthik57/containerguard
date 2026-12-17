#!/usr/bin/env bash
set -euo pipefail

# ContainerGuard First Review Demonstration Launcher
# Enforces audit-only + dry-run mode and operates only on approved disposable workloads.

if [[ $# -gt 1 ]]; then
  echo "ERROR: Expected at most 1 argument ('live' or 'offline')." >&2
  exit 2
fi

MODE="${1:-live}"
if [[ "$MODE" != "live" && "$MODE" != "offline" ]]; then
  echo "ERROR: Invalid mode '$MODE'. Allowed modes: 'live' or 'offline'." >&2
  exit 2
fi

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
KUBECONFIG_PATH="${KUBECONFIG:-/home/ram/.kube/containerguard-g1.kubeconfig}"
PORT="${CG_WEB_PORT:-8080}"

check_port_free() {
  if ss -ltn 2>/dev/null | grep -qE "[:.]${PORT}[[:space:]]"; then
    echo "ERROR: Port $PORT is already in use. Stop the existing process or set CG_WEB_PORT." >&2
    exit 1
  fi
}

if [[ "$MODE" == "offline" ]]; then
  DB_PATH="$REPO_ROOT/docs/evidence/gate_g4/runs/g4_run_20261217T_e2e_dryrun/containerguard_g4_run_20261217T_e2e_dryrun.db"
  if [[ ! -f "$DB_PATH" ]]; then
    echo "ERROR: Historical Gate G4 database not found at $DB_PATH" >&2
    exit 1
  fi
  check_port_free
  echo "[offline] Starting read-only cg-web on http://127.0.0.1:$PORT (Gate G4 historical DB)"
  exec "$REPO_ROOT/build/bin/cg-web" \
    -db "$DB_PATH" \
    -bind 127.0.0.1 \
    -port "$PORT" \
    -config "$REPO_ROOT/configs/containerguard-g3.yaml" \
    -root "$REPO_ROOT"
fi

# Live mode prerequisite checks
for bin in "$REPO_ROOT/build/bin/containerguard" "$REPO_ROOT/build/bin/cg-web" "$REPO_ROOT/build/bpf/execve_events.o"; do
  if [[ ! -e "$bin" ]]; then
    echo "ERROR: Missing build artifact $bin. Run ./scripts/build.sh first." >&2
    exit 1
  fi
done

if [[ ! -f "$KUBECONFIG_PATH" ]]; then
  echo "ERROR: Kubeconfig not found at $KUBECONFIG_PATH" >&2
  exit 1
fi

check_port_free
export KUBECONFIG="$KUBECONFIG_PATH"

CTX="$(kubectl config current-context 2>/dev/null || true)"
if [[ "$CTX" != *"containerguard-g1"* ]]; then
  echo "ERROR: Expected kubeconfig context for 'containerguard-g1', got '$CTX'." >&2
  exit 1
fi

for node in containerguard-g1-control-plane containerguard-g1-worker containerguard-g1-worker2; do
  READY="$(kubectl get node "$node" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)"
  if [[ "$READY" != "True" ]]; then
    echo "ERROR: Expected node '$node' is not Ready (status='$READY')." >&2
    exit 1
  fi
done

CG_RUN_ID="demo_$(date +%Y%m%dT%H%M%S)"
DEMO_OUT="$REPO_ROOT/build/demo_runs/$CG_RUN_ID"
if [[ -e "$DEMO_OUT" ]]; then
  echo "ERROR: Run directory $DEMO_OUT already exists." >&2
  exit 1
fi
mkdir -p "$DEMO_OUT"
sed "s|docs/evidence/containerguard_evidence.db|$DEMO_OUT/containerguard.db|g" \
  "$REPO_ROOT/configs/containerguard-g3.yaml" > "$DEMO_OUT/containerguard.yaml"

CREATED_RESOURCES=()
DAEMON_PID=""
WEB_PID=""

cleanup() {
  echo "[cleanup] Stopping daemon/web and flushing evidence..."
  if [[ -n "$DAEMON_PID" ]]; then
    sudo kill -INT "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  if [[ -n "$WEB_PID" ]]; then
    kill "$WEB_PID" 2>/dev/null || true
    wait "$WEB_PID" 2>/dev/null || true
  fi
  if [[ ${#CREATED_RESOURCES[@]} -gt 0 ]]; then
    echo "[cleanup] Removing only resources created by this run..."
    for res in "${CREATED_RESOURCES[@]}"; do
      kubectl delete "$res" --ignore-not-found >/dev/null 2>&1 || true
    done
  fi
  echo "[cleanup] Complete. RUN_ID=$CG_RUN_ID EVIDENCE_DIR=$DEMO_OUT"
}
trap cleanup EXIT

# Refuse to overwrite existing disposable namespaces
for ns in cg-tenant-alpha cg-tenant-beta cg-unmapped-lab; do
  if kubectl get namespace "$ns" >/dev/null 2>&1; then
    echo "ERROR: Namespace '$ns' already exists. Refusing to overwrite or delete existing resources." >&2
    exit 1
  fi
done

while IFS= read -r line; do
  CREATED_RESOURCES+=("$line")
done < <(kubectl apply -f "$REPO_ROOT/deployments/k8s/demo-tenants.yaml" -o name)

kubectl wait --for=condition=Ready pod/alpha-worker1-a -n cg-tenant-alpha --timeout=60s
kubectl wait --for=condition=Ready pod/beta-worker2-a -n cg-tenant-beta --timeout=60s

echo "[live] RUN_ID=$CG_RUN_ID EVIDENCE_DIR=$DEMO_OUT"
echo "[live] Starting ContainerGuard (audit-only + dry-run)..."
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

sleep 3
if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
  echo "ERROR: ContainerGuard daemon failed to stay running. See $DEMO_OUT/daemon.log" >&2
  exit 1
fi

sleep 3
kubectl exec -n cg-tenant-alpha alpha-worker1-a -- sh -c "id; i=0; while [ \$i -lt 500000 ]; do i=\$((i+1)); done" >/dev/null 2>&1 || true

echo "[live] Starting read-only cg-web on http://127.0.0.1:$PORT (Press Ctrl+C to stop)"
"$REPO_ROOT/build/bin/cg-web" \
  -db "$DEMO_OUT/containerguard.db" \
  -bind 127.0.0.1 \
  -port "$PORT" \
  -config "$DEMO_OUT/containerguard.yaml" \
  -root "$REPO_ROOT" &
WEB_PID=$!

sleep 2
if ! kill -0 "$WEB_PID" 2>/dev/null; then
  echo "ERROR: cg-web failed to start on port $PORT." >&2
  exit 1
fi

wait "$WEB_PID"
