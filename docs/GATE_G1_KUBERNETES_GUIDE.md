# ContainerGuard Gate G1 — Local Kubernetes Integration & Container Attribution Architecture

## 1. Scope & Safety Posture
Gate G1 extends ContainerGuard from standalone Docker monitoring to **audit-only Kubernetes / containerd attribution** across a local multi-node cluster (`containerguard-g1`), while preserving:
- Frozen Phase I milestone `b8f70f5` (`milestone-50-percent-verified`), Gate G0 baseline `48b76c9`, initial Gate G1 commit `432f6e3`, and all historical Phase H/H.2/I/G0/G1 evidence.
- Existing baseline containers (`cg-test-a`, `cg-test-b-event-test`) and external research cluster (`temporalguard-lab`).
- Strict audit-only mode (`activeContainmentEnabled = false`, audit lock across `SIGHUP` reloads) and loopback-only Prometheus (`127.0.0.1:9115`) / web console (`127.0.0.1:8080`).

---

## 2. Shared-Kernel `kind` Architecture & Preferred Mode Selection

### 2.1 Laboratory Topology
The local Kubernetes testbed (`containerguard-g1`, [kind-config.yaml](file:///home/ram/ebpf-smoke-test/deployments/kind/kind-config.yaml)) consists of:
- `containerguard-g1-control-plane` (control-plane + canary zone)
- `containerguard-g1-worker` (`topology.kubernetes.io/zone=lab-az-1`)
- `containerguard-g1-worker2` (`topology.kubernetes.io/zone=lab-az-2`)

All three logical nodes are Docker containers running on the **single WSL2 Linux host kernel** (`boot_id` identical).

### 2.2 Canonical vs. Descendant Cgroups (`G1-002`)
On host-nested `kind`, a container cgroup appears as:
```
/sys/fs/cgroup/system.slice/docker-<nodeDockerID>.scope/kubelet.slice/kubelet-kubepods.slice/.../kubelet-kubepods-<qos>-pod<pod_uid>.slice/cri-containerd-<64hexContainerID>.scope
```
If a workload spawns descendant sub-cgroups beneath `cri-containerd-<cid>.scope/...`, `ScanCgroupTree` ([cgroup_discovery.go](file:///home/ram/ebpf-smoke-test/internal/k8s/cgroup_discovery.go)) strictly preserves only canonical runtime container roots (`IsCanonicalContainerRoot=true`) in `ByContainerID` and tracks children separately in `DescendantsByContainerID`. Syscalls in descendant sub-cgroups still attribute to the owning Pod/Tenant while exposing only the canonical `CgroupID`/`CgroupPath` via `CanonicalContainers()`, preventing double-counting in Gate G2/G3 resource telemetry.

### 2.3 Preferred Collector Mode & Shared-Kernel DaemonSet Limitation
- **Preferred Mode for WSL2 Gate G2/G3 Experiments — Unified Single-Kernel Host Collector (`HybridResolver`):** Attaches one eBPF instance to the shared kernel, monitors both `containerguard-g1` pods and standalone Docker containers (`cg-test-a`), excludes `temporalguard-lab` via `ExcludedKindNodeIDs`, eliminates multi-attachment overhead, and keeps exact single-kernel `Hooks = Submissions + Drops` accounting.
- **DaemonSet Mode Limitation on `kind`:** Because `kind` nodes share one kernel, deploying *N* DaemonSet pods across *N* nodes attaches *N* probes to the same tracepoints. Enabling `-k8s-node-cgroup-scope` prevents duplicate event emission (`FILTERED_FOREIGN_NODE` for peer-node events), though kernel tracepoint overhead still scales by *N* on a shared `kind` kernel unlike physical multi-host/VM clusters where each node has an independent kernel.

---

## 3. Trusted Tenant Mapping & Bounded Metadata Freshness

1. **Administrator-Controlled Tenant Hierarchy (`G1-004`, [tenant.go](file:///home/ram/ebpf-smoke-test/internal/k8s/tenant.go)):**
   1. Explicit administrator YAML `tenant_namespace_map` (`confidence: exact`)
   2. Cluster-admin `Namespace` labels (`containerguard.io/tenant`, `tenant.containerguard.io/name`, `confidence: high`)
   3. Workload `Pod` labels are **untrusted advisory labels**: conflicting pod labels never override administrator mappings (override is rejected with `confidence: conflicted` and full provenance in `tenant_source`). Standalone pod labels without admin namespace authority stay `UNMAPPED` unless `allow_pod_label_fallback: true` is explicitly configured. Conflicting admin signals fail closed as `CONFLICT`. Never assumes namespace name == tenant.
2. **Bounded Freshness & Monotonic Sync (`G1-001`, [resolver.go](file:///home/ram/ebpf-smoke-test/internal/k8s/resolver.go)):**
   - Cached mappings remain `RESOLVED` only while `lastSyncOK == true` and `age <= metadata_ttl` (default `15s`). During Kubernetes API outages or TTL expiry, cached workloads downgrade to `STALE_MAPPING` (`is_stale=true`, `k8s_api_cache_expired`), newly discovered pods fail closed as `UNRESOLVED` with empty K8s/tenant fields, and recovery automatically restores `RESOLVED`. Monotonic sync generation numbers prevent slower concurrent syncs from overwriting newer metadata.

---

## 4. Reproducible Build, Installation, Execution & Safe Cleanup

### 4.1 Record Original Inotify Limits Before Multi-Cluster Tuning
On this WSL2 host, default `fs.inotify` values were `max_user_instances=128` and `max_user_watches=524288`. Record existing limits before increasing them for co-hosted multi-node `kind` clusters:
```bash
sysctl -n fs.inotify.max_user_instances > /tmp/inotify_instances.orig
sysctl -n fs.inotify.max_user_watches > /tmp/inotify_watches.orig
sudo sysctl -w fs.inotify.max_user_instances=1024 fs.inotify.max_user_watches=1048576
```

### 4.2 Build Collector, Static Agent Binary, and Web UI from Source
```bash
./scripts/build.sh
CGO_ENABLED=0 go build -o build/bin/containerguard-static ./cmd/containerguard
go build -o build/bin/cg-web ./cmd/cg-web
```

### 4.3 Create Disposable `kind` Cluster & Import Images (`busybox:latest` & Agent)
```bash
kind create cluster --name containerguard-g1 \
  --image kindest/node@sha256:f226345927d7e348497136874b6d207e0b32cc52154ad8323129352923a3142f \
  --config deployments/kind/kind-config.yaml \
  --kubeconfig ~/.kube/containerguard-g1.kubeconfig --wait 120s
chown "$USER:$USER" ~/.kube/containerguard-g1.kubeconfig && chmod 600 ~/.kube/containerguard-g1.kubeconfig

# Build agent image (busybox + static containerguard + CO-RE ELF + default YAML)
sudo docker build -f deployments/Dockerfile.agent -t containerguard-agent:gate-g1 .

# Load single-arch amd64 archives into all kind containerd nodes (avoids Docker 29 multi-arch digest errors)
sudo bash -c '
  docker save --platform linux/amd64 busybox:latest > /tmp/busybox-amd64.tar
  docker save --platform linux/amd64 containerguard-agent:gate-g1 > /tmp/cg-agent.tar
  for n in containerguard-g1-control-plane containerguard-g1-worker containerguard-g1-worker2; do
    docker exec -i "$n" ctr --namespace=k8s.io images import --platform linux/amd64 - < /tmp/busybox-amd64.tar
    docker exec -i "$n" ctr --namespace=k8s.io images import --platform linux/amd64 - < /tmp/cg-agent.tar
  done
  rm -f /tmp/busybox-amd64.tar /tmp/cg-agent.tar
'
```

### 4.4 Deploy Workloads & Run Audit-Only Validation
```bash
export KUBECONFIG=~/.kube/containerguard-g1.kubeconfig
kubectl apply -f deployments/k8s/containerguard-rbac.yaml
kubectl apply -f deployments/k8s/containerguard-configmap.yaml
kubectl apply -f deployments/k8s/demo-tenants.yaml

# Option A (Preferred on WSL2): non-destructive unique-run unified host collector benchmark
sudo ./scripts/gate_g1_live_smoke.sh

# Option B: deploy DaemonSet inside kind nodes (shared-kernel node-cgroup scoped)
kubectl apply -f deployments/k8s/containerguard-daemonset.yaml
kubectl rollout status daemonset/containerguard-agent -n containerguard-system
```

### 4.5 Safe Cleanup & Inotify Restoration
```bash
kind delete cluster --name containerguard-g1 --kubeconfig ~/.kube/containerguard-g1.kubeconfig
rm -f ~/.kube/containerguard-g1.kubeconfig

# Only lower fs.inotify.max_user_instances back to the recorded original (128) if NO other
# multi-node kind cluster (such as temporalguard-lab) is actively running!
# Otherwise leave fs.inotify.max_user_instances >= 512..1024 to avoid disrupting temporalguard-lab.
```
