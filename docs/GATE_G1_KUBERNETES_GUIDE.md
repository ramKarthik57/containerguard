# ContainerGuard Gate G1 — Local Kubernetes Integration & Container Attribution Architecture

## 1. Scope & Safety Posture
Gate G1 extends ContainerGuard from standalone Docker monitoring to **audit-only Kubernetes / containerd attribution** across a local multi-node cluster (`containerguard-g1`), while preserving:
- Frozen Phase I milestone `b8f70f5` (`milestone-50-percent-verified`) and all historical Phase H/H.2/I/G0 evidence.
- Existing baseline containers (`cg-test-a`, `cg-test-b-event-test`) and external research cluster (`temporalguard-lab`).
- Strict audit-only mode (`activeContainmentEnabled = false`, audit lock across `SIGHUP` reloads) and loopback-only Prometheus (`127.0.0.1:9115`) / web console (`127.0.0.1:8080`).

---

## 2. Shared-Kernel `kind` Architecture & Duplicate Collection Analysis

### 2.1 Laboratory Topology
The local Kubernetes testbed (`containerguard-g1`, defined in [kind-config.yaml](file:///home/ram/ebpf-smoke-test/deployments/kind/kind-config.yaml)) consists of:
- `containerguard-g1-control-plane` (control-plane + canary zone)
- `containerguard-g1-worker` (`topology.kubernetes.io/zone=lab-az-1`)
- `containerguard-g1-worker2` (`topology.kubernetes.io/zone=lab-az-2`)

All three logical Kubernetes nodes run as Docker containers inside the **same WSL2 Linux host kernel** (verified via identical `/proc/sys/kernel/random/boot_id`). Because Linux kernel tracepoints (`sys_enter_execve`, `sys_enter_execveat`, `sched_process_exec`, `sys_exit_execve`, `sys_exit_execveat`) execute globally inside that single kernel:

1. **Nested cgroup v2 paths on WSL2 host:**
   ```
   /sys/fs/cgroup/system.slice/docker-<nodeDockerID>.scope/kubelet.slice/kubelet-kubepods.slice/.../kubelet-kubepods-<qos>-pod<pod_uid>.slice/cri-containerd-<64hexContainerID>.scope
   ```
   Inside each `kind` node's cgroup namespace, the same leaf appears relative to `/kubelet.slice/.../cri-containerd-<64hexContainerID>.scope` with the **identical kernel cgroup v2 inode** (`stat.Ino == bpf_get_current_cgroup_id()`).
2. **Why naive multi-node DaemonSet tracing duplicates telemetry in `kind`:**
   Deploying *N* independent `DaemonSet` pods across *N* `kind` node containers on one shared kernel attaches *N* eBPF programs to the same tracepoints. Without node-level cgroup scoping or single-kernel collection, every `execve()` syscall triggers all *N* probes, emitting *N* copies (with foreign-node cgroups appearing `UNRESOLVED` on peer nodes).
3. **Supported Execution Modes:**
   - **Production Multi-Host `DaemonSet` Mode** ([containerguard-daemonset.yaml](file:///home/ram/ebpf-smoke-test/deployments/k8s/containerguard-daemonset.yaml)): Each physical host/VM runs its own Linux kernel (distinct `bootID`). Each DaemonSet pod watches `spec.nodeName=$(NODE_NAME)` with least-privilege RBAC (`get/list/watch` on `nodes`, `namespaces`, `pods`) and read-only `/sys/fs/cgroup`, `/sys/kernel/tracing`, `/sys/kernel/btf` mounts (no `privileged: true`, no `hostPID`, no `hostNetwork`).
   - **Node-Cgroup-Scoped Guard (`-k8s-node-cgroup-scope`)**: When multiple nodes report identical `bootID`, `K8sResolver.DetectSharedKernelNodes()` flags the shared-kernel condition and node-cgroup scoping filters out foreign-node events via `FILTERED_FOREIGN_NODE` so each pod container is attributed at most once by its owning node's DaemonSet pod.
   - **Single-Kernel Host Unified Collector (`HybridResolver`):** On single-kernel WSL2 laboratories running both `kind` clusters and standalone Docker containers (`cg-test-a`, `cg-test-b-event-test`), a single host eBPF attachment resolves Docker Engine containers + all `containerguard-g1` nodes simultaneously via host `/sys/fs/cgroup` + K8s API (`-k8s -kubeconfig ...`), eliminates multi-attachment overhead (`0` duplicates), excludes external `kind` clusters (`temporalguard-lab`), and preserves exact single-kernel `Hooks = Submissions + Drops` accounting.

---

## 3. Kubernetes Identity & Explicit Tenant Mapping

Every resolved workload event carries:
- `runtime` (`containerd`, `docker`, `cri-o`, or `host`)
- `node_name`, `namespace`, `pod_name`, `pod_uid`, `container_name`, `container_id` (immutable 64-hex runtime ID)
- `cgroup_id`, `cgroup_path`
- `tenant`, `tenant_source`
- `attribution_state`, `attribution_confidence`, `attribution_note`

### Fail-Closed Tenant & Identity Rules (`internal/k8s`)
1. **No implicit namespace = tenant assumption:** [tenant.go](file:///home/ram/ebpf-smoke-test/internal/k8s/tenant.go) resolves tenants strictly in priority order:
   1. Explicit Pod label (`containerguard.io/tenant`, `tenant.containerguard.io/name`) -> `confidence: exact`
   2. Explicit Namespace label (`containerguard.io/tenant`, `tenant.containerguard.io/name`) -> `confidence: high`
   3. Explicit `tenant_namespace_map` in YAML config -> `confidence: high`
   4. Otherwise -> `tenant: UNMAPPED`, `tenant_source: unmapped`, with explicit explanatory note.
2. **Never guess unavailable K8s metadata:** Even when a cgroup path contains `pod<uid>` or `cri-containerd-<id>`, if the Kubernetes API has not confirmed that Pod (or the API server is unreachable), identity stays `UNRESOLVED` (or `PENDING` within `pending_ttl`) with empty `namespace`, `pod_name`, and `tenant` — never fabricated.
3. **Pod Recreation & Container Restart Invalidation:** If a Pod is recreated with the same `namespace/name` but a new `PodUID`, or a container restarts with a new `containerID` and cgroup inode, old cgroups transition cleanly to `STALE_MAPPING` tombstones (`is_stale=true`) and cannot be conflated with the replacement workload.
4. **Host & Node Infrastructure Exclusion:** Host system slices (`/init.scope`, `/user.slice`, `/system.slice/*.service`, self collector cgroup) and kind node infrastructure (`kubelet`, `containerd`, systemd inside `docker-<nodeID>.scope`) resolve to `HOST_CONFIRMED` and are ignored by `container_only: true` rules.

---

## 4. Reproducible Setup, Execution & Cleanup

### 4.1 Prerequisites (WSL2 Multi-Cluster `kind`)
When co-hosting `containerguard-g1` alongside another 3-node `kind` cluster (`temporalguard-lab`), tune host inotify limits:
```bash
sudo sysctl -w fs.inotify.max_user_instances=1024 fs.inotify.max_user_watches=1048576
```

### 4.2 Create Disposable Multi-Node Cluster & Deploy Manifests
```bash
kind create cluster --name containerguard-g1 \
  --config deployments/kind/kind-config.yaml \
  --kubeconfig ~/.kube/containerguard-g1.kubeconfig --wait 120s

# Import local busybox image and deploy ContainerGuard RBAC/ConfigMap/DaemonSet + Tenant Pods:
export KUBECONFIG=~/.kube/containerguard-g1.kubeconfig
kubectl apply -f deployments/k8s/containerguard-rbac.yaml
kubectl apply -f deployments/k8s/containerguard-configmap.yaml
kubectl apply -f deployments/k8s/containerguard-daemonset.yaml
kubectl apply -f deployments/k8s/demo-tenants.yaml
```

### 4.3 Build & Run Unified Audit-Only Collector (Host + `containerguard-g1`)
```bash
./scripts/build.sh
go build -o build/bin/cg-web ./cmd/cg-web
sudo ./build/bin/containerguard \
  -config configs/containerguard-g1.yaml \
  -bpf bpf/execve_events.o \
  -k8s -kubeconfig ~/.kube/containerguard-g1.kubeconfig \
  -k8s-cluster-name containerguard-g1 \
  -mode audit
```

### 4.4 Cleanup Disposable Laboratory
```bash
kind delete cluster --name containerguard-g1 --kubeconfig ~/.kube/containerguard-g1.kubeconfig
rm -f ~/.kube/containerguard-g1.kubeconfig
```
