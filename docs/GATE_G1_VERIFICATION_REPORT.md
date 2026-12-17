# ContainerGuard Gate G1 Verification Report
**Phase / Gate:** Gate G1 — Local Kubernetes Integration & Container Attribution  
**Branch:** `first-review`  
**Base Commit (Gate G0 Frozen Baseline):** `48b76c95d2139bc4b858591849be47d1e6b2ac73`  
**Frozen Phase I Milestone Preserved:** `milestone-50-percent-verified` -> `b8f70f5f614a8927278ea031ff9c338791c40f01`  
**Remote `master` Preserved:** `e3834f619472e8cde84e4606bde3e292cd7ec0e9`  
**Scope Posture:** Audit-only (`mode: audit`, active containment stage-disabled, loopback-only web console and Prometheus endpoint)

---

## 1. Environment & Compatibility Assessment

Recorded on the live WSL2 host ([environment.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/environment.txt)):
- **Kernel:** `Linux LAPTOP-6M028ULJ 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC x86_64` (BTF `/sys/kernel/btf/vmlinux` available; unified `cgroup2fs` on `/sys/fs/cgroup`)
- **CPU / RAM:** `16` logical CPUs, `7639 MiB` total RAM (`2048 MiB` swap)
- **Toolchain & Runtimes:** `go1.26.8 linux/amd64`, Docker Engine `29.9.3` (`overlayfs`, `systemd` cgroup v2 driver), `kind v0.27.0`, `kubectl v1.32.2`, `containerd://2.0.2` inside `kindest/node` nodes
- **Isolated `kind` Cluster (`containerguard-g1`):** `1` control-plane (`containerguard-g1-control-plane`) + `2` worker nodes (`containerguard-g1-worker` in `lab-az-1`, `containerguard-g1-worker2` in `lab-az-2`) using isolated kubeconfig `/home/ram/.kube/containerguard-g1.kubeconfig`
- **Multi-Cluster Sysctl Requirement:** Running two 3-node `kind` clusters simultaneously on the shared host UID required tuning `fs.inotify.max_user_instances=1024` and `fs.inotify.max_user_watches=1048576` from the default `128`.
- **Non-Interference Verified:** Existing `temporalguard-lab` (`control-plane`, `worker`, `worker2`) and baseline Docker containers (`cg-test-a`, `cg-test-b-event-test`) remained `Up` and untouched throughout Gate G1 testing.

---

## 2. Shared-Kernel Architecture & Duplicate Prevention

All three `containerguard-g1` nodes report identical kernel `bootID` (`f0391710-d66f-4bc1-994c-fa1035e5fa3f` / host `boot_id=f0391710-d66f-4bc1-994c-fa1035e5f...` — see [environment.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/environment.txt)):

1. **Nested Cgroup v2 Discovery ([cgroup_discovery.go](file:///home/ram/ebpf-smoke-test/internal/k8s/cgroup_discovery.go)):**  
   ContainerGuard parses both host-nested `kind` paths (`/system.slice/docker-<nodeID>.scope/kubelet.slice/.../cri-containerd-<64hex>.scope`) and node-local systemd/cgroupfs paths (`/kubelet.slice/.../cri-containerd-<64hex>.scope`), matching kernel `bpf_get_current_cgroup_id()` via `stat.Ino`.
2. **Duplicate Collection Prevention ([resolver.go](file:///home/ram/ebpf-smoke-test/internal/k8s/resolver.go)):**  
   - *Live 3-Node DaemonSet Verification:* Deployed [containerguard-daemonset.yaml](file:///home/ram/ebpf-smoke-test/deployments/k8s/containerguard-daemonset.yaml) with least-privilege RBAC ([containerguard-rbac.yaml](file:///home/ram/ebpf-smoke-test/deployments/k8s/containerguard-rbac.yaml)), `privileged: false`, `hostPID: false`, `hostNetwork: false`, `readOnlyRootFilesystem: true`, and capabilities `[BPF, PERFMON, DAC_READ_SEARCH, SYS_RESOURCE]`. With `-k8s-node-cgroup-scope`, each node's pod detected shared `bootID`s and attributed only its own node's pods while filtering peer-node events into `attribution_filtered_foreign_node`:
     - `containerguard-g1-worker`: `24` hook calls -> `24` received (`0` drops/loss), `5` resolved (`alpha-worker1-a` / `CG-RULE-003`), `19` filtered foreign-node.
     - `containerguard-g1-control-plane`: `30` -> `30` (`0` drops/loss), `3` resolved (`cp-canary` / `CG-RULE-003`, `CG-RULE-001`), `27` filtered foreign-node.
     - `containerguard-g1-worker2`: `24` -> `24` (`0` drops/loss), `7` resolved (`beta-worker2-a` / `CG-RULE-003`, `CG-RULE-002`), `17` filtered foreign-node.
   - *Single-Kernel Host Unified Collector ([hybrid_resolver.go](file:///home/ram/ebpf-smoke-test/internal/k8s/hybrid_resolver.go)):* For simultaneous Docker (`cg-test-a`) + 3-node `containerguard-g1` monitoring on one kernel, `HybridResolver` attaches eBPF once, isolates `temporalguard-lab` via `ExcludedKindNodeIDs`, and maintains unified single-kernel `Hooks = Submissions + Drops` accounting with `0` duplicate tracepoints.

---

## 3. Identity, Explicit Tenant Mapping & Fail-Closed Guarantees

- **Explicit Tenant Policy ([tenant.go](file:///home/ram/ebpf-smoke-test/internal/k8s/tenant.go)):** Resolves Pod label -> Namespace label -> explicit YAML `tenant_namespace_map`, else sets `tenant = "UNMAPPED"` (`tenant_source = "unmapped"`). Never assumes namespace names equal tenant names.
- **No Guessing on Missing Metadata:** If Kubernetes API is unreachable or does not contain a matching `containerID` under `ContainerStatuses`/`InitContainerStatuses`/`EphemeralContainerStatuses`, cgroups remain `UNRESOLVED` (or `PENDING` within `pending_ttl`) with empty `namespace`, `pod_name`, and `tenant`.
- **Stale Identity Invalidation:** Pod recreation (same `namespace/pod_name`, new `PodUID`) and container restarts (new `containerID`) immediately move superseded cgroup inodes into `STALE_MAPPING` tombstones.
- **Host & Node Infrastructure Exclusion:** Host slices (`/init.scope`, `/user.slice/...`, `/system.slice/*.service`) and node runtime daemons (`kubelet`, `containerd`, systemd inside `docker-<nodeID>.scope`) resolve to `HOST_CONFIRMED` and are ignored by `container_only: true` rules.

---

## 4. Regression Testing Results

All 16 testable packages passed cleanly (`0` failures, `0` data races):
- `test -z "$(gofmt -l internal/ cmd/)"` -> Exit `0` (`GOFMT=CLEAN`, [gofmt_check.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/logs/gofmt_check.log))
- `go vet ./...` -> Exit `0` ([go_vet.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/logs/go_vet.log))
- `go test -v -race -count=1 ./...` -> Exit `0` ([go_test_race.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/logs/go_test_race.log))
  - Includes new Gate G1 tests in [tenant_and_cgroup_test.go](file:///home/ram/ebpf-smoke-test/internal/k8s/tenant_and_cgroup_test.go) (`TestTenantMapperExplicitPriorityAndNoNamespaceAssumption`, `TestParseCgroupPathVariants`, `TestScanCgroupTreeRealInodes`), [resolver_test.go](file:///home/ram/ebpf-smoke-test/internal/k8s/resolver_test.go) (`TestK8sMultiWorkerMultiTenantLifecycleAndNoGuessing`, `TestDaemonSetNodeCgroupScopePreventsDuplicates`, `TestHybridResolverPreservesDockerDetectionAndSQLitePersistence`), and [main_test.go](file:///home/ram/ebpf-smoke-test/cmd/cg-web/main_test.go) (`TestWebKubernetesMetadataAndTenantPreset`).
- `./scripts/build.sh && go build -o build/bin/cg-web ./cmd/cg-web` -> Exit `0` ([build.log](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/logs/build.log))

---

## 5. Live Kubernetes + Docker Ground-Truth Smoke Test Results

Executed via [gate_g1_live_smoke.sh](file:///home/ram/ebpf-smoke-test/scripts/gate_g1_live_smoke.sh) in audit-only mode (`-mode audit`):

### 5.1 Kernel, Userspace & Persistence Accounting
- **Kernel Hooks:** `213` | **Ringbuf Submissions:** `213` | **Ringbuf Drops:** `0` (`kernel_drop_rate_pct: 0`, `containerguard_loss_invariant_satisfied 1` in [prometheus_metrics.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/live_smoke/prometheus_metrics.txt))
- **Userspace Received & Decoded:** `213` | **Decode Failures:** `0` | **Userspace Loss:** `0` | **Sequence Gaps:** `0`
- **Terminal State Partition (`213 = 195 + 18`):**
  - `RESOLVED`: `51` (Kubernetes containers + `cg-test-a` Docker container)
  - `HOST_CONFIRMED`: `143` (WSL2 host + node infrastructure excluded cleanly)
  - `UNRESOLVED`: `1` (`seq_num=186`, `/pause` sandbox container — see Section 6 Limitations)
  - `FILTERED_FOREIGN_NODE`: `18` (external `temporalguard-lab` cluster isolated cleanly)
- **SQLite / JSONL Parity ([sqlite_verification.txt](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/live_smoke/sqlite_verification.txt)):**
  - `events`: JSONL `195` == SQLite `195` (0 duplicate `seq_num`s)
  - `alerts`: JSONL `13` == SQLite `13` (`CG-RULE-002`: 6, `CG-RULE-003`: 7)
  - `mitigations`: JSONL `13` == SQLite `13` (`13/13` verified `mode == "audit"`, `0` active kills)
  - `persistence_attempted`: `221`, `persistence_succeeded`: `221`, `persistence_failed`: `0`
  - `PRAGMA integrity_check`: `ok`

### 5.2 Labelled Ground-Truth Attribution Accuracy

| Ground-Truth Probe | Node | Namespace | Pod Name & Verified UID | Expected Tenant | Observed Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/tmp/gt_cp_canary.sh` | `containerguard-g1-control-plane` | `cg-tenant-alpha` | `cp-canary` (`51fad719-...`) | `alpha-corp` | Exact Match (`RESOLVED`) |
| `/tmp/gt_w1_alpha_a.sh` | `containerguard-g1-worker` | `cg-tenant-alpha` | `alpha-worker1-a` (`c51e7d3d-...`) | `alpha-corp` | Exact Match (`RESOLVED`) |
| `/tmp/gt_w1_alpha_b.sh` | `containerguard-g1-worker` | `cg-tenant-alpha` | `alpha-worker1-b` (`a63033fd-...`) | `alpha-corp` | Exact Match (`RESOLVED`) |
| `/tmp/gt_w2_beta.sh` | `containerguard-g1-worker2` | `cg-tenant-beta` | `beta-worker2-a` (`0960f124-...`) | `beta-payments` | Exact Match (`RESOLVED`) |
| `/tmp/gt_w2_unmapped.sh` | `containerguard-g1-worker2` | `cg-unmapped-lab` | `unmapped-workload` (`48ffbac1-...`) | `UNMAPPED` | Exact Match (`RESOLVED`) |
| `/tmp/gt_w1_recreated.sh` | `containerguard-g1-worker` | `cg-tenant-alpha` | `alpha-worker1-a` (`4405b748-...`) | `alpha-corp` | Exact Match (New UID, `RESOLVED`) |
| `docker exec cg-test-a /bin/uname -a` | host Docker | `-` | `cg-test-a` (`runtime=docker`) | `-` | Preserved (`RESOLVED`) |

- **Labelled Kubernetes Ground-Truth Workload Accuracy:** **6 / 6 (100.00%)** across control-plane, worker1, worker2, co-located same-namespace pods, multi-tenant namespaces, unmapped namespace rejection, and same-name Pod UID recreation.
- **Dashboard Verification ([cg_web_k8s_tenants_sample.json](file:///home/ram/ebpf-smoke-test/docs/evidence/gate_g1/cg_web_k8s_tenants_sample.json)):** Verified `127.0.0.1` loopback binding, `read_only: true`, `403 Forbidden` on `/api/action/simulate`, K8s alert metadata rendering, and `?preset=k8s_tenants`.

---

## 6. Unresolved Limitations & Research Scope Boundaries

1. **Pod Sandbox (`/pause`) Containers:** Kubernetes exposes application/init/ephemeral container IDs via `Pod.Status`, NOT the CRI sandbox `/pause` container ID. Consistent with fail-closed design, the `/pause` exec (`seq_num=186`) remained `UNRESOLVED` rather than guessing attribution from cgroup paths alone.
2. **Short-Lived API Poll Window:** Without a streaming Kubernetes Watch informer cache (periodic 1s–2s `ListPods` sync + rate-limited on-demand rescan), ultra-short pods finishing before first API status sync expire to `UNRESOLVED` after `pending_ttl`.
3. **Shared-Kernel `kind` Caveat:** In WSL2 `kind`, multi-node DaemonSet pods still attach multiple probes to one shared kernel (mitigated cleanly at attribution/filtering level via `-k8s-node-cgroup-scope`), whereas native multi-VM clusters run one collector per isolated kernel.
4. **Deferred Research Gates:** Resource telemetry / PSI (Gate G2), cross-tenant impact correlation (Gate G3), controlled reversible containment (Gate G4), comparative evaluation (Gate G5), and cloud deployment remain intentionally deferred.

---

## 7. Gate G1 Closure Corrections Verification (`G1-001`–`G1-005`)

Following the independent Gate G1 review of commit `432f6e3`, targeted closure corrections were implemented and verified without altering `live_smoke/` or historical artifacts:

1. **`G1-001` Bounded Metadata Freshness & Monotonic Sync:** [resolver.go](file:///home/ram/ebpf-smoke-test/internal/k8s/resolver.go) enforces `MetadataTTL` (default `15s`) and API sync health before returning cached identities (`resolveCachedLocked`), downgrading unreachable/expired mappings to `STALE_MAPPING` (`is_stale=true`, `k8s_api_cache_expired`), failing closed (`UNRESOLVED`) on new containers during outages, recovering to `RESOLVED` upon sync restoration, and discarding slower concurrent syncs via `nextSyncGen` / `appliedSyncGen`.
2. **`G1-002` Canonical Container Cgroup Disambiguation:** [cgroup_discovery.go](file:///home/ram/ebpf-smoke-test/internal/k8s/cgroup_discovery.go) preserves canonical container root cgroups strictly in `ByContainerID`, indexes nested children separately in `DescendantsByContainerID`, and exposes non-duplicated container roots via `CanonicalContainers()`.
3. **`G1-003` Evidence Preservation & Run Isolation:** [gate_g1_live_smoke.sh](file:///home/ram/ebpf-smoke-test/scripts/gate_g1_live_smoke.sh) no longer deletes prior directories (`rm -rf` removed), writes each execution to a unique run directory (`docs/evidence/gate_g1/runs/<RUN_ID>/`) with its own YAML config and SQLite WAL DB (`containerguard_<RUN_ID>.db`), and leaves `docs/evidence/gate_g1/live_smoke/` unmodified.
4. **`G1-004` Administrator-Trusted Tenant Mapping:** [tenant.go](file:///home/ram/ebpf-smoke-test/internal/k8s/tenant.go) enforces `admin NamespaceMap` > `admin NamespaceLabel`, rejects conflicting pod label overrides (`confidence: conflicted` with provenance preserved), rejects uncorroborated pod-only labels unless `allow_pod_label_fallback: true` is opted in, and fails closed as `CONFLICT` on disagreeing admin metadata.
5. **`G1-005` Closure Validation Run (`run_20261217T_closure`):**
   - Executed audit-only against fresh pods (`cp-canary`, `alpha-worker1-a`, `alpha-worker1-b`, `beta-worker2-a`, `unmapped-workload`, `alpha-spoof-probe`, `alpha-restart-probe`, recreated `alpha-worker1-a`), Docker `cg-test-a`, and WSL2 host.
   - **Live Container Restart:** Stopped containerd container `ec648502dcea` in `cg-tenant-alpha/alpha-restart-probe` via `crictl stop`, verifying same `PodUID` (`a131edbc-8cba-4808-aace-400bdf644021`) transitioned to new immutable `ContainerID` (`5c58b7779e94...`) and new cgroup inode (`50253 -> 50325`).
   - **Live Spoofed Pod Label Resistance:** `alpha-spoof-probe` (Namespace labeled `alpha-corp`, Pod labeled `hijacked-other-tenant`) retained `tenant: alpha-corp` with `tenant_source: namespace_label:containerguard.io/tenant+untrusted_pod_label_conflict_rejected` and `attribution_confidence: conflicted`.
   - **Full Ground-Truth Match (`ground_truth_expected.json`):** **9 / 9 (100.00%)** Kubernetes workload probes matched across `pod_uid`, `container_id`, `cgroup_inode`, `node_name`, `namespace`, `pod_name`, and `expected_tenant`, plus Docker `cg-test-a` (`52274ed23949`, `cgroup_id=16239`) preserved as `RESOLVED`.
   - **Shutdown Accounting & SQLite/JSONL Parity:** `kernel_hook_invocations=345`, `kernel_ringbuf_submitted=345`, `drops=0`, `userspace_loss_count=0`; partition `345 = 333 processed (120 RESOLVED, 212 HOST_CONFIRMED, 1 /pause UNRESOLVED at seq_num=305) + 12 FILTERED_FOREIGN_NODE (temporalguard-lab)`; SQLite == JSONL (`333 == 333` events, `20 == 20` alerts, `20 == 20` audit mitigations, `373 == 373` persistence succeeded, `PRAGMA integrity_check=ok`).
   - **Prometheus vs. Shutdown Timing Explanation:** `prometheus_metrics.txt` reported `343` kernel invocations from the periodic 5s poll right before `/usr/bin/git` (`seq=343`) and `/usr/bin/curl` (`seq=344`) ran prior to `SIGINT`; the synchronous final shutdown poll recorded the complete terminal total (`345`).

