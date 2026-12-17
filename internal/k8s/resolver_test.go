package k8s

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	mobycontainer "github.com/moby/moby/api/types/container"
	dockevents "github.com/moby/moby/api/types/events"
	mobyclient "github.com/moby/moby/client"

	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/pipeline"
	"cg-smoke-test/internal/storage"
	"cg-smoke-test/internal/telemetry"
)

type mockK8sAPI struct {
	mu         sync.RWMutex
	err        error
	nodes      []NodeInfo
	namespaces []NamespaceInfo
	pods       []PodInfo
}

func (m *mockK8sAPI) ListNodes(ctx context.Context) ([]NodeInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.err != nil {
		return nil, m.err
	}
	return append([]NodeInfo(nil), m.nodes...), nil
}

func (m *mockK8sAPI) ListNamespaces(ctx context.Context) ([]NamespaceInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.err != nil {
		return nil, m.err
	}
	return append([]NamespaceInfo(nil), m.namespaces...), nil
}

func (m *mockK8sAPI) ListPods(ctx context.Context, nodeName string) ([]PodInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.err != nil {
		return nil, m.err
	}
	var out []PodInfo
	for _, p := range m.pods {
		if nodeName == "" || p.NodeName == nodeName {
			out = append(out, p)
		}
	}
	return out, nil
}

func makePodCgroupDir(t *testing.T, cgroupRoot, nodeDockerID, podUID, containerID string) (uint64, string) {
	t.Helper()
	uidUnderscore := fmt.Sprintf("pod%s", filepath.Base(podUID))
	_ = uidUnderscore
	// Replace '-' with '_' matching systemd slice encoding
	norm := ""
	for _, ch := range podUID {
		if ch == '-' {
			norm += "_"
		} else {
			norm += string(ch)
		}
	}
	var fullPath string
	if nodeDockerID != "" {
		fullPath = filepath.Join(cgroupRoot, "system.slice", "docker-"+nodeDockerID+".scope",
			"kubelet.slice", "kubelet-kubepods.slice", "kubelet-kubepods-besteffort.slice",
			"kubelet-kubepods-besteffort-pod"+norm+".slice", "cri-containerd-"+containerID+".scope")
	} else {
		fullPath = filepath.Join(cgroupRoot, "kubelet.slice", "kubelet-kubepods.slice", "kubelet-kubepods-besteffort.slice",
			"kubelet-kubepods-besteffort-pod"+norm+".slice", "cri-containerd-"+containerID+".scope")
	}
	if err := os.MkdirAll(fullPath, 0o755); err != nil {
		t.Fatal(err)
	}
	return inodeForDir(t, fullPath), fullPath
}

type mockDockerClient struct {
	items []mobycontainer.Summary
}

func (m *mockDockerClient) ContainerInspect(ctx context.Context, id string, opts mobyclient.ContainerInspectOptions) (mobyclient.ContainerInspectResult, error) {
	return mobyclient.ContainerInspectResult{}, fmt.Errorf("not used")
}
func (m *mockDockerClient) ContainerList(ctx context.Context, opts mobyclient.ContainerListOptions) (mobyclient.ContainerListResult, error) {
	return mobyclient.ContainerListResult{Items: m.items}, nil
}
func (m *mockDockerClient) Events(ctx context.Context, opts mobyclient.EventsListOptions) mobyclient.EventsResult {
	ch := make(chan dockevents.Message)
	errCh := make(chan error, 1)
	close(ch)
	errCh <- io.EOF
	return mobyclient.EventsResult{Messages: ch, Err: errCh}
}
func (m *mockDockerClient) Close() error { return nil }

func TestK8sMultiWorkerMultiTenantLifecycleAndNoGuessing(t *testing.T) {
	cgRoot := t.TempDir()
	node1Docker := "1111111111111111111111111111111111111111111111111111111111111111"
	node2Docker := "2222222222222222222222222222222222222222222222222222222222222222"
	extDocker := "9999999999999999999999999999999999999999999999999999999999999999"

	uidAlpha1 := "aaaa1111-0000-4000-8000-000000000001"
	cidAlpha1 := "aaaa111111111111111111111111111111111111111111111111111111111111"
	inoAlpha1, dirAlpha1 := makePodCgroupDir(t, cgRoot, node1Docker, uidAlpha1, cidAlpha1)

	uidAlpha2 := "aaaa2222-0000-4000-8000-000000000002"
	cidAlpha2 := "aaaa222222222222222222222222222222222222222222222222222222222222"
	inoAlpha2, _ := makePodCgroupDir(t, cgRoot, node1Docker, uidAlpha2, cidAlpha2)

	uidBeta := "bbbb1111-0000-4000-8000-000000000003"
	cidBeta := "bbbb111111111111111111111111111111111111111111111111111111111111"
	inoBeta, dirBeta := makePodCgroupDir(t, cgRoot, node2Docker, uidBeta, cidBeta)

	uidUnmapped := "cccc1111-0000-4000-8000-000000000004"
	cidUnmapped := "cccc111111111111111111111111111111111111111111111111111111111111"
	inoUnmapped, _ := makePodCgroupDir(t, cgRoot, node2Docker, uidUnmapped, cidUnmapped)

	// Host and node infrastructure dirs
	hostDir := filepath.Join(cgRoot, "user.slice", "user-1000.slice")
	nodeInfraDir := filepath.Join(cgRoot, "system.slice", "docker-"+node1Docker+".scope", "system.slice", "kubelet.service")
	extDirPod, _ := makePodCgroupDir(t, cgRoot, extDocker, "eeee1111-0000-4000-8000-000000000009", "eeee111111111111111111111111111111111111111111111111111111111111")
	_ = os.MkdirAll(hostDir, 0o755)
	_ = os.MkdirAll(nodeInfraDir, 0o755)
	inoHost := inodeForDir(t, hostDir)
	inoNodeInfra := inodeForDir(t, nodeInfraDir)

	api := &mockK8sAPI{
		nodes: []NodeInfo{
			{Name: "cg-worker1", BootID: "shared-boot-1"},
			{Name: "cg-worker2", BootID: "shared-boot-1"},
		},
		namespaces: []NamespaceInfo{
			{Name: "cg-tenant-alpha", Labels: map[string]string{"containerguard.io/tenant": "alpha-corp"}},
			{Name: "cg-tenant-beta", Labels: map[string]string{"containerguard.io/tenant": "beta-payments"}},
			{Name: "cg-unmapped-lab"},
		},
		pods: []PodInfo{
			{
				Name: "alpha-api", Namespace: "cg-tenant-alpha", UID: uidAlpha1, NodeName: "cg-worker1",
				Labels:     map[string]string{"containerguard.io/tenant": "alpha-corp"},
				Containers: []ContainerStatusInfo{{Name: "api", ContainerID: cidAlpha1, Runtime: "containerd", Image: "busybox:latest", Running: true}},
			},
			{
				Name: "alpha-batch", Namespace: "cg-tenant-alpha", UID: uidAlpha2, NodeName: "cg-worker1",
				Labels:     map[string]string{"containerguard.io/tenant": "alpha-corp"},
				Containers: []ContainerStatusInfo{{Name: "batch", ContainerID: cidAlpha2, Runtime: "containerd", Image: "busybox:latest", Running: true}},
			},
			{
				Name: "beta-ledger", Namespace: "cg-tenant-beta", UID: uidBeta, NodeName: "cg-worker2",
				Labels:     map[string]string{"containerguard.io/tenant": "beta-payments"},
				Containers: []ContainerStatusInfo{{Name: "ledger", ContainerID: cidBeta, Runtime: "containerd", Image: "busybox:latest", Running: true}},
			},
			{
				Name: "unmapped-pod", Namespace: "cg-unmapped-lab", UID: uidUnmapped, NodeName: "cg-worker2",
				Containers: []ContainerStatusInfo{{Name: "runner", ContainerID: cidUnmapped, Runtime: "containerd", Image: "busybox:latest", Running: true}},
			},
		},
	}

	cfg := DefaultResolverConfig()
	cfg.ClusterName = "containerguard-g1"
	cfg.CgroupRoot = cgRoot
	cfg.ExcludedKindNodeIDs = map[string]string{extDocker: "temporalguard-lab"}
	res := NewResolver(cfg, api)

	if err := res.SyncOnce(context.Background(), true); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	// Shared kernel detection check
	if !res.SharedKernel().SharedKernelDetected {
		t.Fatalf("expected shared kernel detected across cg-worker1 and cg-worker2")
	}

	// 1. Multiple pods in same namespace -> distinct PodUIDs & ContainerIDs attributed to alpha-corp on cg-worker1
	info1, st1 := res.Resolve(inoAlpha1)
	info2, st2 := res.Resolve(inoAlpha2)
	if st1 != telemetry.AttributionResolved || st2 != telemetry.AttributionResolved {
		t.Fatalf("expected both alpha pods resolved, got %s and %s", st1, st2)
	}
	if info1.PodName != "alpha-api" || info2.PodName != "alpha-batch" || info1.Tenant != "alpha-corp" || info1.NodeName != "cg-worker1" {
		t.Fatalf("unexpected alpha pod metadata: info1=%+v info2=%+v", info1, info2)
	}

	// 2. Worker 2 tenant isolation & unmapped namespace never guessing tenant
	infoB, stB := res.Resolve(inoBeta)
	if stB != telemetry.AttributionResolved || infoB.Tenant != "beta-payments" || infoB.NodeName != "cg-worker2" {
		t.Fatalf("unexpected beta pod metadata: %+v state=%s", infoB, stB)
	}
	infoU, stU := res.Resolve(inoUnmapped)
	if stU != telemetry.AttributionResolved || infoU.Tenant != "UNMAPPED" || infoU.TenantSource != "unmapped" {
		t.Fatalf("unmapped pod must resolve with Tenant=UNMAPPED, got %+v state=%s", infoU, stU)
	}

	// 3. Host exclusion + node infra exclusion + external cluster isolation
	if _, st := res.Resolve(inoHost); st != telemetry.AttributionHostConfirmed {
		t.Fatalf("expected host slice AttributionHostConfirmed, got %s", st)
	}
	if infoNI, st := res.Resolve(inoNodeInfra); st != telemetry.AttributionHostConfirmed || infoNI.AttributionSource != "k8s_node_infrastructure" {
		t.Fatalf("expected node infra HostConfirmed, got %+v state=%s", infoNI, st)
	}
	if _, st := res.Resolve(extDirPod); st != telemetry.AttributionFilteredForeignNode {
		t.Fatalf("expected external kind cluster filtered, got %s", st)
	}

	// 4. Pod recreation with SAME name (alpha-api) but NEW UID & NEW cgroup/containerID;
	//    AND container restart in beta-ledger (SAME PodUID, NEW containerID & cgroupID).
	_ = os.RemoveAll(dirAlpha1)
	_ = os.RemoveAll(dirBeta)
	uidAlpha1New := "aaaa1111-0000-4000-8000-000000000999"
	cidAlpha1New := "dddd111111111111111111111111111111111111111111111111111111111999"
	inoAlpha1New, _ := makePodCgroupDir(t, cgRoot, node1Docker, uidAlpha1New, cidAlpha1New)

	cidBetaRestarted := "bbbb222222222222222222222222222222222222222222222222222222222222"
	inoBetaRestarted, _ := makePodCgroupDir(t, cgRoot, node2Docker, uidBeta, cidBetaRestarted)

	api.mu.Lock()
	api.pods[0] = PodInfo{
		Name: "alpha-api", Namespace: "cg-tenant-alpha", UID: uidAlpha1New, NodeName: "cg-worker1",
		Labels:     map[string]string{"containerguard.io/tenant": "alpha-corp"},
		Containers: []ContainerStatusInfo{{Name: "api", ContainerID: cidAlpha1New, Runtime: "containerd", Image: "busybox:latest", Running: true}},
	}
	api.pods[2] = PodInfo{
		Name: "beta-ledger", Namespace: "cg-tenant-beta", UID: uidBeta, NodeName: "cg-worker2",
		Labels:     map[string]string{"containerguard.io/tenant": "beta-payments"},
		Containers: []ContainerStatusInfo{{Name: "ledger", ContainerID: cidBetaRestarted, Runtime: "containerd", Image: "busybox:latest", RestartCount: 1, Running: true}},
	}
	api.mu.Unlock()

	if err := res.SyncOnce(context.Background(), true); err != nil {
		t.Fatalf("SyncOnce after recreation/restart: %v", err)
	}

	// Old inodes must be STALE_MAPPING (never resolved to recreated pod / restarted container!)
	if oldInfo, st := res.Resolve(inoAlpha1); st != telemetry.AttributionStaleMapping || !oldInfo.IsStale {
		t.Fatalf("recreated pod old inode must be STALE_MAPPING, got state=%s info=%+v", st, oldInfo)
	}
	if oldBeta, st := res.Resolve(inoBeta); st != telemetry.AttributionStaleMapping || !oldBeta.IsStale {
		t.Fatalf("restarted container old inode must be STALE_MAPPING, got state=%s info=%+v", st, oldBeta)
	}
	if newInfo, st := res.Resolve(inoAlpha1New); st != telemetry.AttributionResolved || newInfo.PodUID != uidAlpha1New || newInfo.ID != cidAlpha1New {
		t.Fatalf("recreated pod new inode did not update UID/ID cleanly: state=%s info=%+v", st, newInfo)
	}
	if newBeta, st := res.Resolve(inoBetaRestarted); st != telemetry.AttributionResolved || newBeta.ID != cidBetaRestarted || newBeta.PodUID != uidBeta {
		t.Fatalf("restarted container new inode failed resolution: state=%s info=%+v", st, newBeta)
	}

	// 5. Unavailable API metadata: new kubepods cgroup present on disk while API fails -> UNRESOLVED, NEVER guessed!
	cidMystery := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	inoMystery, _ := makePodCgroupDir(t, cgRoot, node1Docker, "ffff1111-0000-4000-8000-000000000888", cidMystery)
	api.mu.Lock()
	api.err = fmt.Errorf("apiserver connection refused")
	api.mu.Unlock()

	// Rate limit bypass wait (SyncOnce directly sets lastSyncOK=false)
	_ = res.SyncOnce(context.Background(), true)
	mysInfo, stMys := res.Resolve(inoMystery)
	if stMys != telemetry.AttributionUnresolved || mysInfo.Namespace != "" || mysInfo.PodName != "" || mysInfo.Tenant != "" {
		t.Fatalf("unavailable API must fail closed as UNRESOLVED with empty K8s/tenant fields, got state=%s info=%+v", stMys, mysInfo)
	}
}

func TestDaemonSetNodeCgroupScopePreventsDuplicates(t *testing.T) {
	// Node 1 only sees its own cgroup tree (/sys/fs/cgroup inside worker1)
	w1Root := t.TempDir()
	// Node 2 only sees its own cgroup tree (/sys/fs/cgroup inside worker2)
	w2Root := t.TempDir()

	cidW1 := "1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa"
	cidW2 := "2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb"
	inoW1, _ := makePodCgroupDir(t, w1Root, "", "11111111-0000-4000-8000-000000000001", cidW1)
	inoW2, _ := makePodCgroupDir(t, w2Root, "", "22222222-0000-4000-8000-000000000002", cidW2)

	api := &mockK8sAPI{
		nodes: []NodeInfo{
			{Name: "worker1", BootID: "same-wsl2-kernel"},
			{Name: "worker2", BootID: "same-wsl2-kernel"},
		},
		pods: []PodInfo{
			{
				Name: "p1", Namespace: "ns1", UID: "11111111-0000-4000-8000-000000000001", NodeName: "worker1",
				Labels:     map[string]string{"containerguard.io/tenant": "t1"},
				Containers: []ContainerStatusInfo{{Name: "c1", ContainerID: cidW1, Runtime: "containerd", Running: true}},
			},
			{
				Name: "p2", Namespace: "ns2", UID: "22222222-0000-4000-8000-000000000002", NodeName: "worker2",
				Labels:     map[string]string{"containerguard.io/tenant": "t2"},
				Containers: []ContainerStatusInfo{{Name: "c2", ContainerID: cidW2, Runtime: "containerd", Running: true}},
			},
		},
	}

	cfg1 := DefaultResolverConfig()
	cfg1.CgroupRoot = w1Root
	cfg1.NodeName = "worker1"
	cfg1.NodeCgroupScope = true
	ds1 := NewResolver(cfg1, api)
	_ = ds1.SyncOnce(context.Background(), true)

	cfg2 := DefaultResolverConfig()
	cfg2.CgroupRoot = w2Root
	cfg2.NodeName = "worker2"
	cfg2.NodeCgroupScope = true
	ds2 := NewResolver(cfg2, api)
	_ = ds2.SyncOnce(context.Background(), true)

	// Shared kernel fires event on worker1 (inoW1) -> both pods see raw kernel event:
	// worker1 attributes it ONCE; worker2 filters it as FILTERED_FOREIGN_NODE!
	if info, st := ds1.Resolve(inoW1); st != telemetry.AttributionResolved || info.NodeName != "worker1" {
		t.Fatalf("worker1 daemonset should resolve own pod, got state=%s info=%+v", st, info)
	}
	if _, st := ds2.Resolve(inoW1); st != telemetry.AttributionFilteredForeignNode {
		t.Fatalf("worker2 daemonset must filter worker1 cgroup on shared kernel, got %s", st)
	}

	// Conversely for worker2 event (inoW2):
	if _, st := ds1.Resolve(inoW2); st != telemetry.AttributionFilteredForeignNode {
		t.Fatalf("worker1 daemonset must filter worker2 cgroup on shared kernel, got %s", st)
	}
	if info, st := ds2.Resolve(inoW2); st != telemetry.AttributionResolved || info.NodeName != "worker2" {
		t.Fatalf("worker2 daemonset should resolve own pod, got state=%s info=%+v", st, info)
	}
}

func TestHybridResolverPreservesDockerDetectionAndSQLitePersistence(t *testing.T) {
	cgRoot := t.TempDir()
	k8sCid := "3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc"
	inoK8s, _ := makePodCgroupDir(t, cgRoot, "", "33333333-0000-4000-8000-000000000003", k8sCid)

	dockerRes := container.NewContainerResolver(&mockDockerClient{})
	dockerIno := uint64(987654321)
	dockerRes.RegisterDirect(container.ContainerInfo{
		ID:         "docker-cg-test-a-1234",
		Name:       "cg-test-a",
		Image:      "busybox:latest",
		CgroupID:   dockerIno,
		CgroupPath: "/system.slice/docker-docker-cg-test-a-1234.scope",
	})

	api := &mockK8sAPI{
		pods: []PodInfo{
			{
				Name: "api-pod", Namespace: "tenant-ns", UID: "33333333-0000-4000-8000-000000000003", NodeName: "worker-a",
				Labels:     map[string]string{"containerguard.io/tenant": "tenant-omega"},
				Containers: []ContainerStatusInfo{{Name: "api", ContainerID: k8sCid, Runtime: "containerd", Image: "busybox:latest", Running: true}},
			},
		},
	}
	kRes := NewResolver(ResolverConfig{CgroupRoot: cgRoot, SyncInterval: time.Second, Tenant: DefaultTenantConfig()}, api)
	_ = kRes.SyncOnce(context.Background(), true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hybrid := NewHybridResolver(ctx, dockerRes, kRes)

	accounting := &telemetry.TelemetryAccounting{}
	buf := pipeline.NewAttributionBuffer(pipeline.DefaultConfig(), hybrid, accounting)
	go buf.Run(ctx)

	buf.Ingest(&telemetry.SecurityEvent{
		SeqNum: 1, CgroupID: dockerIno, TGID: 101, Comm: "sh", Filename: "/tmp/dropper.sh", CapturedAt: time.Now().UTC(),
	})
	buf.Ingest(&telemetry.SecurityEvent{
		SeqNum: 2, CgroupID: inoK8s, TGID: 102, Comm: "nsenter", Filename: "/usr/bin/nsenter", CapturedAt: time.Now().UTC(),
	})

	ev1 := <-buf.Output()
	ev2 := <-buf.Output()
	if ev1.ContainerName != "cg-test-a" || ev1.Runtime != "docker" || ev1.State != telemetry.AttributionResolved {
		t.Fatalf("Docker attribution failed in HybridResolver: %+v", ev1)
	}
	if ev2.Namespace != "tenant-ns" || ev2.PodName != "api-pod" || ev2.Tenant != "tenant-omega" || ev2.NodeName != "worker-a" || ev2.Runtime != "containerd" {
		t.Fatalf("K8s attribution failed in AttributionBuffer: %+v", ev2)
	}

	det := detection.NewEngine(lineage.NewLineageTracker(100, time.Minute))
	alerts1 := det.Evaluate(ev1)
	alerts2 := det.Evaluate(ev2)
	if len(alerts1) == 0 || len(alerts2) == 0 {
		t.Fatalf("expected detection rules to fire for both Docker (%d) and K8s (%d)", len(alerts1), len(alerts2))
	}

	dbPath := filepath.Join(t.TempDir(), "g1_test.db")
	store, err := storage.NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStorage: %v", err)
	}
	defer store.Close()

	if err := store.WriteEvent(ev2); err != nil {
		t.Fatalf("WriteEvent K8s: %v", err)
	}
	if err := store.WriteAlert(alerts2[0]); err != nil {
		t.Fatalf("WriteAlert K8s: %v", err)
	}

	storedEvs, err := store.QueryEventsByContainer(k8sCid, 10)
	if err != nil || len(storedEvs) != 1 || storedEvs[0].Namespace != "tenant-ns" || storedEvs[0].Tenant != "tenant-omega" {
		t.Fatalf("unexpected persisted K8s event rows: %+v err=%v", storedEvs, err)
	}
}
