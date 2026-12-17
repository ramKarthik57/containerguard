package k8s

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTenantMapperExplicitPriorityAndNoNamespaceAssumption(t *testing.T) {
	mapper := NewTenantMapper(TenantConfig{
		PodLabelKeys:       []string{"containerguard.io/tenant"},
		NamespaceLabelKeys: []string{"containerguard.io/tenant"},
		NamespaceMap: map[string]string{
			"payments-ns": "payments-org",
		},
	})

	// 1. Unmapped namespace without pod/ns labels or map entry must NEVER guess tenant == namespace
	res := mapper.Resolve(nil, "tenant-alpha", nil)
	if res.Mapped || res.Tenant != "UNMAPPED" || res.Source != "unmapped" {
		t.Fatalf("expected UNMAPPED without implicit namespace assumption, got %+v", res)
	}

	// 2. Explicit namespace_map entry applies when labels absent
	resMap := mapper.Resolve(nil, "payments-ns", nil)
	if !resMap.Mapped || resMap.Tenant != "payments-org" || resMap.Source != "namespace_map:payments-ns" {
		t.Fatalf("expected namespace_map resolution, got %+v", resMap)
	}

	// 3. Explicit namespace label takes priority over namespace_map
	resNS := mapper.Resolve(nil, "payments-ns", map[string]string{"containerguard.io/tenant": "ns-override"})
	if !resNS.Mapped || resNS.Tenant != "ns-override" || resNS.Source != "namespace_label:containerguard.io/tenant" {
		t.Fatalf("expected namespace_label resolution, got %+v", resNS)
	}

	// 4. Explicit pod label takes highest priority and records override note
	resPod := mapper.Resolve(
		map[string]string{"containerguard.io/tenant": "pod-team"},
		"payments-ns",
		map[string]string{"containerguard.io/tenant": "ns-override"},
	)
	if !resPod.Mapped || resPod.Tenant != "pod-team" || resPod.Source != "pod_label:containerguard.io/tenant" || resPod.Note == "" {
		t.Fatalf("expected pod_label highest priority with note, got %+v", resPod)
	}
}

func TestParseCgroupPathVariants(t *testing.T) {
	nodeID := "68f2d3d41826b051658a0627b6c88bfec887bd67a71b7b81feab06e612685a91"
	cid := "15aa7785839a58fa0811a1586528031601edf10add2f8c80e066c059cdc29302"

	// 1. Host view of kind pod containerd cgroup (verified WSL2 layout)
	p := ParseCgroupPath("/system.slice/docker-" + nodeID + ".scope/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-poda1a2b5ca_9d4c_42d6_b78b_e121c42c6958.slice/cri-containerd-" + cid + ".scope")
	if !p.IsKubePod || p.Runtime != "containerd" || p.ContainerID != cid || p.KindNodeDockerID != nodeID {
		t.Fatalf("unexpected parsed kind host cgroup: %+v", p)
	}
	if p.PodUID != "a1a2b5ca-9d4c-42d6-b78b-e121c42c6958" {
		t.Fatalf("unexpected normalized PodUID: %q", p.PodUID)
	}

	// 2. Node-local DaemonSet view inside containerd systemd cgroup namespace
	local := ParseCgroupPath("/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod4d6397dd_72e4_4d11_baca_2339e98f9076.slice/cri-containerd-" + cid + ".scope/subtask")
	if !local.IsKubePod || local.ContainerID != cid || local.PodUID != "4d6397dd-72e4-4d11-baca-2339e98f9076" {
		t.Fatalf("unexpected parsed node-local sub-cgroup: %+v", local)
	}

	// 3. Kind node infrastructure daemon (kubelet/containerd service inside node container)
	infra := ParseCgroupPath("/system.slice/docker-" + nodeID + ".scope/system.slice/kubelet.service")
	if !infra.IsNodeInfra || infra.IsKubePod || infra.KindNodeDockerID != nodeID {
		t.Fatalf("expected kind node infra classification, got %+v", infra)
	}

	// 4. Standalone host slice
	hostSlice := ParseCgroupPath("/user.slice/user-1000.slice/session-1.scope")
	if !hostSlice.IsHostSlice || hostSlice.IsKubePod || hostSlice.ContainerID != "" {
		t.Fatalf("expected host slice classification, got %+v", hostSlice)
	}
}

func inodeForDir(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat_t cast failed for %s", path)
	}
	return uint64(st.Ino)
}

func TestScanCgroupTreeRealInodes(t *testing.T) {
	root := t.TempDir()
	cid := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	podDir := filepath.Join(root, "kubelet.slice", "kubelet-kubepods.slice", "kubelet-kubepods-besteffort.slice",
		"kubelet-kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice",
		"cri-containerd-"+cid+".scope")
	hostDir := filepath.Join(root, "user.slice", "user-1000.slice")
	if err := os.MkdirAll(podDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}

	podIno := inodeForDir(t, podDir)
	hostIno := inodeForDir(t, hostDir)

	snap, err := ScanCgroupTree(root)
	if err != nil {
		t.Fatalf("ScanCgroupTree: %v", err)
	}
	if got, ok := snap.ByContainerID[cid]; !ok || got.Inode != podIno {
		t.Fatalf("expected container cgroup inode %d, got %+v (ok=%v)", podIno, got, ok)
	}
	if _, ok := snap.HostInodes[hostIno]; !ok {
		t.Fatalf("expected host inode %d in HostInodes", hostIno)
	}
}
