package k8s

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTenantMapperExplicitPriorityAndNoNamespaceAssumption(t *testing.T) {
	mapper := NewTenantMapper(TenantConfig{
		PodLabelKeys:          []string{"containerguard.io/tenant", "tenant.containerguard.io/name"},
		NamespaceLabelKeys:    []string{"containerguard.io/tenant", "tenant.containerguard.io/name"},
		AllowPodLabelFallback: false,
		NamespaceMap: map[string]string{
			"payments-ns": "payments-org",
		},
	})

	// 1. Unmapped namespace without admin labels/map must NEVER guess tenant == namespace
	res := mapper.Resolve(nil, "tenant-alpha", nil)
	if res.Mapped || res.Tenant != "UNMAPPED" || res.Source != "unmapped" {
		t.Fatalf("expected UNMAPPED without implicit namespace assumption, got %+v", res)
	}

	// 2. Untrusted pod-only label without admin namespace mapping is rejected by default
	resUntrustedPod := mapper.Resolve(map[string]string{"containerguard.io/tenant": "self-claimed"}, "tenant-alpha", nil)
	if resUntrustedPod.Mapped || resUntrustedPod.Tenant != "UNMAPPED" || resUntrustedPod.Confidence != "untrusted" {
		t.Fatalf("expected untrusted pod-only label rejected by default, got %+v", resUntrustedPod)
	}

	// 3. Explicit admin namespace_map entry applies deterministically (corroborated if pod matches)
	resMap := mapper.Resolve(map[string]string{"containerguard.io/tenant": "payments-org"}, "payments-ns", nil)
	if !resMap.Mapped || resMap.Tenant != "payments-org" || resMap.Source != "admin_namespace_map:payments-ns" || resMap.Conflicted {
		t.Fatalf("expected corroborated admin_namespace_map resolution, got %+v", resMap)
	}

	// 4. Conflicting pod label NEVER overrides admin namespace_map; rejected with conflict provenance
	resPodSpoof := mapper.Resolve(
		map[string]string{"containerguard.io/tenant": "attacker-tenant"},
		"payments-ns",
		nil,
	)
	if !resPodSpoof.Mapped || resPodSpoof.Tenant != "payments-org" || !resPodSpoof.Conflicted || resPodSpoof.Confidence != "conflicted" {
		t.Fatalf("expected pod spoof rejected with retained admin tenant and conflict flag, got %+v", resPodSpoof)
	}

	// 5. Conflicting admin namespace_map vs namespace_label fails closed as CONFLICT
	resAdminConflict := mapper.Resolve(nil, "payments-ns", map[string]string{"containerguard.io/tenant": "other-org"})
	if resAdminConflict.Mapped || resAdminConflict.Tenant != "CONFLICT" || !resAdminConflict.Conflicted {
		t.Fatalf("expected admin map vs ns label conflict to fail closed as CONFLICT, got %+v", resAdminConflict)
	}

	// 6. Trusted namespace label resolves cleanly and rejects conflicting pod label override
	resNS := mapper.Resolve(map[string]string{"containerguard.io/tenant": "hijacked"}, "alpha-ns", map[string]string{"containerguard.io/tenant": "alpha-corp"})
	if !resNS.Mapped || resNS.Tenant != "alpha-corp" || !resNS.Conflicted {
		t.Fatalf("expected namespace label authority to reject conflicting pod label, got %+v", resNS)
	}

	// 7. Conflicting multi-key namespace labels fail closed as CONFLICT
	resNSMultiConflict := mapper.Resolve(nil, "multi-ns", map[string]string{
		"containerguard.io/tenant":      "t1",
		"tenant.containerguard.io/name": "t2",
	})
	if resNSMultiConflict.Mapped || resNSMultiConflict.Tenant != "CONFLICT" {
		t.Fatalf("expected conflicting namespace label keys to return CONFLICT, got %+v", resNSMultiConflict)
	}

	// 8. Optional pod fallback allowed ONLY when enabled explicitly and namespace has no admin rule
	fallbackMapper := NewTenantMapper(TenantConfig{
		AllowPodLabelFallback: true,
		NamespaceMap:          map[string]string{"locked-ns": "locked-tenant"},
	})
	resFB := fallbackMapper.Resolve(map[string]string{"containerguard.io/tenant": "dev-fallback"}, "dev-ns", nil)
	if !resFB.Mapped || resFB.Tenant != "dev-fallback" || resFB.Confidence != "low" {
		t.Fatalf("expected fallback tenant when explicitly enabled, got %+v", resFB)
	}
	resLocked := fallbackMapper.Resolve(map[string]string{"containerguard.io/tenant": "dev-fallback"}, "locked-ns", nil)
	if !resLocked.Mapped || resLocked.Tenant != "locked-tenant" || !resLocked.Conflicted {
		t.Fatalf("fallback must never override admin namespace map, got %+v", resLocked)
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

	// 2. Descendant sub-cgroup under containerd root preserves canonical parent path separately
	local := ParseCgroupPath("/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod4d6397dd_72e4_4d11_baca_2339e98f9076.slice/cri-containerd-" + cid + ".scope/subtask/worker")
	if !local.IsKubePod || local.ContainerID != cid || local.IsCanonicalContainerRoot || !local.IsDescendantSubCgroup || local.SubCgroupRelPath != "subtask/worker" {
		t.Fatalf("unexpected parsed node-local descendant sub-cgroup: %+v", local)
	}
	if local.CanonicalContainerPath != "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod4d6397dd_72e4_4d11_baca_2339e98f9076.slice/cri-containerd-"+cid+".scope" {
		t.Fatalf("unexpected CanonicalContainerPath: %q", local.CanonicalContainerPath)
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
	subDir := filepath.Join(podDir, "worker", "nested")
	hostDir := filepath.Join(root, "user.slice", "user-1000.slice")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}

	podIno := inodeForDir(t, podDir)
	subIno := inodeForDir(t, subDir)
	hostIno := inodeForDir(t, hostDir)

	snap, err := ScanCgroupTree(root)
	if err != nil {
		t.Fatalf("ScanCgroupTree: %v", err)
	}
	got, ok := snap.ByContainerID[cid]
	if !ok || got.Inode != podIno || !got.Parsed.IsCanonicalContainerRoot {
		t.Fatalf("expected canonical container cgroup inode %d to NOT be overwritten by descendant sub-cgroup %d, got %+v (ok=%v)", podIno, subIno, got, ok)
	}
	if descs := snap.DescendantsByContainerID[cid]; len(descs) != 2 {
		t.Fatalf("expected 2 descendant cgroups ('worker' and 'worker/nested'), got %d: %+v", len(descs), descs)
	}
	if _, ok := snap.ByInode[subIno]; !ok {
		t.Fatalf("expected nested sub-cgroup inode %d indexed in ByInode", subIno)
	}
	if _, ok := snap.HostInodes[hostIno]; !ok {
		t.Fatalf("expected host inode %d in HostInodes", hostIno)
	}
}
