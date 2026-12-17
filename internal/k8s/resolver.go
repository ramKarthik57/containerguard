package k8s

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/telemetry"
	"path/filepath"
	"syscall"
)

// ResolverConfig controls Kubernetes cgroup + API discovery and duplicate prevention.
type ResolverConfig struct {
	ClusterName            string
	NodeName               string
	NodeCgroupScope        bool // When true (DaemonSet mode), filter out events outside this node's local cgroup tree
	CgroupRoot             string
	SyncInterval           time.Duration
	MetadataTTL            time.Duration // Max age of last successful K8s API sync before cached mappings downgrade
	Tenant                 TenantConfig
	ExcludedKindNodeIDs    map[string]string // optional node Docker container ID -> external cluster label
	IgnoreExternalClusters bool
}

// DefaultResolverConfig provides conservative audit-only Kubernetes discovery settings.
func DefaultResolverConfig() ResolverConfig {
	return ResolverConfig{
		CgroupRoot:             "/sys/fs/cgroup",
		SyncInterval:           2 * time.Second,
		MetadataTTL:            15 * time.Second,
		Tenant:                 DefaultTenantConfig(),
		ExcludedKindNodeIDs:    make(map[string]string),
		IgnoreExternalClusters: true,
	}
}

type activeContainerRecord struct {
	Info       container.ContainerInfo
	CgroupID   uint64
	CgroupPath string
	PodUID     string
}

// SharedKernelStatus summarizes whether multiple Kubernetes nodes share one Linux kernel boot_id.
type SharedKernelStatus struct {
	SharedKernelDetected bool
	SharedBootIDs        map[string][]string
	Summary              string
}

// K8sResolver attributes Linux cgroup v2 inodes to Kubernetes Node/Namespace/Pod/Container/Tenant identities.
type K8sResolver struct {
	cfg          ResolverConfig
	api          APIClient
	tenantMapper *TenantMapper

	mu                   sync.RWMutex
	nowFn                func() time.Time
	nextSyncGen          atomic.Uint64
	appliedSyncGen       uint64
	lastSyncOK           bool
	lastSyncErr          string
	lastSyncAt           time.Time
	lastSuccessfulSyncAt time.Time
	lastOnDemandAt       time.Time
	nodes                map[string]NodeInfo
	nsLabels             map[string]map[string]string
	byContainerID        map[string]activeContainerRecord
	byCgroupID           map[uint64]activeContainerRecord
	staleCgroupIDs       map[uint64]container.ContainerInfo
	hostCgroups          map[uint64]CgroupEntry
	nodeInfraCg          map[uint64]CgroupEntry
	allScannedIno        map[uint64]CgroupEntry
	kindNodeNames        map[string]string // kindNodeDockerID -> verified K8s NodeName
	sharedKernel         SharedKernelStatus
	selfCgroupIno        map[uint64]bool
	updatesChan          chan container.MappingUpdate
}

// NewResolver constructs a Kubernetes-aware container & tenant resolver.
func NewResolver(cfg ResolverConfig, api APIClient) *K8sResolver {
	def := DefaultResolverConfig()
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = def.CgroupRoot
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = def.SyncInterval
	}
	if cfg.MetadataTTL <= 0 {
		cfg.MetadataTTL = def.MetadataTTL
	}
	if cfg.ExcludedKindNodeIDs == nil {
		cfg.ExcludedKindNodeIDs = make(map[string]string)
	}
	r := &K8sResolver{
		cfg:            cfg,
		api:            api,
		tenantMapper:   NewTenantMapper(cfg.Tenant),
		nowFn:          time.Now,
		nodes:          make(map[string]NodeInfo),
		nsLabels:       make(map[string]map[string]string),
		byContainerID:  make(map[string]activeContainerRecord),
		byCgroupID:     make(map[uint64]activeContainerRecord),
		staleCgroupIDs: make(map[uint64]container.ContainerInfo),
		hostCgroups:    make(map[uint64]CgroupEntry),
		nodeInfraCg:    make(map[uint64]CgroupEntry),
		allScannedIno:  make(map[uint64]CgroupEntry),
		kindNodeNames:  make(map[string]string),
		selfCgroupIno:  make(map[uint64]bool),
		updatesChan:    make(chan container.MappingUpdate, 512),
	}
	return r
}

// SetSelfCgroupInode registers the collector's own cgroup inode so self-generated host noise is classified accurately.
func (r *K8sResolver) SetSelfCgroupInode(ino uint64) {
	if ino == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.selfCgroupIno[ino] = true
}

// Updates implements container.Resolver.
func (r *K8sResolver) Updates() <-chan container.MappingUpdate {
	return r.updatesChan
}

// SharedKernel reports whether Kubernetes nodes share one kernel boot_id (as in multi-node kind on WSL2).
func (r *K8sResolver) SharedKernel() SharedKernelStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sharedKernel
}

// CanonicalContainers returns fresh, verified canonical ContainerInfo records (one per active container),
// excluding descendant sub-cgroups and returning nil when Kubernetes metadata is stale, expired, or unreachable.
func (r *K8sResolver) CanonicalContainers() []container.ContainerInfo {
	now := r.nowFn()
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.isMetadataFreshLocked(now) {
		return nil
	}
	out := make([]container.ContainerInfo, 0, len(r.byContainerID))
	for _, rec := range r.byContainerID {
		if rec.Info.ID == "" || rec.Info.CgroupID == 0 || rec.Info.CgroupPath == "" || rec.Info.PodUID == "" {
			continue
		}
		if rec.Info.IsStale {
			continue
		}
		out = append(out, rec.Info)
	}
	return out
}

// KnownNodeContainerIDs returns the Docker container IDs of managed kind nodes on a nested host.
func (r *K8sResolver) KnownNodeContainerIDs() map[string]bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]bool, len(r.kindNodeNames))
	for id := range r.kindNodeNames {
		out[id] = true
	}
	return out
}

func (r *K8sResolver) isMetadataFreshLocked(now time.Time) bool {
	if !r.lastSyncOK || r.lastSuccessfulSyncAt.IsZero() {
		return false
	}
	return now.Sub(r.lastSuccessfulSyncAt) <= r.cfg.MetadataTTL
}

func (r *K8sResolver) resolveCachedLocked(cgroupID uint64, now time.Time) (container.ContainerInfo, telemetry.AttributionState, bool) {
	if rec, ok := r.byCgroupID[cgroupID]; ok {
		if r.isMetadataFreshLocked(now) {
			return rec.Info, telemetry.AttributionResolved, true
		}
		downgraded := rec.Info
		downgraded.IsStale = true
		downgraded.AttributionSource = "k8s_api_cache_expired"
		downgraded.AttributionConfidence = "stale"
		reason := fmt.Sprintf("kubernetes metadata stale (age=%s > ttl=%s)", now.Sub(r.lastSuccessfulSyncAt).Round(time.Millisecond), r.cfg.MetadataTTL)
		if !r.lastSyncOK && r.lastSyncErr != "" {
			reason = fmt.Sprintf("kubernetes API unreachable (%s)", r.lastSyncErr)
		}
		downgraded.AttributionNote = reason + "; cached identity downgraded from RESOLVED"
		return downgraded, telemetry.AttributionStaleMapping, true
	}
	if staleInfo, ok := r.staleCgroupIDs[cgroupID]; ok {
		return staleInfo, telemetry.AttributionStaleMapping, true
	}
	return container.ContainerInfo{}, "", false
}

// Resolve implements container.Resolver with fail-closed Kubernetes attribution and bounded metadata freshness.
func (r *K8sResolver) Resolve(cgroupID uint64) (container.ContainerInfo, telemetry.AttributionState) {
	if cgroupID == 0 {
		return container.ContainerInfo{
			AttributionSource:     "none",
			AttributionConfidence: "unknown",
			AttributionNote:       "zero cgroup_id from kernel",
		}, telemetry.AttributionUnresolved
	}

	now := r.nowFn()
	r.mu.RLock()
	if info, st, hit := r.resolveCachedLocked(cgroupID, now); hit {
		r.mu.RUnlock()
		return info, st
	}
	entry, knownIno := r.allScannedIno[cgroupID]
	lastDemand := r.lastOnDemandAt
	syncOK := r.lastSyncOK
	syncErr := r.lastSyncErr
	excludedCluster, isExcludedKind := r.excludedKindForEntry(entry, knownIno)
	r.mu.RUnlock()

	// Rate-limited on-demand cgroup + API rescan when an unknown cgroup appears between periodic ticks.
	if !knownIno && now.Sub(lastDemand) > 200*time.Millisecond {
		_ = r.SyncOnce(context.Background(), true)
		now = r.nowFn()
		r.mu.RLock()
		if info, st, hit := r.resolveCachedLocked(cgroupID, now); hit {
			r.mu.RUnlock()
			return info, st
		}
		entry, knownIno = r.allScannedIno[cgroupID]
		syncOK = r.lastSyncOK
		syncErr = r.lastSyncErr
		excludedCluster, isExcludedKind = r.excludedKindForEntry(entry, knownIno)
		r.mu.RUnlock()
	}

	// DaemonSet node-scope filter for shared kernels: prevent N-way duplicate collection across nodes.
	if r.cfg.NodeCgroupScope {
		if !knownIno || !entry.Parsed.IsKubePod {
			return container.ContainerInfo{
				CgroupID:              cgroupID,
				NodeName:              r.cfg.NodeName,
				AttributionSource:     "node_cgroup_scope_filter",
				AttributionConfidence: "filtered",
				AttributionNote:       "filtered foreign-node or host cgroup on shared kernel",
			}, telemetry.AttributionFilteredForeignNode
		}
	}

	if isExcludedKind && r.cfg.IgnoreExternalClusters {
		return container.ContainerInfo{
			CgroupID:              cgroupID,
			CgroupPath:            entry.Parsed.NormalizedPath,
			AttributionSource:     "external_cluster_filter",
			AttributionConfidence: "filtered",
			AttributionNote:       fmt.Sprintf("excluded non-target cluster (%s) on shared kernel", excludedCluster),
		}, telemetry.AttributionFilteredForeignNode
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.selfCgroupIno[cgroupID] {
		return container.ContainerInfo{
			ID:                    "host",
			Name:                  "HOST",
			Runtime:               "host",
			CgroupID:              cgroupID,
			CgroupPath:            entry.Parsed.NormalizedPath,
			AttributionSource:     "host_self_exclusion",
			AttributionConfidence: "exact",
			AttributionNote:       "containerguard collector process excluded from container alerts",
		}, telemetry.AttributionHostConfirmed
	}

	if hostEntry, ok := r.hostCgroups[cgroupID]; ok {
		return container.ContainerInfo{
			ID:                    "host",
			Name:                  "HOST",
			Runtime:               "host",
			CgroupID:              cgroupID,
			CgroupPath:            hostEntry.Parsed.NormalizedPath,
			AttributionSource:     "host_cgroup",
			AttributionConfidence: "exact",
			AttributionNote:       "non-container host slice confirmed via /sys/fs/cgroup",
		}, telemetry.AttributionHostConfirmed
	}

	if infraEntry, ok := r.nodeInfraCg[cgroupID]; ok {
		nodeName := r.kindNodeNames[infraEntry.Parsed.KindNodeDockerID]
		return container.ContainerInfo{
			ID:                    "host",
			Name:                  "HOST",
			Runtime:               "k8s-node-infra",
			NodeName:              nodeName,
			KindNodeContainerID:   infraEntry.Parsed.KindNodeDockerID,
			CgroupID:              cgroupID,
			CgroupPath:            infraEntry.Parsed.NormalizedPath,
			AttributionSource:     "k8s_node_infrastructure",
			AttributionConfidence: "exact",
			AttributionNote:       "kubernetes node control/runtime process (kubelet/containerd/systemd) excluded from pod workloads",
		}, telemetry.AttributionHostConfirmed
	}

	// Kube pod cgroup discovered locally, but Kubernetes API did not confirm its Pod/Namespace/Tenant.
	if knownIno && entry.Parsed.IsKubePod {
		note := "cgroup observed under kubepods without matching live Kubernetes API Pod metadata; identity not guessed"
		if !syncOK && syncErr != "" {
			note = "kubernetes API unavailable (" + syncErr + "); identity not guessed"
			return container.ContainerInfo{
				ID:                    entry.Parsed.ContainerID,
				Runtime:               entry.Parsed.Runtime,
				PodUID:                entry.Parsed.PodUID,
				KindNodeContainerID:   entry.Parsed.KindNodeDockerID,
				CgroupID:              cgroupID,
				CgroupPath:            entry.Parsed.NormalizedPath,
				AttributionSource:     "k8s_cgroup_unverified",
				AttributionConfidence: "unknown",
				AttributionNote:       note,
			}, telemetry.AttributionUnresolved
		}
		// API is reachable: give short-lived Pod startup a brief chance in AttributionBuffer PendingTTL.
		return container.ContainerInfo{
			ID:                    entry.Parsed.ContainerID,
			Runtime:               entry.Parsed.Runtime,
			PodUID:                entry.Parsed.PodUID,
			KindNodeContainerID:   entry.Parsed.KindNodeDockerID,
			CgroupID:              cgroupID,
			CgroupPath:            entry.Parsed.NormalizedPath,
			AttributionSource:     "k8s_cgroup_pending_api",
			AttributionConfidence: "unknown",
			AttributionNote:       note,
		}, telemetry.AttributionPending
	}

	return container.ContainerInfo{}, telemetry.AttributionPending
}

func (r *K8sResolver) excludedKindForEntry(entry CgroupEntry, known bool) (string, bool) {
	if !known || entry.Parsed.KindNodeDockerID == "" {
		return "", false
	}
	clusterName, ok := r.cfg.ExcludedKindNodeIDs[entry.Parsed.KindNodeDockerID]
	return clusterName, ok
}

// Start begins periodic synchronization between Kubernetes API metadata and live cgroup v2 inodes.
func (r *K8sResolver) Start(ctx context.Context) error {
	if err := r.SyncOnce(ctx, true); err != nil {
		log.Printf("[K8sResolver] initial sync warning: %v", err)
	}
	go func() {
		ticker := time.NewTicker(r.cfg.SyncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = r.SyncOnce(ctx, false)
			}
		}
	}()
	return nil
}

// SyncOnce reconciles the Kubernetes API state (Nodes, Namespaces, Pods) with local /sys/fs/cgroup inodes.
// Monotonic sync generation numbers guarantee slower concurrent syncs cannot overwrite newer identity snapshots.
func (r *K8sResolver) SyncOnce(ctx context.Context, onDemand bool) error {
	syncGen := r.nextSyncGen.Add(1)
	cgSnap, cgErr := ScanCgroupTree(r.cfg.CgroupRoot)

	var (
		nodes  []NodeInfo
		nsList []NamespaceInfo
		pods   []PodInfo
		apiErr error
	)

	if r.api != nil {
		if nodes, apiErr = r.api.ListNodes(ctx); apiErr == nil {
			if nsList, apiErr = r.api.ListNamespaces(ctx); apiErr == nil {
				filterNode := ""
				if r.cfg.NodeCgroupScope && r.cfg.NodeName != "" {
					filterNode = r.cfg.NodeName
				}
				pods, apiErr = r.api.ListPods(ctx, filterNode)
			}
		}
	} else {
		apiErr = fmt.Errorf("no Kubernetes API client configured")
	}

	now := r.nowFn()
	r.mu.Lock()
	if onDemand && now.After(r.lastOnDemandAt) {
		r.lastOnDemandAt = now
	}
	if syncGen < r.appliedSyncGen {
		r.mu.Unlock()
		return apiErr
	}
	r.appliedSyncGen = syncGen

	if cgErr == nil {
		r.allScannedIno = cgSnap.ByInode
		r.hostCgroups = cgSnap.HostInodes
		r.nodeInfraCg = cgSnap.NodeInfraIno
	}

	if apiErr != nil {
		r.lastSyncOK = false
		r.lastSyncErr = apiErr.Error()
		r.lastSyncAt = now
		// Retire disappeared local cgroups and leave existing cached entries subject to Resolve outage/TTL downgrade.
		if cgErr == nil {
			r.retireMissingCgroupsLocked(cgSnap)
		}
		r.mu.Unlock()
		return apiErr
	}

	r.lastSyncOK = true
	r.lastSyncErr = ""
	r.lastSyncAt = now
	r.lastSuccessfulSyncAt = now

	nodeMap := make(map[string]NodeInfo, len(nodes))
	for _, n := range nodes {
		nodeMap[n.Name] = n
	}
	r.nodes = nodeMap
	r.sharedKernel = DetectSharedKernelNodes(nodes)

	nsMap := make(map[string]map[string]string, len(nsList))
	for _, ns := range nsList {
		nsMap[ns.Name] = ns.Labels
	}
	r.nsLabels = nsMap

	nextByID := make(map[string]activeContainerRecord)
	nextByCgroup := make(map[uint64]activeContainerRecord)
	newUpdates := make([]container.MappingUpdate, 0)

	for _, pod := range pods {
		nsLabels := nsMap[pod.Namespace]
		tenantRes := r.tenantMapper.Resolve(pod.Labels, pod.Namespace, nsLabels)

		for _, cs := range pod.Containers {
			cgEntry, hasCg := cgSnap.ByContainerID[cs.ContainerID]
			if hasCg && cgEntry.Parsed.PodUID != "" && pod.UID != "" && !strings.EqualFold(cgEntry.Parsed.PodUID, pod.UID) {
				// Defensive guard: cgroup pod UID must match Kubernetes API Pod UID.
				continue
			}

			if hasCg && cgEntry.Parsed.KindNodeDockerID != "" && pod.NodeName != "" {
				r.kindNodeNames[cgEntry.Parsed.KindNodeDockerID] = pod.NodeName
			}

			confidence := tenantRes.Confidence
			note := tenantRes.Note
			if !hasCg {
				// Pod visible in API, cgroup not observed locally (e.g., terminating or not yet created).
				continue
			}

			if confidence == "" {
				confidence = "high"
			}
			rtName := cs.Runtime
			if rtName == "" {
				rtName = cgEntry.Parsed.Runtime
			}

			info := container.ContainerInfo{
				ID:                    cs.ContainerID,
				Name:                  fmt.Sprintf("%s/%s/%s", pod.Namespace, pod.Name, cs.Name),
				Image:                 cs.Image,
				CgroupPath:            cgEntry.Parsed.NormalizedPath,
				CgroupID:              cgEntry.Inode,
				CreatedAt:             cs.StartedAt,
				Runtime:               rtName,
				NodeName:              pod.NodeName,
				Namespace:             pod.Namespace,
				PodName:               pod.Name,
				PodUID:                pod.UID,
				Tenant:                tenantRes.Tenant,
				TenantSource:          tenantRes.Source,
				AttributionSource:     "k8s_cgroup_api",
				AttributionConfidence: confidence,
				AttributionNote:       note,
				KindNodeContainerID:   cgEntry.Parsed.KindNodeDockerID,
			}

			rec := activeContainerRecord{
				Info:       info,
				CgroupID:   cgEntry.Inode,
				CgroupPath: cgEntry.Parsed.NormalizedPath,
				PodUID:     pod.UID,
			}
			// Canonical container index contains ONLY the canonical container root cgroup.
			nextByID[cs.ContainerID] = rec
			nextByCgroup[cgEntry.Inode] = rec

			// Map any descendant child cgroups to the same canonical container identity without replacing canonical CgroupID/CgroupPath.
			for _, descEntry := range cgSnap.DescendantsByContainerID[cs.ContainerID] {
				descInfo := info
				descNote := fmt.Sprintf("descendant sub-cgroup (%s) mapped to canonical container cgroup", descEntry.Parsed.SubCgroupRelPath)
				if descInfo.AttributionNote != "" {
					descInfo.AttributionNote += "; " + descNote
				} else {
					descInfo.AttributionNote = descNote
				}
				nextByCgroup[descEntry.Inode] = activeContainerRecord{
					Info:       descInfo,
					CgroupID:   cgEntry.Inode,
					CgroupPath: cgEntry.Parsed.NormalizedPath,
					PodUID:     pod.UID,
				}
			}

			prev, existed := r.byCgroupID[cgEntry.Inode]
			if !existed || prev.Info.ID != info.ID || prev.Info.PodUID != info.PodUID {
				// Invalidate any stale tombstone only if impossible; Linux cgroup v2 inodes do not collide for live dirs,
				// but a new container has a new cgroup directory inode and new containerID.
				delete(r.staleCgroupIDs, cgEntry.Inode)
				newUpdates = append(newUpdates, container.MappingUpdate{
					ContainerID: info.ID,
					CgroupID:    cgEntry.Inode,
					Action:      "start",
					Info:        info,
				})
			}
		}
	}

	// Any previously live cgroup/container missing from the current active set (deleted pod,
	// recreated pod with different UID, or restarted container) moves to stale tombstones cleanly.
	for oldIno, oldRec := range r.byCgroupID {
		cur, stillActive := nextByCgroup[oldIno]
		if !stillActive || cur.Info.ID != oldRec.Info.ID || cur.PodUID != oldRec.PodUID {
			stale := oldRec.Info
			stale.IsStale = true
			stale.AttributionConfidence = "stale"
			stale.AttributionNote = "container stopped, restarted, or pod recreated; stale identity invalidated"
			r.staleCgroupIDs[oldIno] = stale
		}
	}
	if len(r.staleCgroupIDs) > 2048 {
		for k := range r.staleCgroupIDs {
			delete(r.staleCgroupIDs, k)
			if len(r.staleCgroupIDs) <= 1024 {
				break
			}
		}
	}

	r.byContainerID = nextByID
	r.byCgroupID = nextByCgroup
	r.mu.Unlock()

	for _, upd := range newUpdates {
		select {
		case r.updatesChan <- upd:
		default:
		}
	}
	return nil
}

func (r *K8sResolver) retireMissingCgroupsLocked(cgSnap CgroupScanSnapshot) {
	for oldIno, oldRec := range r.byCgroupID {
		if _, ok := cgSnap.ByInode[oldIno]; !ok {
			stale := oldRec.Info
			stale.IsStale = true
			stale.AttributionConfidence = "stale"
			stale.AttributionNote = "cgroup directory removed during API outage; marked stale"
			r.staleCgroupIDs[oldIno] = stale
			delete(r.byCgroupID, oldIno)
			delete(r.byContainerID, oldRec.Info.ID)
		}
	}
}

// DetectSharedKernelNodes checks whether 2+ Kubernetes nodes report the same Linux kernel bootID.
func DetectSharedKernelNodes(nodes []NodeInfo) SharedKernelStatus {
	byBoot := make(map[string][]string)
	for _, n := range nodes {
		if n.BootID == "" {
			continue
		}
		byBoot[n.BootID] = append(byBoot[n.BootID], n.Name)
	}
	shared := make(map[string][]string)
	for bootID, list := range byBoot {
		if len(list) > 1 {
			shared[bootID] = list
		}
	}
	if len(shared) == 0 {
		return SharedKernelStatus{
			SharedKernelDetected: false,
			SharedBootIDs:        shared,
			Summary:              "distinct node kernels (dedicated boot_ids)",
		}
	}
	return SharedKernelStatus{
		SharedKernelDetected: true,
		SharedBootIDs:        shared,
		Summary:              fmt.Sprintf("shared kernel detected (%d node(s) share boot_id; enable node-cgroup scope or single-kernel collector to prevent duplicate tracepoint events)", len(nodes)),
	}
}

// ReadSelfCgroupInode returns the cgroup v2 inode of the current ContainerGuard process if readable.
func ReadSelfCgroupInode(cgroupRoot string) uint64 {
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, "::"); idx >= 0 {
			rel := strings.TrimPrefix(line[idx+2:], "/")
			target := filepath.Join(cgroupRoot, filepath.FromSlash(rel))
			stInfo, err := os.Stat(target)
			if err != nil {
				continue
			}
			if st, ok := stInfo.Sys().(*syscall.Stat_t); ok {
				return uint64(st.Ino)
			}
		}
	}
	return 0
}
