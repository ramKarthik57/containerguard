package k8s

import (
	"context"

	mobyclient "github.com/moby/moby/client"

	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/telemetry"
)

// HybridResolver combines Docker Engine attribution and Kubernetes/containerd attribution
// behind container.Resolver while preserving Docker-only behavior and host exclusion.
type HybridResolver struct {
	docker      *container.ContainerResolver
	k8s         *K8sResolver
	updatesChan chan container.MappingUpdate
}

// NewHybridResolver creates a unified resolver across Docker and Kubernetes runtimes.
func NewHybridResolver(ctx context.Context, docker *container.ContainerResolver, k8s *K8sResolver) *HybridResolver {
	hr := &HybridResolver{
		docker:      docker,
		k8s:         k8s,
		updatesChan: make(chan container.MappingUpdate, 512),
	}
	go hr.forwardUpdates(ctx)
	return hr
}

func (hr *HybridResolver) forwardUpdates(ctx context.Context) {
	var dCh, kCh <-chan container.MappingUpdate
	if hr.docker != nil {
		dCh = hr.docker.Updates()
	}
	if hr.k8s != nil {
		kCh = hr.k8s.Updates()
	}
	for dCh != nil || kCh != nil {
		select {
		case <-ctx.Done():
			return
		case upd, ok := <-dCh:
			if !ok {
				dCh = nil
				continue
			}
			if upd.Info.Runtime == "" {
				upd.Info.Runtime = "docker"
			}
			if upd.Info.AttributionSource == "" {
				upd.Info.AttributionSource = "docker_engine"
			}
			if upd.Info.AttributionConfidence == "" {
				upd.Info.AttributionConfidence = "exact"
			}
			select {
			case hr.updatesChan <- upd:
			default:
			}
		case upd, ok := <-kCh:
			if !ok {
				kCh = nil
				continue
			}
			select {
			case hr.updatesChan <- upd:
			default:
			}
		}
	}
}

// Updates implements container.Resolver.
func (hr *HybridResolver) Updates() <-chan container.MappingUpdate {
	return hr.updatesChan
}

// CanonicalContainers returns verified, currently fresh canonical workload targets across Kubernetes
// and standalone Docker runtimes (excluding kind node containers so pod resource usage is never double-counted).
func (hr *HybridResolver) CanonicalContainers() []container.ContainerInfo {
	var out []container.ContainerInfo
	var excludedDocker map[string]string
	var managedKindNodes map[string]bool

	if hr.k8s != nil {
		out = append(out, hr.k8s.CanonicalContainers()...)
		excludedDocker = hr.k8s.cfg.ExcludedKindNodeIDs
		managedKindNodes = hr.k8s.KnownNodeContainerIDs()
	}

	if hr.docker != nil {
		for _, dInfo := range hr.docker.ActiveContainers() {
			if excludedDocker != nil && excludedDocker[dInfo.ID] != "" {
				continue
			}
			if managedKindNodes != nil && managedKindNodes[dInfo.ID] {
				continue
			}
			out = append(out, dInfo)
		}
	}
	return out
}

// Resolve checks Kubernetes/host cgroup attribution alongside Docker Engine attribution.
func (hr *HybridResolver) Resolve(cgroupID uint64) (container.ContainerInfo, telemetry.AttributionState) {
	if hr.docker != nil {
		dInfo, dState := hr.docker.Resolve(cgroupID)
		switch dState {
		case telemetry.AttributionResolved:
			// Exclude kind node containers if configured in K8sResolver as external or managed nodes.
			if hr.k8s != nil && hr.k8s.cfg.IgnoreExternalClusters {
				if extName, excluded := hr.k8s.cfg.ExcludedKindNodeIDs[dInfo.ID]; excluded {
					return container.ContainerInfo{
						CgroupID:              cgroupID,
						CgroupPath:            dInfo.CgroupPath,
						AttributionSource:     "external_cluster_filter",
						AttributionConfidence: "filtered",
						AttributionNote:       "excluded non-target kind node container (" + extName + ")",
					}, telemetry.AttributionFilteredForeignNode
				}
			}
			if dInfo.Runtime == "" {
				dInfo.Runtime = "docker"
			}
			if dInfo.AttributionSource == "" {
				dInfo.AttributionSource = "docker_engine"
			}
			if dInfo.AttributionConfidence == "" {
				dInfo.AttributionConfidence = "exact"
			}
			return dInfo, telemetry.AttributionResolved

		case telemetry.AttributionStaleMapping:
			if dInfo.Runtime == "" {
				dInfo.Runtime = "docker"
			}
			if dInfo.AttributionSource == "" {
				dInfo.AttributionSource = "docker_engine"
			}
			if dInfo.AttributionConfidence == "" {
				dInfo.AttributionConfidence = "stale"
			}
			return dInfo, telemetry.AttributionStaleMapping

		case telemetry.AttributionHostConfirmed:
			if dInfo.Runtime == "" {
				dInfo.Runtime = "host"
			}
			if dInfo.AttributionSource == "" {
				dInfo.AttributionSource = "host_root_cgroup"
			}
			if dInfo.AttributionConfidence == "" {
				dInfo.AttributionConfidence = "exact"
			}
			return dInfo, telemetry.AttributionHostConfirmed
		}
	}

	if hr.k8s != nil {
		return hr.k8s.Resolve(cgroupID)
	}

	return container.ContainerInfo{}, telemetry.AttributionPending
}

// DetectExcludedKindNodes inspects running Docker containers via DockerEngineClient
// to locate kind node containers belonging to other Kubernetes clusters on the same host
// so their kernel telemetry is never mixed with the target cluster.
func DetectExcludedKindNodes(ctx context.Context, dockerClient container.DockerEngineClient, targetClusterName string) map[string]string {
	out := make(map[string]string)
	if dockerClient == nil {
		return out
	}
	list, err := dockerClient.ContainerList(ctx, mobyclient.ContainerListOptions{All: true})
	if err != nil {
		return out
	}
	for _, item := range list.Items {
		clusterName := item.Labels["io.x-k8s.kind.cluster"]
		if clusterName == "" {
			continue
		}
		if targetClusterName != "" && clusterName == targetClusterName {
			continue
		}
		out[item.ID] = clusterName
	}
	return out
}
