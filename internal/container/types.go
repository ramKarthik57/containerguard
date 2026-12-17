package container

import (
	"context"
	"time"

	"cg-smoke-test/internal/telemetry"

	dockevents "github.com/moby/moby/api/types/events"
	mobyclient "github.com/moby/moby/client"
)

// ContainerInfo encapsulates container identity and metadata across Docker and Kubernetes runtimes.
type ContainerInfo struct {
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	Image                 string    `json:"image"`
	InitPID               int       `json:"init_pid"`
	CgroupPath            string    `json:"cgroup_path"`
	CgroupID              uint64    `json:"cgroup_id"`
	CreatedAt             time.Time `json:"created_at"`
	IsStale               bool      `json:"is_stale,omitempty"`
	Runtime               string    `json:"runtime,omitempty"`
	NodeName              string    `json:"node_name,omitempty"`
	Namespace             string    `json:"namespace,omitempty"`
	PodName               string    `json:"pod_name,omitempty"`
	PodUID                string    `json:"pod_uid,omitempty"`
	Tenant                string    `json:"tenant,omitempty"`
	TenantSource          string    `json:"tenant_source,omitempty"`
	AttributionSource     string    `json:"attribution_source,omitempty"`
	AttributionConfidence string    `json:"attribution_confidence,omitempty"`
	AttributionNote       string    `json:"attribution_note,omitempty"`
	KindNodeContainerID   string    `json:"kind_node_container_id,omitempty"`
}

// Resolver abstracts cgroup-to-workload attribution for single-runtime or multi-runtime collectors.
type Resolver interface {
	Resolve(cgroupID uint64) (ContainerInfo, telemetry.AttributionState)
	Updates() <-chan MappingUpdate
}

// DockerEngineClient abstracts Docker operations for production and mock testing.
type DockerEngineClient interface {
	ContainerInspect(ctx context.Context, containerID string, options mobyclient.ContainerInspectOptions) (mobyclient.ContainerInspectResult, error)
	ContainerList(ctx context.Context, options mobyclient.ContainerListOptions) (mobyclient.ContainerListResult, error)
	Events(ctx context.Context, options mobyclient.EventsListOptions) mobyclient.EventsResult
	Close() error
}

// Ensure the moby client satisfies DockerEngineClient.
var _ DockerEngineClient = (*mobyclient.Client)(nil)

// MappingUpdate represents an update notification when a container mapping changes.
type MappingUpdate struct {
	ContainerID string
	CgroupID    uint64
	Action      dockevents.Action
	Info        ContainerInfo
}
