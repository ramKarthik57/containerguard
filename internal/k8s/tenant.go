package k8s

import (
	"fmt"
	"strings"
)

// TenantConfig defines explicit tenant mapping rules.
// Namespace names are never assumed to represent tenants unless explicitly configured
// via pod labels, namespace labels, or NamespaceMap.
type TenantConfig struct {
	PodLabelKeys       []string          `yaml:"pod_label_keys"`
	NamespaceLabelKeys []string          `yaml:"namespace_label_keys"`
	NamespaceMap       map[string]string `yaml:"namespace_map"`
}

// DefaultTenantConfig returns explicit label-driven defaults with no implicit namespace=tenant guessing.
func DefaultTenantConfig() TenantConfig {
	return TenantConfig{
		PodLabelKeys: []string{
			"containerguard.io/tenant",
			"tenant.containerguard.io/name",
		},
		NamespaceLabelKeys: []string{
			"containerguard.io/tenant",
			"tenant.containerguard.io/name",
		},
		NamespaceMap: map[string]string{},
	}
}

// TenantResolution describes the resolved tenant identity and provenance.
type TenantResolution struct {
	Tenant     string
	Source     string
	Confidence string
	Note       string
	Mapped     bool
}

// TenantMapper resolves explicit workload tenant identity without assuming namespace == tenant.
type TenantMapper struct {
	cfg TenantConfig
}

// NewTenantMapper creates a TenantMapper with normalized defaults.
func NewTenantMapper(cfg TenantConfig) *TenantMapper {
	def := DefaultTenantConfig()
	if len(cfg.PodLabelKeys) == 0 {
		cfg.PodLabelKeys = def.PodLabelKeys
	}
	if len(cfg.NamespaceLabelKeys) == 0 {
		cfg.NamespaceLabelKeys = def.NamespaceLabelKeys
	}
	if cfg.NamespaceMap == nil {
		cfg.NamespaceMap = make(map[string]string)
	}
	return &TenantMapper{cfg: cfg}
}

// Resolve computes explicit tenant attribution from pod labels, namespace labels, or configured namespace map.
func (m *TenantMapper) Resolve(podLabels map[string]string, namespace string, nsLabels map[string]string) TenantResolution {
	nsCandidate, nsSource := m.resolveNamespaceLevel(namespace, nsLabels)

	for _, key := range m.cfg.PodLabelKeys {
		if val := strings.TrimSpace(podLabels[key]); val != "" {
			res := TenantResolution{
				Tenant:     val,
				Source:     "pod_label:" + key,
				Confidence: "exact",
				Mapped:     true,
			}
			if nsCandidate != "" && nsCandidate != val {
				res.Note = fmt.Sprintf("pod_label (%s=%s) overrides namespace mapping (%s=%s)", key, val, nsSource, nsCandidate)
			}
			return res
		}
	}

	if nsCandidate != "" {
		return TenantResolution{
			Tenant:     nsCandidate,
			Source:     nsSource,
			Confidence: "high",
			Mapped:     true,
		}
	}

	return TenantResolution{
		Tenant:     "UNMAPPED",
		Source:     "unmapped",
		Confidence: "partial",
		Note:       "no explicit pod label, namespace label, or namespace_map entry matched; namespace name not assumed as tenant",
		Mapped:     false,
	}
}

func (m *TenantMapper) resolveNamespaceLevel(namespace string, nsLabels map[string]string) (string, string) {
	for _, key := range m.cfg.NamespaceLabelKeys {
		if val := strings.TrimSpace(nsLabels[key]); val != "" {
			return val, "namespace_label:" + key
		}
	}
	if val := strings.TrimSpace(m.cfg.NamespaceMap[namespace]); val != "" {
		return val, "namespace_map:" + namespace
	}
	return "", ""
}
