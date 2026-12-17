package k8s

import (
	"fmt"
	"strings"
)

// TenantConfig defines administrator-controlled tenant mapping rules.
// Authority order:
//  1. Explicit administrator NamespaceMap (highest trust; policy/config-controlled)
//  2. Cluster-admin Namespace labels (NamespaceLabelKeys)
//  3. Workload Pod labels (PodLabelKeys) — treated as untrusted advisory labels by default;
//     pod labels NEVER override admin namespace mappings or namespace labels.
type TenantConfig struct {
	PodLabelKeys          []string          `yaml:"pod_label_keys"`
	NamespaceLabelKeys    []string          `yaml:"namespace_label_keys"`
	NamespaceMap          map[string]string `yaml:"namespace_map"`
	AllowPodLabelFallback bool              `yaml:"allow_pod_label_fallback"` // Optional fallback only when namespace has no admin mapping
}

// DefaultTenantConfig returns strict administrator-controlled defaults with no untrusted pod override
// and no implicit namespace-name-as-tenant assumption.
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
		NamespaceMap:          map[string]string{},
		AllowPodLabelFallback: false,
	}
}

// TenantResolution describes the resolved tenant identity and provenance.
type TenantResolution struct {
	Tenant     string
	Source     string
	Confidence string
	Note       string
	Mapped     bool
	Conflicted bool
}

// TenantMapper resolves explicit workload tenant identity using administrator-controlled authority.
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

// Resolve computes tenant attribution conservatively:
//   - Conflicting admin signals (admin map vs namespace label, or multiple namespace label keys) fail closed as CONFLICT.
//   - Conflicting pod labels never override administrator-controlled namespace mappings; they are rejected and recorded in provenance.
//   - Pod-only labels without admin namespace authority are rejected unless AllowPodLabelFallback is explicitly enabled.
func (m *TenantMapper) Resolve(podLabels map[string]string, namespace string, nsLabels map[string]string) TenantResolution {
	mapVal := strings.TrimSpace(m.cfg.NamespaceMap[namespace])
	nsVal, nsKey, nsInternalConflict := m.resolveNamespaceLabels(nsLabels)
	podVal, podKey, podInternalConflict := m.resolvePodLabels(podLabels)

	if nsInternalConflict != "" {
		return TenantResolution{
			Tenant:     "CONFLICT",
			Source:     "conflicted_namespace_labels",
			Confidence: "conflicted",
			Note:       nsInternalConflict,
			Mapped:     false,
			Conflicted: true,
		}
	}

	if mapVal != "" && nsVal != "" && mapVal != nsVal {
		return TenantResolution{
			Tenant:     "CONFLICT",
			Source:     fmt.Sprintf("conflict:admin_namespace_map(%s=%s)!=namespace_label(%s=%s)", namespace, mapVal, nsKey, nsVal),
			Confidence: "conflicted",
			Note:       fmt.Sprintf("admin namespace_map (%s) disagrees with namespace label (%s=%s); refusing ambiguous tenant assignment", mapVal, nsKey, nsVal),
			Mapped:     false,
			Conflicted: true,
		}
	}

	// Determine authoritative admin-controlled tenant (NamespaceMap > NamespaceLabel)
	adminTenant := ""
	adminSource := ""
	adminConf := ""
	switch {
	case mapVal != "":
		adminTenant = mapVal
		adminSource = "admin_namespace_map:" + namespace
		adminConf = "exact"
	case nsVal != "":
		adminTenant = nsVal
		adminSource = "namespace_label:" + nsKey
		adminConf = "high"
	}

	if adminTenant != "" {
		note := ""
		conf := adminConf
		src := adminSource
		conflicted := false
		if podInternalConflict != "" {
			conf = "conflicted"
			conflicted = true
			src += "+untrusted_pod_label_conflict_rejected"
			note = podInternalConflict + "; retained administrator tenant " + adminTenant
		} else if podVal != "" && podVal != adminTenant {
			conf = "conflicted"
			conflicted = true
			src += "+untrusted_pod_label_conflict_rejected"
			note = fmt.Sprintf("untrusted pod label (%s=%s) conflicted with authoritative %s (%s); pod override rejected", podKey, podVal, adminSource, adminTenant)
		} else if podVal != "" && podVal == adminTenant {
			note = fmt.Sprintf("corroborated by pod label %s=%s", podKey, podVal)
		}
		return TenantResolution{
			Tenant:     adminTenant,
			Source:     src,
			Confidence: conf,
			Note:       note,
			Mapped:     true,
			Conflicted: conflicted,
		}
	}

	// No admin-controlled namespace mapping exists: inspect pod labels conservatively.
	if podInternalConflict != "" {
		return TenantResolution{
			Tenant:     "UNMAPPED",
			Source:     "untrusted_conflicting_pod_labels_rejected",
			Confidence: "conflicted",
			Note:       podInternalConflict + "; pod labels ignored",
			Mapped:     false,
			Conflicted: true,
		}
	}

	if podVal != "" {
		if m.cfg.AllowPodLabelFallback {
			return TenantResolution{
				Tenant:     podVal,
				Source:     "pod_label_fallback:" + podKey,
				Confidence: "low",
				Note:       "fallback allowed by operator policy (no admin namespace mapping present)",
				Mapped:     true,
			}
		}
		return TenantResolution{
			Tenant:     "UNMAPPED",
			Source:     fmt.Sprintf("untrusted_pod_label_ignored:%s=%s", podKey, podVal),
			Confidence: "untrusted",
			Note:       fmt.Sprintf("workload pod label (%s=%s) is not accepted without administrator namespace mapping or allow_pod_label_fallback=true", podKey, podVal),
			Mapped:     false,
		}
	}

	return TenantResolution{
		Tenant:     "UNMAPPED",
		Source:     "unmapped",
		Confidence: "partial",
		Note:       "no admin namespace_map, namespace label, or trusted fallback matched; namespace name not assumed as tenant",
		Mapped:     false,
	}
}

func (m *TenantMapper) resolveNamespaceLabels(nsLabels map[string]string) (val, key, conflictNote string) {
	return pickConsistentLabel(nsLabels, m.cfg.NamespaceLabelKeys, "namespace label")
}

func (m *TenantMapper) resolvePodLabels(podLabels map[string]string) (val, key, conflictNote string) {
	return pickConsistentLabel(podLabels, m.cfg.PodLabelKeys, "pod label")
}

func pickConsistentLabel(labels map[string]string, keys []string, kind string) (val, firstKey, conflictNote string) {
	for _, k := range keys {
		v := strings.TrimSpace(labels[k])
		if v == "" {
			continue
		}
		if val == "" {
			val = v
			firstKey = k
			continue
		}
		if v != val {
			return "", "", fmt.Sprintf("conflicting %s values (%s=%s vs %s=%s)", kind, firstKey, val, k, v)
		}
	}
	return val, firstKey, ""
}
