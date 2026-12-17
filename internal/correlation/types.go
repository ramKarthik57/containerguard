package correlation

import (
	"time"

	"cg-smoke-test/internal/resource"
)

// ImpactClassification distinguishes relationship evidence conservatively without conflating
// temporal coincidence or heuristic scores with proof of maliciousness or causality.
type ImpactClassification string

const (
	ClassSameTenantActivity             ImpactClassification = "same_tenant_activity"
	ClassPotentialResourceContention    ImpactClassification = "potential_resource_contention"
	ClassCrossTenantTemporalAssociation ImpactClassification = "cross_tenant_temporal_association"
	ClassInsufficientEvidence           ImpactClassification = "insufficient_evidence"
	ClassUnrelatedOrIndependent         ImpactClassification = "unrelated_or_independent"
)

// ConfidenceLevel is a categorical qualitative confidence tier (never a calibrated probability).
type ConfidenceLevel string

const (
	ConfidenceLow    ConfidenceLevel = "low"
	ConfidenceMedium ConfidenceLevel = "medium"
	ConfidenceHigh   ConfidenceLevel = "high"
)

// WindowState represents the maturity of the correlation measurement window.
type WindowState string

const (
	WindowPreliminary         WindowState = "preliminary"
	WindowObservationComplete WindowState = "observation_complete"
	WindowFinalized           WindowState = "finalized"
	WindowIncompleteShutdown  WindowState = "incomplete_shutdown"
)

// RecoveryStatus explicitly tracks whether post-event recovery was measured.
type RecoveryStatus string

const (
	RecoveryUnknown     RecoveryStatus = "unknown"
	RecoveryIncomplete  RecoveryStatus = "incomplete"
	RecoveryObserved    RecoveryStatus = "observed"
	RecoveryNotObserved RecoveryStatus = "not_observed"
)

// Config configures the Gate G3 read-only cross-tenant correlation engine.
type Config struct {
	Enabled               bool
	RunID                 string
	PreEventWindow        time.Duration
	ObservationWindow     time.Duration
	PostEventWindow       time.Duration
	LateArrivalGrace      time.Duration
	MinBaselineSamples    int
	MinObservationSamples int
	MinRecoverySamples    int
	BaselineHistoryLimit  int
	MaxSampleAge          time.Duration
	EvalInterval          time.Duration
	ZScoreThreshold       float64
	IORatioThreshold      float64
	PSIThresholdPct       float64
	ScoreThreshold        float64
	SharedHostKernel      bool
	SharedBlockDevice     bool
}

// DefaultConfig returns bounded, conservative Gate G3 correlation defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:               true,
		PreEventWindow:        10 * time.Second,
		ObservationWindow:     6 * time.Second,
		PostEventWindow:       6 * time.Second,
		LateArrivalGrace:      1 * time.Second,
		MinBaselineSamples:    3,
		MinObservationSamples: 2,
		MinRecoverySamples:    2,
		BaselineHistoryLimit:  120,
		MaxSampleAge:          30 * time.Second,
		EvalInterval:          1 * time.Second,
		ZScoreThreshold:       2.5,
		IORatioThreshold:      3.0,
		PSIThresholdPct:       5.0,
		ScoreThreshold:        0.45,
		SharedHostKernel:      true,
		SharedBlockDevice:     true,
	}
}

// WorkloadRef records verified workload and tenant attribution provenance.
type WorkloadRef struct {
	ContainerID           string `json:"container_id"`
	ContainerName         string `json:"container_name"`
	Namespace             string `json:"namespace,omitempty"`
	PodName               string `json:"pod_name,omitempty"`
	PodUID                string `json:"pod_uid,omitempty"`
	NodeName              string `json:"node_name,omitempty"`
	Tenant                string `json:"tenant,omitempty"`
	TenantSource          string `json:"tenant_source,omitempty"`
	AttributionConfidence string `json:"attribution_confidence,omitempty"`
	Generation            int    `json:"generation"`
}

// MetricDeviation captures baseline-to-observation change and explicit eligibility counts for one metric.
type MetricDeviation struct {
	Subject          string                `json:"subject"` // "source" or "affected"
	Domain           resource.MetricDomain `json:"domain"`
	MetricName       string                `json:"metric_name"`
	Unit             string                `json:"unit"`
	BaselineMean     float64               `json:"baseline_mean"`
	BaselineStdDev   float64               `json:"baseline_stddev"`
	ObservedMean     float64               `json:"observed_mean"`
	PeakObserved     float64               `json:"peak_observed"`
	PostRecoveryMean *float64              `json:"post_recovery_mean,omitempty"`
	AbsoluteDelta    float64               `json:"absolute_delta"`
	ZScore           float64               `json:"z_score"`
	RatioToBaseline  float64               `json:"ratio_to_baseline"`
	EligibleSamples  int                   `json:"eligible_samples"`
	ExcludedSamples  int                   `json:"excluded_samples"`
	ExclusionReasons []string              `json:"exclusion_reasons,omitempty"`
	Valid            bool                  `json:"valid"`
}

// MeasurementWindow records the pre-event, observation, and post-event windows evaluated.
type MeasurementWindow struct {
	PreEventStart       time.Time `json:"pre_event_start"`
	PreEventEnd         time.Time `json:"pre_event_end"`
	ObservationStart    time.Time `json:"observation_start"`
	ObservationEnd      time.Time `json:"observation_end"`
	RecoveryStart       time.Time `json:"recovery_start"`
	RecoveryEnd         time.Time `json:"recovery_end"`
	EffectivePreSamples int       `json:"effective_pre_samples"`
	EffectiveObsSamples int       `json:"effective_obs_samples"`
	EffectiveRecSamples int       `json:"effective_rec_samples"`
	CompletenessRatio   float64   `json:"completeness_ratio"`
}

// CorrelationRecord is one explainable, audit-only cross-tenant impact assessment record.
type CorrelationRecord struct {
	CorrelationID        string               `json:"correlation_id"`
	RunID                string               `json:"run_id"`
	Sequence             uint64               `json:"sequence"`
	Timestamp            time.Time            `json:"timestamp"`
	Classification       ImpactClassification `json:"classification"`
	Confidence           ConfidenceLevel      `json:"confidence"`
	HeuristicImpactIndex float64              `json:"heuristic_impact_index"` // Non-probabilistic bounded [0,1] index
	ScoreFormulaNote     string               `json:"score_formula_note"`

	Source   WorkloadRef `json:"source"`
	Affected WorkloadRef `json:"affected"`

	SharedNode        bool     `json:"shared_node"`
	SharedHostKernel  bool     `json:"shared_host_kernel"`
	SharedBlockDevice bool     `json:"shared_block_device"`
	SharedAxes        []string `json:"shared_axes,omitempty"`

	SourcePrecedesAffected    bool           `json:"source_precedes_affected"`
	RecoveryObserved          bool           `json:"recovery_observed"`
	WindowState               WindowState    `json:"window_state"`
	RecoveryStatus            RecoveryStatus `json:"recovery_status"`
	SourceHypothesis          string         `json:"source_hypothesis"`
	TargetAttributionEligible bool           `json:"target_attribution_eligible"`
	TriggerKind               string         `json:"trigger_kind"` // "security_alert", "exec_event", "resource_anomaly"
	TriggerEventSeq           uint64         `json:"trigger_event_seq,omitempty"`
	TriggerAlertID            string         `json:"trigger_alert_id,omitempty"`
	TriggerRuleID             string         `json:"trigger_rule_id,omitempty"`
	TriggerExecPath           string         `json:"trigger_exec_path,omitempty"`
	TriggerTimestamp          time.Time      `json:"trigger_timestamp"`

	Window                  MeasurementWindow  `json:"window"`
	Deviations              []MetricDeviation  `json:"deviations"`
	SourceSampleIDs         []string           `json:"source_sample_ids,omitempty"`
	AffectedSampleIDs       []string           `json:"affected_sample_ids,omitempty"`
	ScoreBreakdown          map[string]float64 `json:"score_breakdown"`
	EvidenceSummary         string             `json:"evidence_summary"`
	AlternativeExplanations []string           `json:"alternative_explanations"`
	Limitations             []string           `json:"limitations"`
	Mode                    string             `json:"mode"` // Always "audit" in Gate G3
	EvalDurationUSec        int64              `json:"eval_duration_usec"`
}

// EngineAccounting tracks correlation throughput, latency, queue health, and persistence errors.
type EngineAccounting struct {
	SamplesIngested       uint64 `json:"samples_ingested"`
	EventsIngested        uint64 `json:"events_ingested"`
	AlertsIngested        uint64 `json:"alerts_ingested"`
	TriggersEvaluated     uint64 `json:"triggers_evaluated"`
	CorrelationsEmitted   uint64 `json:"correlations_emitted"`
	QueueDrops            uint64 `json:"queue_drops"`
	DuplicateCollisions   uint64 `json:"duplicate_collisions"`
	PersistenceFailures   uint64 `json:"persistence_failures"`
	SplitWriteInvalidated bool   `json:"split_write_invalidated"`
	LastEvalDurationUSec  int64  `json:"last_eval_duration_usec"`
	AvgEvalDurationUSec   int64  `json:"avg_eval_duration_usec"`
}

// Sink persists CorrelationRecords cleanly and exclusively.
type Sink interface {
	WriteCorrelation(rec *CorrelationRecord) error
}
