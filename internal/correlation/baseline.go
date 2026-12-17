package correlation

import (
	"math"
	"sort"
	"time"

	"cg-smoke-test/internal/resource"
)

// containerHistory holds a bounded chronological buffer of ResourceSamples for a single container_id.
// It handles out-of-order arrivals and prevents comparing incompatible generations across restarts/limits.
type containerHistory struct {
	ref     WorkloadRef
	samples []resource.ResourceSample
	limit   int
}

func newContainerHistory(limit int) *containerHistory {
	if limit <= 0 {
		limit = 120
	}
	return &containerHistory{
		limit:   limit,
		samples: make([]resource.ResourceSample, 0, limit),
	}
}

func (h *containerHistory) add(s resource.ResourceSample) {
	// Update identity ref from freshest sample
	h.ref = WorkloadRef{
		ContainerID:           s.ContainerID,
		ContainerName:         s.ContainerName,
		Namespace:             s.Namespace,
		PodName:               s.PodName,
		PodUID:                s.PodUID,
		NodeName:              s.NodeName,
		Tenant:                s.Tenant,
		TenantSource:          s.TenantSource,
		AttributionConfidence: s.AttributionConfidence,
		Generation:            s.Generation,
	}

	// Keep chronological order cleanly even if delayed/out-of-order records arrive
	idx := len(h.samples)
	for idx > 0 && h.samples[idx-1].Timestamp.After(s.Timestamp) {
		idx--
	}
	if idx > 0 && h.samples[idx-1].Timestamp.Equal(s.Timestamp) && h.samples[idx-1].SampleID == s.SampleID {
		return
	}
	h.samples = append(h.samples, resource.ResourceSample{})
	copy(h.samples[idx+1:], h.samples[idx:])
	h.samples[idx] = s

	if len(h.samples) > h.limit {
		excess := len(h.samples) - h.limit
		copy(h.samples, h.samples[excess:])
		h.samples = h.samples[:h.limit]
	}
}

// domainExtractor extracts the scalar measurement value for a validated eligible sample.
type domainExtractor func(s *resource.ResourceSample) float64

type windowStats struct {
	Mean             float64
	TimeWeightedMean float64
	StdDev           float64
	Peak             float64
	Eligible         int
	Excluded         int
	ExclusionReasons []string
	OnsetTime        time.Time // first sample strictly exceeding threshold (filled externally if needed)
	Values           []timedValue
	SampleIDs        []string
}

type timedValue struct {
	ts  time.Time
	dt  float64
	val float64
}

// computeWindowStats evaluates per-domain eligibility over [winStart, winEnd] using interval-overlap
// time-weighting for interval rates and unweighted averages for instantaneous gauges.
func computeWindowStats(
	samples []resource.ResourceSample,
	domain resource.MetricDomain,
	winStart, winEnd time.Time,
	refNow time.Time,
	maxAge time.Duration,
	expectedGen int,
	expectedCID string,
	requireInterval bool,
	isGauge bool,
	extract domainExtractor,
) windowStats {
	var st windowStats
	seenReason := make(map[string]bool)

	var weightedSum, totalOverlap float64
	var vals []float64

	for i := range samples {
		s := &samples[i]
		if s.Timestamp.IsZero() {
			continue
		}

		// Determine physical interval covered by this sample
		dt := s.IntervalSeconds
		if dt <= 0 {
			dt = 1.0
		}
		ivStart := s.Timestamp.Add(-time.Duration(dt * float64(time.Second)))
		ivEnd := s.Timestamp

		var overlap float64
		if isGauge {
			// Gauge belongs strictly if sample timestamp falls in [winStart, winEnd]
			if s.Timestamp.Before(winStart) || s.Timestamp.After(winEnd) {
				continue
			}
			overlap = 1.0
		} else {
			// Interval overlap between [ivStart, ivEnd] and [winStart, winEnd]
			ovStart := ivStart
			if winStart.After(ovStart) {
				ovStart = winStart
			}
			ovEnd := ivEnd
			if winEnd.Before(ovEnd) {
				ovEnd = winEnd
			}
			if !ovEnd.After(ovStart) {
				continue
			}
			overlap = ovEnd.Sub(ovStart).Seconds()
		}

		elig := resource.ValidateEligibility(s, domain, resource.EligibilityPolicy{
			Now:                  refNow,
			MaxAge:               maxAge,
			RequireValidInterval: requireInterval,
			ExpectedGeneration:   expectedGen,
			ExpectedContainerID:  expectedCID,
		})
		if !elig.Eligible {
			st.Excluded++
			if elig.Reason != "" && !seenReason[elig.Reason] {
				seenReason[elig.Reason] = true
				st.ExclusionReasons = append(st.ExclusionReasons, elig.Reason)
			}
			continue
		}

		v := extract(s)
		st.Eligible++
		if s.SampleID != "" {
			st.SampleIDs = append(st.SampleIDs, s.SampleID)
		}
		vals = append(vals, v)
		st.Values = append(st.Values, timedValue{ts: s.Timestamp, dt: dt, val: v})
		weightedSum += v * overlap
		totalOverlap += overlap
		if st.Eligible == 1 || v > st.Peak {
			st.Peak = v
		}
	}

	if st.Eligible == 0 {
		return st
	}

	var sum float64
	for _, v := range vals {
		sum += v
	}
	st.Mean = sum / float64(len(vals))
	if totalOverlap > 0 {
		st.TimeWeightedMean = weightedSum / totalOverlap
	} else {
		st.TimeWeightedMean = st.Mean
	}

	if len(vals) >= 2 {
		var sq float64
		for _, v := range vals {
			d := v - st.Mean
			sq += d * d
		}
		st.StdDev = math.Sqrt(sq / float64(len(vals)-1))
	}
	return st
}

// buildDeviation constructs an explainable MetricDeviation comparing pre-event baseline vs observation,
// plus optional post-event recovery statistics, avoiding zero-division and incompatible baselines.
func buildDeviation(
	subject string,
	samples []resource.ResourceSample,
	domain resource.MetricDomain,
	metricName, unit string,
	minBaseline int,
	floorStdDev float64,
	refNow time.Time,
	maxAge time.Duration,
	expectedGen int,
	expectedCID string,
	requireInterval, isGauge bool,
	w MeasurementWindow,
	extract domainExtractor,
) MetricDeviation {
	dev := MetricDeviation{
		Subject:    subject,
		Domain:     domain,
		MetricName: metricName,
		Unit:       unit,
	}

	pre := computeWindowStats(samples, domain, w.PreEventStart, w.PreEventEnd, refNow, maxAge, expectedGen, expectedCID, requireInterval, isGauge, extract)
	obs := computeWindowStats(samples, domain, w.ObservationStart, w.ObservationEnd, refNow, maxAge, expectedGen, expectedCID, requireInterval, isGauge, extract)

	dev.EligibleSamples = pre.Eligible + obs.Eligible
	dev.ExcludedSamples = pre.Excluded + obs.Excluded
	seenR := make(map[string]bool)
	for _, r := range append(pre.ExclusionReasons, obs.ExclusionReasons...) {
		if !seenR[r] {
			seenR[r] = true
			dev.ExclusionReasons = append(dev.ExclusionReasons, r)
		}
	}

	if pre.Eligible < minBaseline || obs.Eligible == 0 {
		dev.Valid = false
		return dev
	}

	dev.Valid = true
	dev.BaselineMean = pre.TimeWeightedMean
	dev.BaselineStdDev = pre.StdDev
	dev.ObservedMean = obs.TimeWeightedMean
	dev.PeakObserved = obs.Peak
	dev.AbsoluteDelta = dev.ObservedMean - dev.BaselineMean

	denomStd := pre.StdDev
	if denomStd < floorStdDev {
		denomStd = floorStdDev
	}
	dev.ZScore = (dev.ObservedMean - dev.BaselineMean) / denomStd

	denomBase := math.Abs(dev.BaselineMean)
	if denomBase < floorStdDev*0.1 {
		denomBase = floorStdDev * 0.1
	}
	if denomBase > 0 {
		dev.RatioToBaseline = dev.ObservedMean / denomBase
	}

	if w.RecoveryEnd.After(w.RecoveryStart) {
		rec := computeWindowStats(samples, domain, w.RecoveryStart, w.RecoveryEnd, refNow, maxAge, expectedGen, expectedCID, requireInterval, isGauge, extract)
		if rec.Eligible > 0 {
			rm := rec.TimeWeightedMean
			dev.PostRecoveryMean = &rm
		}
	}
	return dev
}

// sortStrings returns a deduplicated sorted slice of strings for deterministic output.
func sortStrings(in []string) []string {
	m := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if s != "" && !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
