package resource

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func classifyReadError(err error) (AvailabilityStatus, string) {
	if err == nil {
		return StatusAvailable, ""
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return StatusPermissionDenied, err.Error()
	}
	if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) {
		return StatusUnsupported, err.Error()
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return StatusUnavailable, err.Error()
	}
	return StatusError, err.Error()
}

// parseKVUint64LinesStrict parses "key uint64" cgroup files strictly, rejecting malformed lines or values.
func parseKVUint64LinesStrict(content string) (map[string]uint64, error) {
	out := make(map[string]uint64)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("malformed key-value line %q", line)
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid integer value for %q (%q): %w", fields[0], fields[1], err)
		}
		out[fields[0]] = v
	}
	return out, nil
}

// ParseCPUStat parses /sys/fs/cgroup/.../cpu.stat strictly, rejecting corrupted values and requiring usage_usec.
func ParseCPUStat(content string) (usage, user, system, nice, nrPeriods, nrThrottled, throttledUSec uint64, err error) {
	kv, err := parseKVUint64LinesStrict(content)
	if err != nil {
		return 0, 0, 0, 0, 0, 0, 0, fmt.Errorf("cpu.stat parse failure: %w", err)
	}
	if _, ok := kv["usage_usec"]; !ok {
		return 0, 0, 0, 0, 0, 0, 0, fmt.Errorf("cpu.stat missing required usage_usec")
	}
	return kv["usage_usec"], kv["user_usec"], kv["system_usec"], kv["nice_usec"],
		kv["nr_periods"], kv["nr_throttled"], kv["throttled_usec"], nil
}

// ParseCPUMax parses "max 100000" or "10000 100000" from cpu.max strictly.
func ParseCPUMax(content string) (quotaUSec int64, periodUSec uint64, unlimited bool, err error) {
	fields := strings.Fields(strings.TrimSpace(content))
	if len(fields) < 1 || len(fields) > 2 {
		return 0, 0, false, fmt.Errorf("malformed cpu.max %q", strings.TrimSpace(content))
	}
	period := uint64(100000)
	if len(fields) == 2 {
		p, pErr := strconv.ParseUint(fields[1], 10, 64)
		if pErr != nil || p == 0 {
			return 0, 0, false, fmt.Errorf("invalid cpu.max period %q", fields[1])
		}
		period = p
	}
	if fields[0] == "max" {
		return -1, period, true, nil
	}
	q, qErr := strconv.ParseInt(fields[0], 10, 64)
	if qErr != nil || q <= 0 {
		return 0, 0, false, fmt.Errorf("invalid cpu.max quota %q", fields[0])
	}
	return q, period, false, nil
}

// ParseSingleUint64OrMax parses memory.max, memory.high, memory.current, or cpu.weight strictly.
func ParseSingleUint64OrMax(content string) (val uint64, isMax bool, err error) {
	s := strings.TrimSpace(content)
	if s == "" {
		return 0, false, fmt.Errorf("empty value")
	}
	if s == "max" {
		return 0, true, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("invalid uint64 value %q: %w", s, err)
	}
	return v, false, nil
}

func validDeviceID(dev string) bool {
	parts := strings.Split(dev, ":")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := strconv.ParseUint(p, 10, 32); err != nil {
			return false
		}
	}
	return true
}

// ParseIOStat parses cgroup v2 io.stat lines strictly (`major:minor k=v ...`).
// Empty io.stat cleanly represents an active container that has issued zero block I/O operations yet.
func ParseIOStat(content string) ([]IODeviceStat, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, nil
	}
	var out []IODeviceStat
	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !validDeviceID(fields[0]) {
			return nil, fmt.Errorf("malformed io.stat line %q", line)
		}
		st := IODeviceStat{Device: fields[0]}
		for _, tok := range fields[1:] {
			parts := strings.SplitN(tok, "=", 2)
			if len(parts) != 2 || parts[0] == "" {
				return nil, fmt.Errorf("malformed io.stat token %q on device %s", tok, fields[0])
			}
			v, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid io.stat integer for %s.%s (%q): %w", fields[0], parts[0], parts[1], err)
			}
			switch parts[0] {
			case "rbytes":
				st.RBytes = v
			case "wbytes":
				st.WBytes = v
			case "rios":
				st.RIOs = v
			case "wios":
				st.WIOS = v
			case "dbytes":
				st.DBytes = v
			case "dios":
				st.DIOS = v
			}
		}
		out = append(out, st)
	}
	return out, nil
}

// ParseIOMax parses cgroup v2 io.max lines strictly (`major:minor rbps=... wbps=...`).
func ParseIOMax(content string) ([]IODeviceLimit, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, nil
	}
	var out []IODeviceLimit
	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !validDeviceID(fields[0]) {
			return nil, fmt.Errorf("malformed io.max line %q", line)
		}
		lim := IODeviceLimit{Device: fields[0]}
		for _, tok := range fields[1:] {
			parts := strings.SplitN(tok, "=", 2)
			if len(parts) != 2 || parts[0] == "" {
				return nil, fmt.Errorf("malformed io.max token %q on device %s", tok, fields[0])
			}
			valStr := parts[1]
			isMax := (valStr == "max")
			var val uint64
			if !isMax {
				parsed, err := strconv.ParseUint(valStr, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("invalid io.max integer %q: %w", tok, err)
				}
				val = parsed
			}
			switch parts[0] {
			case "rbps":
				lim.RBps = val
				lim.UnlimitedRBps = isMax
			case "wbps":
				lim.WBps = val
				lim.UnlimitedWBps = isMax
			case "riops":
				lim.RIOPs = val
			case "wiops":
				lim.WIOPs = val
			}
		}
		out = append(out, lim)
	}
	return out, nil
}

func parseNonNegativeFiniteFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, fmt.Errorf("non-finite or negative PSI average %q", s)
	}
	return v, nil
}

// ParsePSI parses Linux PSI files (cpu.pressure, memory.pressure, io.pressure) strictly.
// Rejects non-finite, negative, or unparseable numbers, and requires all standard PSI fields per line.
// Empty content returns StatusUnsupported without fabricating zero values.
func ParsePSI(content string) (PSIMetrics, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return PSIMetrics{Status: StatusUnsupported, ErrorNote: "empty pressure file"}, nil
	}
	res := PSIMetrics{Status: StatusAvailable}
	parsedAny := false
	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return PSIMetrics{Status: StatusError, ErrorNote: "incomplete PSI line: " + line}, fmt.Errorf("incomplete PSI line %q", line)
		}
		kind := fields[0]
		if kind != "some" && kind != "full" {
			return PSIMetrics{Status: StatusError, ErrorNote: "unknown PSI record type: " + kind}, fmt.Errorf("unknown PSI record type %q", kind)
		}
		win := &PSIWindow{}
		var seenAvg10, seenAvg60, seenAvg300, seenTotal bool
		for _, tok := range fields[1:] {
			parts := strings.SplitN(tok, "=", 2)
			if len(parts) != 2 {
				return PSIMetrics{Status: StatusError, ErrorNote: "malformed PSI field: " + tok}, fmt.Errorf("malformed PSI token %q", tok)
			}
			switch parts[0] {
			case "avg10":
				v, err := parseNonNegativeFiniteFloat(parts[1])
				if err != nil {
					return PSIMetrics{Status: StatusError, ErrorNote: err.Error()}, err
				}
				win.Avg10 = v
				seenAvg10 = true
			case "avg60":
				v, err := parseNonNegativeFiniteFloat(parts[1])
				if err != nil {
					return PSIMetrics{Status: StatusError, ErrorNote: err.Error()}, err
				}
				win.Avg60 = v
				seenAvg60 = true
			case "avg300":
				v, err := parseNonNegativeFiniteFloat(parts[1])
				if err != nil {
					return PSIMetrics{Status: StatusError, ErrorNote: err.Error()}, err
				}
				win.Avg300 = v
				seenAvg300 = true
			case "total":
				v, err := strconv.ParseUint(parts[1], 10, 64)
				if err != nil {
					return PSIMetrics{Status: StatusError, ErrorNote: "invalid PSI total: " + err.Error()}, err
				}
				win.TotalUSec = v
				seenTotal = true
			default:
				return PSIMetrics{Status: StatusError, ErrorNote: "unexpected PSI key: " + parts[0]}, fmt.Errorf("unexpected PSI key %q", parts[0])
			}
		}
		if !seenAvg10 || !seenAvg60 || !seenAvg300 || !seenTotal {
			return PSIMetrics{Status: StatusError, ErrorNote: "missing required avg/total PSI keys"}, fmt.Errorf("missing required PSI keys in %q", line)
		}
		parsedAny = true
		if kind == "some" {
			res.Some = win
		} else {
			res.Full = win
		}
	}
	if !parsedAny {
		return PSIMetrics{Status: StatusError, ErrorNote: "no recognizable some/full PSI records"}, fmt.Errorf("invalid PSI content")
	}
	return res, nil
}
