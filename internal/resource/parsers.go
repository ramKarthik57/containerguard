package resource

import (
	"errors"
	"fmt"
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

func parseKVUint64Lines(content string) map[string]uint64 {
	out := make(map[string]uint64)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			out[fields[0]] = v
		}
	}
	return out
}

// ParseCPUStat parses /sys/fs/cgroup/.../cpu.stat content cleanly.
func ParseCPUStat(content string) (usage, user, system, nice, nrPeriods, nrThrottled, throttledUSec uint64, err error) {
	kv := parseKVUint64Lines(content)
	if _, ok := kv["usage_usec"]; !ok {
		return 0, 0, 0, 0, 0, 0, 0, fmt.Errorf("cpu.stat missing usage_usec")
	}
	return kv["usage_usec"], kv["user_usec"], kv["system_usec"], kv["nice_usec"],
		kv["nr_periods"], kv["nr_throttled"], kv["throttled_usec"], nil
}

// ParseCPUMax parses "max 100000" or "10000 100000" from cpu.max.
func ParseCPUMax(content string) (quotaUSec int64, periodUSec uint64, unlimited bool, err error) {
	fields := strings.Fields(strings.TrimSpace(content))
	if len(fields) < 1 {
		return 0, 0, false, fmt.Errorf("empty cpu.max")
	}
	period := uint64(100000)
	if len(fields) >= 2 {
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

// ParseSingleUint64OrMax parses memory.max, memory.high, memory.current, or cpu.weight.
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

// ParseIOStat parses cgroup v2 io.stat lines (`major:minor k=v ...`).
func ParseIOStat(content string) ([]IODeviceStat, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, nil
	}
	var out []IODeviceStat
	for _, line := range strings.Split(trimmed, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		st := IODeviceStat{Device: fields[0]}
		for _, tok := range fields[1:] {
			parts := strings.SplitN(tok, "=", 2)
			if len(parts) != 2 {
				continue
			}
			v, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil {
				continue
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

// ParseIOMax parses cgroup v2 io.max lines (`major:minor rbps=... wbps=...`).
func ParseIOMax(content string) ([]IODeviceLimit, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, nil
	}
	var out []IODeviceLimit
	for _, line := range strings.Split(trimmed, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		lim := IODeviceLimit{Device: fields[0]}
		for _, tok := range fields[1:] {
			parts := strings.SplitN(tok, "=", 2)
			if len(parts) != 2 {
				continue
			}
			valStr := parts[1]
			isMax := (valStr == "max")
			var val uint64
			if !isMax {
				parsed, err := strconv.ParseUint(valStr, 10, 64)
				if err != nil {
					continue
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

// ParsePSI parses Linux PSI files (cpu.pressure, memory.pressure, io.pressure).
// Valid zero pressure ("avg10=0.00 ... total=0") returns StatusAvailable cleanly.
// Unsupported / missing lines return StatusUnsupported without fabricating numbers.
func ParsePSI(content string) (PSIMetrics, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return PSIMetrics{Status: StatusUnsupported, ErrorNote: "empty pressure file"}, nil
	}
	res := PSIMetrics{Status: StatusAvailable}
	parsedAny := false
	for _, line := range strings.Split(trimmed, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kind := fields[0]
		if kind != "some" && kind != "full" {
			continue
		}
		win := &PSIWindow{}
		for _, tok := range fields[1:] {
			parts := strings.SplitN(tok, "=", 2)
			if len(parts) != 2 {
				continue
			}
			switch parts[0] {
			case "avg10":
				win.Avg10, _ = strconv.ParseFloat(parts[1], 64)
			case "avg60":
				win.Avg60, _ = strconv.ParseFloat(parts[1], 64)
			case "avg300":
				win.Avg300, _ = strconv.ParseFloat(parts[1], 64)
			case "total":
				win.TotalUSec, _ = strconv.ParseUint(parts[1], 10, 64)
			}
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
