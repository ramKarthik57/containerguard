package resource

import "testing"

func TestParseCPUStatMaxAndWeight(t *testing.T) {
	raw := "usage_usec 82201\nuser_usec 36990\nsystem_usec 45211\nnice_usec 0\nnr_periods 10\nnr_throttled 6\nthrottled_usec 178633\n"
	u, us, sy, n, np, nt, th, err := ParseCPUStat(raw)
	if err != nil {
		t.Fatalf("ParseCPUStat unexpected error: %v", err)
	}
	if u != 82201 || us != 36990 || sy != 45211 || n != 0 || np != 10 || nt != 6 || th != 178633 {
		t.Fatalf("unexpected ParseCPUStat output: %d %d %d %d %d %d %d", u, us, sy, n, np, nt, th)
	}
	if _, _, _, _, _, _, _, err := ParseCPUStat("user_usec 10\n"); err == nil {
		t.Fatalf("expected error when usage_usec missing")
	}

	q, p, unlim, err := ParseCPUMax("10000 100000\n")
	if err != nil || unlim || q != 10000 || p != 100000 {
		t.Fatalf("unexpected limited cpu.max parse: q=%d p=%d unlim=%v err=%v", q, p, unlim, err)
	}

	q2, p2, unlim2, err := ParseCPUMax("max 100000\n")
	if err != nil || !unlim2 || q2 != -1 || p2 != 100000 {
		t.Fatalf("unexpected unlimited cpu.max parse: q=%d p=%d unlim=%v err=%v", q2, p2, unlim2, err)
	}

	val, isMax, err := ParseSingleUint64OrMax("max\n")
	if err != nil || !isMax || val != 0 {
		t.Fatalf("expected max=true: %d %v %v", val, isMax, err)
	}
	val2, isMax2, err := ParseSingleUint64OrMax("67108864\n")
	if err != nil || isMax2 || val2 != 67108864 {
		t.Fatalf("expected 67108864: %d %v %v", val2, isMax2, err)
	}
}

func TestParseIOStatAndIOMax(t *testing.T) {
	raw := "8:48 rbytes=5484544 wbytes=4096 rios=31 wios=1 dbytes=0 dios=0\n259:0 rbytes=1024 wbytes=2048 rios=2 wios=4 dbytes=0 dios=0\n"
	devs, err := ParseIOStat(raw)
	if err != nil || len(devs) != 2 {
		t.Fatalf("expected 2 devices, got %d err=%v", len(devs), err)
	}
	if devs[0].Device != "8:48" || devs[0].RBytes != 5484544 || devs[0].WBytes != 4096 || devs[0].RIOs != 31 || devs[0].WIOS != 1 {
		t.Fatalf("unexpected device 0: %+v", devs[0])
	}
	if devs[1].Device != "259:0" || devs[1].WBytes != 2048 || devs[1].WIOS != 4 {
		t.Fatalf("unexpected device 1: %+v", devs[1])
	}

	emptyDevs, err := ParseIOStat("\n")
	if err != nil || len(emptyDevs) != 0 {
		t.Fatalf("expected empty io.stat cleanly, got %+v err=%v", emptyDevs, err)
	}

	lims, err := ParseIOMax("8:48 rbps=1048576 wbps=max riops=100 wiops=200\n")
	if err != nil || len(lims) != 1 || lims[0].RBps != 1048576 || !lims[0].UnlimitedWBps || lims[0].RIOPs != 100 || lims[0].WIOPs != 200 {
		t.Fatalf("unexpected io.max parse: %+v err=%v", lims, err)
	}
}

func TestParsePSIDistinguishesZeroFromUnsupported(t *testing.T) {
	zeroPSI := "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	z, err := ParsePSI(zeroPSI)
	if err != nil || z.Status != StatusAvailable || z.Some == nil || z.Full == nil || z.Some.TotalUSec != 0 || z.Some.Avg10 != 0.0 {
		t.Fatalf("valid zero PSI must be StatusAvailable, got %+v err=%v", z, err)
	}

	activePSI := "some avg10=12.50 avg60=5.25 avg300=1.00 total=256611\n"
	a, err := ParsePSI(activePSI)
	if err != nil || a.Status != StatusAvailable || a.Some == nil || a.Some.Avg10 != 12.5 || a.Some.TotalUSec != 256611 || a.Full != nil {
		t.Fatalf("expected available some-only PSI without fabricated full, got %+v err=%v", a, err)
	}

	unsup, err := ParsePSI("  \n")
	if err != nil || unsup.Status != StatusUnsupported || unsup.Some != nil {
		t.Fatalf("empty pressure file must be StatusUnsupported with nil windows, got %+v err=%v", unsup, err)
	}
}

func TestParseMalformedAndNonFiniteInputsRejected(t *testing.T) {
	if _, _, _, _, _, _, _, err := ParseCPUStat("usage_usec 100\nnr_throttled notanumber\n"); err == nil {
		t.Fatalf("expected ParseCPUStat to reject malformed integer value")
	}
	if _, _, _, err := ParseCPUMax("10000 0\n"); err == nil {
		t.Fatalf("expected ParseCPUMax to reject zero period")
	}
	if _, err := ParseIOStat("baddev wbytes=100\n"); err == nil {
		t.Fatalf("expected ParseIOStat to reject invalid device identifier")
	}
	if _, err := ParseIOStat("8:48 wbytes=abc\n"); err == nil {
		t.Fatalf("expected ParseIOStat to reject non-numeric io.stat counter")
	}
	if _, err := ParseIOMax("8:48 rbps=bad\n"); err == nil {
		t.Fatalf("expected ParseIOMax to reject non-numeric io.max limit")
	}
	for _, badPSI := range []string{
		"some avg10=NaN avg60=0.00 avg300=0.00 total=0\n",
		"some avg10=+Inf avg60=0.00 avg300=0.00 total=0\n",
		"some avg10=-1.00 avg60=0.00 avg300=0.00 total=0\n",
		"some avg10=0.00 avg60=0.00 total=0\n",
		"some avg10=0.00 avg60=0.00 avg300=0.00 total=notint\n",
	} {
		if _, err := ParsePSI(badPSI); err == nil {
			t.Fatalf("expected ParsePSI to reject malformed/non-finite input %q", badPSI)
		}
	}
}
