package main

import (
	"reflect"
	"testing"
)

func testSpeedPlan(t *testing.T) {
	t.Helper()
	prev := p
	t.Cleanup(func() { p = prev })
	p = Plan{Start: 123_456_789, Warm: 1, Seconds: 2, TailS: 1, Mode: "speed"}
}

func TestBinsAcrossWindowEdges(t *testing.T) {
	testSpeedPlan(t)
	// Pick a non-integral epoch. Intervals are relative to Start, never
	// aligned to wall-clock seconds. Each byte count identifies one sample.
	for _, dir := range []string{"up", "down"} {
		e := event(0, dir, "speed", 0, dir == "down")
		at := p.Start + second
		for i, dt := range []int64{-1, 0, second - 1, second, 2*second - 1, 2 * second, 3*second - 1} {
			e.addAt(1<<i, at+dt)
		}
		if e.Role != "recv" || e.First != at-1 || e.Bytes != 127 ||
			e.Warm != 1 || !reflect.DeepEqual(e.Bins, []int64{6, 24}) || e.Tail != 96 {
			t.Fatalf("%s boundaries: %+v", dir, e)
		}
	}
}

func TestSpeedDeadlines(t *testing.T) {
	testSpeedPlan(t)
	stop := p.Start + 4*second
	if windowStart() != p.Start+second || windowEnd() != stop-second || transferEnd() != stop {
		t.Fatal("warm-up, measurement and tail must be consecutive")
	}
	if speedDeadline() != stop+6*second {
		t.Fatal("remote client deadline does not cover the tail")
	}
	p.Fast = true
	if holdEnd(0) != stop+second {
		t.Fatal("idle profiles must remain until after the tail")
	}
	p.Local = true
	if speedDeadline() != stop+2*second {
		t.Fatal("miniature deadline does not cover the tail")
	}
}

func TestTailOnlyForSpeed(t *testing.T) {
	testSpeedPlan(t)
	for _, mode := range []string{"integrity", "hold", "negative", "probe"} {
		p.Mode = mode
		if transferEnd() != windowEnd() {
			t.Fatalf("tail leaked into %s", mode)
		}
	}
	for seq, seconds := range []int64{14, 12, 21} {
		if holdEnd(seq) != p.Start+seconds*second {
			t.Fatalf("rotation schedule changed for phase %d", seq)
		}
	}
}
