package main

import "testing"

func TestComputeMemoryLimitMB(t *testing.T) {
	cases := []struct {
		total   int64
		wantLim int64
		wantGC  int
	}{
		{8192, 6963, 200},
		{4096, 3481, 200},
		{2048, 1638, 150},
		{1536, 1152, 125},
		{960, 624, 100},
		{128, 0, 100},
	}
	for _, tc := range cases {
		lim, gc := computeMemoryLimitMB(tc.total)
		if lim != tc.wantLim || gc != tc.wantGC {
			t.Errorf("computeMemoryLimitMB(%d) = (%d, %d), want (%d, %d)", tc.total, lim, gc, tc.wantLim, tc.wantGC)
		}
	}
}
