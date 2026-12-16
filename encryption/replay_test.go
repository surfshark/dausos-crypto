// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestReplayWindowAccept(t *testing.T) {
	t.Parallel()

	type step struct {
		counter uint64
		want    bool
	}

	tests := []struct {
		name  string
		steps []step
	}{
		{
			name:  "sequential counters",
			steps: []step{{1, true}, {2, true}, {3, true}},
		},
		{
			name:  "replay rejected",
			steps: []step{{1, true}, {1, false}},
		},
		{
			name:  "out of order within window",
			steps: []step{{10, true}, {5, true}, {5, false}, {10, false}},
		},
		{
			name:  "window edge",
			steps: []step{{windowSize + 1, true}, {2, true}, {1, false}},
		},
		{
			name:  "shift by a whole word keeps history",
			steps: []step{{70, true}, {6, true}, {70 + 64, true}, {6, false}, {70, false}},
		},
		{
			name:  "shift across words keeps history",
			steps: []step{{100, true}, {40, true}, {100 + 130, true}, {40, false}, {100, false}, {41, true}},
		},
		{
			name:  "jump beyond window clears history",
			steps: []step{{5, true}, {1 << 20, true}, {1<<20 - 1, true}, {5, false}, {1 << 20, false}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := &ReplayWindow{}
			for i, s := range tt.steps {
				if got := w.Accept(s.counter); got != s.want {
					t.Fatalf("step %d: Accept(%d) = %v; want %v", i, s.counter, got, s.want)
				}
			}
		})
	}
}

func TestReplayWindowEveryShift(t *testing.T) {
	t.Parallel()

	// For every shift distance, the counters still inside the window must
	// stay rejected and the gap the shift opened must be accepted once.
	for d := uint64(1); d <= windowSize+1; d++ {
		w := &ReplayWindow{}
		top := uint64(windowSize)
		for c := uint64(1); c <= top; c++ {
			if !w.Accept(c) {
				t.Fatalf("d=%d: counter %d rejected on first use", d, c)
			}
		}

		if !w.Accept(top + d) {
			t.Fatalf("d=%d: new top rejected", d)
		}

		for c := uint64(1); c <= top+d; c++ {
			inWindow := top+d-c < windowSize
			seen := c <= top || c == top+d
			if got, want := w.Accept(c), inWindow && !seen; got != want {
				t.Fatalf("d=%d: Accept(%d) = %v; want %v", d, c, got, want)
			}
		}
	}
}

func TestReplayWindowConcurrent(t *testing.T) {
	t.Parallel()

	w := &ReplayWindow{}

	const n = 1000
	var accepted atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2 * n)

	for i := 0; i < n; i++ {
		for j := 0; j < 2; j++ {
			go func() {
				defer wg.Done()

				if w.Accept(uint64(i + 1)) {
					accepted.Add(1)
				}
			}()
		}
	}

	wg.Wait()

	if got := accepted.Load(); got != n {
		t.Fatalf("accepted = %d; want %d", got, n)
	}
}
