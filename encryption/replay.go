// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import "sync"

// The anti-replay window of one receive key is the sliding bitmap of
// RFC 2401 appendix C, widened to windowSize bits: the highest counter
// accepted (the top) and one bit for each of the windowSize counters ending
// at it. Bit i stands for counter top-i, so moving the top forward by d
// shifts the bitmap d bits towards older counters.
//
// All ports and workers of one direction share one counter, so packets
// arrive out of order across them. A counter windowSize or more behind the
// top is dropped; raise windowWords if that drops real traffic. Each new
// top shifts windowWords words.
const (
	windowWords = 16
	windowSize  = windowWords * 64
)

// ReplayWindow accepts each counter of one receive key at most once, and
// rejects counters windowSize or more behind the top.
type ReplayWindow struct {
	mu     sync.Mutex
	top    uint64
	bitmap [windowWords]uint64
}

// Accept reports whether counter is seen for the first time, and records
// it. Counter 0 is never sent; the caller rejects it before this.
func (w *ReplayWindow) Accept(counter uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if counter > w.top {
		w.shift(counter - w.top)
		w.top = counter
		w.bitmap[0] |= 1

		return true
	}

	d := w.top - counter
	if d >= windowSize {
		return false
	}

	word := &w.bitmap[d/64]
	bit := uint64(1) << (d % 64)
	if *word&bit != 0 {
		return false
	}
	*word |= bit

	return true
}

// shift moves every bit d positions towards older counters; bits moved
// past the end of the window are dropped.
func (w *ReplayWindow) shift(d uint64) {
	if d >= windowSize {
		clear(w.bitmap[:])

		return
	}

	words, bits := int(d/64), d%64
	for i := windowWords - 1; i >= 0; i-- {
		var v uint64
		if j := i - words; j >= 0 {
			v = w.bitmap[j] << bits
			if bits != 0 && j > 0 {
				v |= w.bitmap[j-1] >> (64 - bits)
			}
		}
		w.bitmap[i] = v
	}
}
