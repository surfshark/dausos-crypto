// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
)

func TestNonceGen(t *testing.T) {
	t.Parallel()

	g := NewNonceGen(24, false)

	n1 := make([]byte, 24)
	n2 := make([]byte, 24)
	g.Get(n1)
	g.Get(n2)

	if !bytes.Equal(n1[:24-nonceCounterSize], n2[:24-nonceCounterSize]) {
		t.Errorf("prefixes differ: %x vs %x", n1, n2)
	}

	if got := binary.LittleEndian.Uint64(n1[len(n1)-nonceCounterSize:]); got != 1 {
		t.Errorf("counter in n1 = %d; want 1", got)
	}

	if got := binary.LittleEndian.Uint64(n2[len(n2)-nonceCounterSize:]); got != 2 {
		t.Errorf("counter in n2 = %d; want 2", got)
	}
}

func TestNonceGenFixedPrefixes(t *testing.T) {
	t.Parallel()

	for _, size := range []int{12, 32} {
		client := NewNonceGen(size, false)
		server := NewNonceGen(size, true)

		wantClient := make([]byte, size-nonceCounterSize)
		wantClient[0] = clientPrefixMarker
		wantServer := make([]byte, size-nonceCounterSize)
		wantServer[0] = serverPrefixMarker

		if !bytes.Equal(client.prefix, wantClient) {
			t.Errorf("size %d: client prefix = %x; want %x", size, client.prefix, wantClient)
		}

		if !bytes.Equal(server.prefix, wantServer) {
			t.Errorf("size %d: server prefix = %x; want %x", size, server.prefix, wantServer)
		}

		// Same prefix for every generator of one side: fixed, not random.
		if again := NewNonceGen(size, false); !bytes.Equal(again.prefix, client.prefix) {
			t.Errorf("size %d: client prefix not fixed: %x vs %x", size, again.prefix, client.prefix)
		}
	}
}

func TestNonceGenSidesNeverCollide(t *testing.T) {
	t.Parallel()

	const size, n = 12, 1000

	client := NewNonceGen(size, false)
	server := NewNonceGen(size, true)

	seen := make(map[string]bool, 2*n)
	for i := 0; i < n; i++ {
		for _, g := range []*NonceGen{client, server} {
			nonce := make([]byte, size)
			g.Get(nonce)

			if seen[string(nonce)] {
				t.Fatalf("nonce %x produced twice under one key", nonce)
			}

			seen[string(nonce)] = true
		}
	}
}

func TestNonceGenConcurrent(t *testing.T) {
	t.Parallel()

	g := NewNonceGen(12, false)

	const n = 1000
	counters := make([]uint64, n)

	var wg sync.WaitGroup
	wg.Add(n)

	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()

			nonce := make([]byte, 12)
			g.Get(nonce)
			counters[i] = binary.LittleEndian.Uint64(nonce[len(nonce)-nonceCounterSize:])
		}()
	}

	wg.Wait()

	seen := make(map[uint64]bool, n)
	for _, c := range counters {
		if c < 1 || c > n {
			t.Fatalf("counter %d out of range [1, %d]", c, n)
		}

		if seen[c] {
			t.Fatalf("duplicate counter %d", c)
		}

		seen[c] = true
	}
}
