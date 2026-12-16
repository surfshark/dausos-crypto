// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"encoding/binary"
	"sync/atomic"
)

const (
	nonceCounterSize = 8

	// First prefix byte of every nonce each side sends. The rest of the
	// prefix is zero. The two values differ, so the client and the server
	// can never produce the same nonce.
	clientPrefixMarker = 0x00
	serverPrefixMarker = 0x80
)

// NonceGen is responsible for nonce generation.
//
// Nonce layout: [prefix][counter], the counter being the last 8 bytes,
// little-endian, starting at 1. The prefix is fixed per side: 0x00 followed
// by zeros for the client, 0x80 followed by zeros for the server. Neither
// side checks the other's prefix on receive: Decrypt reads only the counter.
type NonceGen struct {
	prefix  []byte
	counter atomic.Uint64
}

// NewNonceGen as the name implies is the constructor for NonceGen
func NewNonceGen(nonceSize int, isServer bool) *NonceGen {
	g := &NonceGen{
		prefix: make([]byte, nonceSize-nonceCounterSize),
	}

	g.prefix[0] = clientPrefixMarker
	if isServer {
		g.prefix[0] = serverPrefixMarker
	}

	return g
}

// Get generates and copies the next unique nonce to dst
func (g *NonceGen) Get(dst []byte) {
	copy(dst, g.prefix)
	binary.LittleEndian.PutUint64(dst[len(g.prefix):], g.counter.Add(1))
}
