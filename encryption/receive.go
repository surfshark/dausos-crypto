// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Receive decrypts inbound packets.
type Receive struct {
	*Encryption
	replay *ReplayWindow
}

// NewReceive as the name implies is the constructor for the receiver
// part of the encryption.
func NewReceive(alg Algorithm, isServer bool, secret []byte) (*Receive, error) {
	// The server receives client to server, the client receives server to client.
	key, err := DirectionKey(secret, alg, isServer)
	if err != nil {
		return nil, err
	}

	aad := directionServerToClient
	if isServer {
		aad = directionClientToServer
	}

	s, err := newEncryption(alg, key, aad)
	if err != nil {
		return nil, err
	}

	return &Receive{Encryption: s, replay: &ReplayWindow{}}, nil
}

// Decrypt decrypts the encrypted bytes or returns error if authentication
// fails, a replay packet is found or in general doesn't pass all
// conventional aead required checks.
func (r *Receive) Decrypt(encrypted []byte, n int) ([]byte, error) {
	if n < r.ns {
		return nil, fmt.Errorf("packet too short: %d", n)
	}

	nonce := encrypted[:r.ns]
	ct := encrypted[r.ns:n]

	counter := binary.LittleEndian.Uint64(nonce[r.ns-nonceCounterSize:])
	if counter == 0 { // counters start at 1
		return nil, errors.New("nonce counter zero")
	}

	b, err := r.aead.Open(ct[:0], nonce, ct, r.aad)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	// Recorded only after authentication, so forged packets cannot move the window.
	if !r.replay.Accept(counter) {
		return nil, errors.New("replay detected")
	}

	return b, nil
}
