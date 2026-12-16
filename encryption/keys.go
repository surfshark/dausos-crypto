// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

const (
	keySize = 32 // AEGIS-256x2, ChaCha20-Poly1305 and AES-256-GCM

	// keyInfoV1 starts the HKDF info of every version 1 key.
	keyInfoV1 = "dausos/v1"

	// One label per key. The info is "dausos/v1/<algorithm>/<label>".
	labelClientToServer = "client-to-server" // encrypts client traffic
	labelServerToClient = "server-to-client" // encrypts server traffic
	labelConfirm        = "confirm"          // keys the server's confirmation tag
	labelControl        = "control"          // proves the client owns the session
)

// DirectionKey returns the key for one direction of traffic.
func DirectionKey(secret []byte, alg Algorithm, clientToServer bool) ([]byte, error) {
	label := labelServerToClient
	if clientToServer {
		label = labelClientToServer
	}

	return deriveKey(secret, alg, label)
}

// ControlKey returns the key that shows a client owns its session.
func ControlKey(secret []byte, alg Algorithm) ([]byte, error) {
	return deriveKey(secret, alg, labelControl)
}

// deriveKey returns HKDF-SHA256 of the secret under info
// "dausos/v1/<algorithm>/<label>". Every key of a session comes from here, so
// two labels never give the same key.
func deriveKey(secret []byte, alg Algorithm, label string) ([]byte, error) {
	if len(secret) != keySize {
		return nil, fmt.Errorf("secret is %d bytes; want %d", len(secret), keySize)
	}

	name, err := algorithmName(alg)
	if err != nil {
		return nil, err
	}

	info := keyInfoV1 + "/" + name + "/" + label

	key, err := hkdf.Key(sha256.New, secret, nil, info, keySize)
	if err != nil {
		return nil, fmt.Errorf("derive %s key: %w", label, err)
	}

	return key, nil
}
