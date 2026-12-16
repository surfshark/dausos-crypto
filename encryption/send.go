// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

// Send encrypts outbound packets.
type Send struct {
	*Encryption
	ng *NonceGen
}

// NewSend as the name implies is the constructor for the sender
// part of the encryption.
func NewSend(alg Algorithm, isServer bool, secret []byte) (*Send, error) {
	// The client sends client to server, the server sends server to client.
	key, err := DirectionKey(secret, alg, !isServer)
	if err != nil {
		return nil, err
	}

	aad := directionClientToServer
	if isServer {
		aad = directionServerToClient
	}

	s, err := newEncryption(alg, key, aad)
	if err != nil {
		return nil, err
	}

	return &Send{
		Encryption: s,
		ng:         NewNonceGen(s.ns, isServer),
	}, nil
}

// Encrypt encrypts src to dst based on the configured encryption algo.
func (s *Send) Encrypt(dst []byte, src []byte, n int) []byte {
	nonce := dst[:s.ns]
	s.ng.Get(nonce)

	return s.aead.Seal(dst[:s.ns], nonce, src[:n], s.aad)
}
