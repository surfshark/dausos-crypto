// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package exchange

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/sha3"
)

const (
	secretSize = 32

	// secretDomainV1 starts the input of every secret derivation.
	secretDomainV1 = "dausos/v1/exchange"
)

// transcript is the public part of one exchange, as both ends saw it.
type transcript struct {
	senderCurve   []byte // X25519 public key of the side that started
	receiverCurve []byte // X25519 public key of the side that answered
	kemPublic     []byte // ML-KEM-1024 encapsulation key of the sender
	kemCT         []byte // ML-KEM-1024 ciphertext of the receiver
}

// newCurveKey creates an ephemeral X25519 key pair.
func newCurveKey() (*ecdh.PrivateKey, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate curve: %w", err)
	}

	return key, nil
}

// sharedSecret derives the session secret: SHAKE256 over
// "dausos/v1/exchange", the label, the X25519 secret, the ML-KEM secret and
// the four transcript fields in struct order. Every field is preceded by its
// length as 4 big-endian bytes. The secret is tied to the public keys and the
// ciphertext it was agreed with.
func sharedSecret(label string, curveSS, kemSS []byte, t transcript) []byte {
	out := make([]byte, secretSize)

	h := sha3.NewShake256()

	for _, field := range [][]byte{
		[]byte(secretDomainV1),
		[]byte(label),
		curveSS,
		kemSS,
		t.senderCurve,
		t.receiverCurve,
		t.kemPublic,
		t.kemCT,
	} {
		var size [4]byte

		binary.BigEndian.PutUint32(size[:], uint32(len(field)))

		_, _ = h.Write(size[:])
		_, _ = h.Write(field)
	}

	_, _ = h.Read(out)

	return out
}
