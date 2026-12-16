// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/aegis-aead/go-libaegis/aegis256x2"
	"github.com/aegis-aead/go-libaegis/common"
	"golang.org/x/crypto/chacha20poly1305"
)

// AAD of each direction. Every direction also has its own key (see
// DirectionKey), so a packet is tied to its direction twice.
var (
	directionClientToServer = []byte("client-to-server")
	directionServerToClient = []byte("server-to-client")
)

const (
	aegis256x2TagLen = 16
	aesGCMTagLen     = 16
	aesGCMNonceLen   = 12
)

type Algorithm int

const (
	AlgorithmAEGIS256x2 Algorithm = iota
	AlgorithmChaCha20Poly1305
	AlgorithmAES256GCM
)

// Encryption standardised AEAD encryption struct
type Encryption struct {
	aead cipher.AEAD
	aad  []byte

	ns int
	ov int
}

// GetNonceAndOverheadSizes exposes encryption nonce and
// overhead sizes.
func (e *Encryption) GetNonceAndOverheadSizes() (int, int) {
	return e.ns, e.ov
}

// GetEncryptionOverhead returns the length of the given proto
// overhead.
func GetEncryptionOverhead(algorithm Algorithm) int {
	switch algorithm {
	case AlgorithmChaCha20Poly1305:
		return chacha20poly1305.Overhead + chacha20poly1305.NonceSize
	case AlgorithmAES256GCM:
		return aesGCMTagLen + aesGCMNonceLen
	default:
		return aegis256x2TagLen + aegis256x2.NonceSize
	}
}

// newEncryption Creates and initializes a new encryption object with the
// provided algo, secret and aad.
func newEncryption(alg Algorithm, secret, aad []byte) (*Encryption, error) {
	aead, err := newAEAD(alg, secret)
	if err != nil {
		return &Encryption{}, err
	}

	return &Encryption{
		aead: aead,
		aad:  aad,
		ns:   aead.NonceSize(),
		ov:   aead.Overhead(),
	}, nil
}

// newAEAD as the name implies - creates a AEAD based on algo key provided.
func newAEAD(alg Algorithm, secret []byte) (cipher.AEAD, error) {
	switch alg {
	case AlgorithmAEGIS256x2:
		if !common.Available {
			return nil, errors.New("aegis256x2 requires cgo")
		}

		return aegis256x2.New(secret, aegis256x2TagLen)
	case AlgorithmChaCha20Poly1305:
		return chacha20poly1305.New(secret)
	case AlgorithmAES256GCM:
		block, err := aes.NewCipher(secret)
		if err != nil {
			return nil, fmt.Errorf("new aes cipher: %w", err)
		}

		return cipher.NewGCM(block)
	default:
		return nil, fmt.Errorf("unknown algorithm %d", alg)
	}
}

// algorithmName returns the name an algorithm has in the key derivation.
func algorithmName(alg Algorithm) (string, error) {
	switch alg {
	case AlgorithmAEGIS256x2:
		return "aegis256x2", nil
	case AlgorithmChaCha20Poly1305:
		return "chacha20poly1305", nil
	case AlgorithmAES256GCM:
		return "aes256gcm", nil
	default:
		return "", fmt.Errorf("unknown algorithm %d", alg)
	}
}
