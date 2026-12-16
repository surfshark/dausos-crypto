// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// Confirmation returns the tag a server sends with its exchange answer:
// HMAC-SHA256 over its X25519 public key and the ML-KEM ciphertext, keyed with
// HKDF-SHA256 of the secret under info "dausos/v1/<algorithm>/confirm". Only a
// side that derived the same secret for the same algorithm can compute it.
// The HMAC key is separate from both direction keys and is never sent.
func Confirmation(secret []byte, alg Algorithm, curvePublic, kemCT []byte) ([]byte, error) {
	key, err := deriveKey(secret, alg, labelConfirm)
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key)

	_, _ = mac.Write(curvePublic)
	_, _ = mac.Write(kemCT)

	return mac.Sum(nil), nil
}

// VerifyConfirmation checks the tag a server sent, in constant time. It fails
// when the two sides hold different secrets or disagree on the algorithm.
func VerifyConfirmation(secret []byte, tag []byte, alg Algorithm, curvePublic, kemCT []byte) error {
	want, err := Confirmation(secret, alg, curvePublic, kemCT)
	if err != nil {
		return err
	}

	if !hmac.Equal(want, tag) {
		return errors.New("key confirmation failed")
	}

	return nil
}
