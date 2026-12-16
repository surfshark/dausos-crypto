// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// testServerAnswer returns the public values of a server's exchange answer,
// with the field sizes of a real exchange.
func testServerAnswer() (curvePublic, kemCT []byte) {
	return bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{6}, mlkem.CiphertextSize1024)
}

func TestConfirmationRoundTrip(t *testing.T) {
	t.Parallel()

	curvePublic, kemCT := testServerAnswer()

	for _, ta := range algorithms {
		t.Run(ta.name, func(t *testing.T) {
			t.Parallel()

			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				t.Fatal(err)
			}

			tag, err := Confirmation(secret, ta.alg, curvePublic, kemCT)
			if err != nil {
				t.Fatalf("Confirmation: %v", err)
			}

			if len(tag) != 32 {
				t.Fatalf("tag len = %d; want 32", len(tag))
			}

			if err := VerifyConfirmation(secret, tag, ta.alg, curvePublic, kemCT); err != nil {
				t.Fatalf("VerifyConfirmation: %v", err)
			}
		})
	}
}

func TestVerifyConfirmationErrors(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}

	otherSecret := bytes.Clone(secret)
	otherSecret[0] ^= 0x01

	curvePublic, kemCT := testServerAnswer()

	otherCurvePublic := bytes.Clone(curvePublic)
	otherCurvePublic[0] ^= 0x01

	otherKemCT := bytes.Clone(kemCT)
	otherKemCT[0] ^= 0x01

	tag, err := Confirmation(secret, AlgorithmAES256GCM, curvePublic, kemCT)
	if err != nil {
		t.Fatalf("Confirmation: %v", err)
	}

	tampered := bytes.Clone(tag)
	tampered[len(tampered)-1] ^= 0x01

	tests := []struct {
		name        string
		secret      []byte
		alg         Algorithm
		curvePublic []byte
		kemCT       []byte
		tag         []byte
	}{
		{"other secret", otherSecret, AlgorithmAES256GCM, curvePublic, kemCT, tag},
		{"other algorithm", secret, AlgorithmChaCha20Poly1305, curvePublic, kemCT, tag},
		{"other curve public", secret, AlgorithmAES256GCM, otherCurvePublic, kemCT, tag},
		{"other kem ct", secret, AlgorithmAES256GCM, curvePublic, otherKemCT, tag},
		{"no tag", secret, AlgorithmAES256GCM, curvePublic, kemCT, nil},
		{"short tag", secret, AlgorithmAES256GCM, curvePublic, kemCT, tag[:len(tag)-1]},
		{"tampered tag", secret, AlgorithmAES256GCM, curvePublic, kemCT, tampered},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := VerifyConfirmation(tt.secret, tt.tag, tt.alg, tt.curvePublic, tt.kemCT); err == nil {
				t.Error("VerifyConfirmation error = nil; want error")
			}
		})
	}
}

func TestConfirmationErrors(t *testing.T) {
	t.Parallel()

	curvePublic, kemCT := testServerAnswer()

	tests := []struct {
		name   string
		alg    Algorithm
		secret []byte
	}{
		{"unknown algorithm", Algorithm(99), make([]byte, 32)},
		{"nil secret", AlgorithmAES256GCM, nil},
		{"empty secret", AlgorithmAES256GCM, []byte{}},
		{"short secret", AlgorithmAES256GCM, make([]byte, 31)},
		{"long secret", AlgorithmAES256GCM, make([]byte, 33)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := Confirmation(tt.secret, tt.alg, curvePublic, kemCT); err == nil {
				t.Errorf("Confirmation(%v) error = nil; want error", tt.alg)
			}

			if err := VerifyConfirmation(tt.secret, make([]byte, 32), tt.alg, curvePublic, kemCT); err == nil {
				t.Errorf("VerifyConfirmation(%v) error = nil; want error", tt.alg)
			}
		})
	}
}

// The tag is part of the protocol: both ends, and every other
// implementation, must get these bytes for these inputs.
func TestConfirmationKnownAnswer(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}

	curvePublic, kemCT := testServerAnswer()

	// HMAC-SHA256 over 04 x32, 06 x1568, keyed with
	// HKDF-SHA256(salt = none, ikm = 00..1f, L = 32) with
	// info = "dausos/v1/<algorithm>/confirm".
	tests := []struct {
		alg  Algorithm
		want string
	}{
		{AlgorithmAEGIS256x2, "a321e02384ddfbcc3d18e30cb31f3b84b9e04b5a85a9f00b8defa927629a8f0e"},
		{AlgorithmChaCha20Poly1305, "3553db52a327d5e6dad8a5b172c8f2755ee3fb8f84e1966d8abbd7affe7a4c66"},
		{AlgorithmAES256GCM, "107c0e9b5b8b3f2f6c2b0af63da57d714a38f8bfa59e5e03e63260fca6497890"},
	}

	for _, tt := range tests {
		tag, err := Confirmation(secret, tt.alg, curvePublic, kemCT)
		if err != nil {
			t.Fatal(err)
		}

		if got := hex.EncodeToString(tag); got != tt.want {
			t.Errorf("tag (algorithm %d) = %s; want %s", tt.alg, got, tt.want)
		}
	}
}
