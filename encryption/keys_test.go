// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// The control key is part of the protocol: both ends, and every other
// implementation, must get these bytes for these inputs.
func TestControlKeyKnownAnswer(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}

	// HKDF-SHA256(salt = none, ikm = 00..1f, L = 32) with
	// info = "dausos/v1/<algorithm>/control".
	tests := []struct {
		alg  Algorithm
		want string
	}{
		{AlgorithmAEGIS256x2, "2f93bdc601b6834427dae8ddd860ebc5b7371012ab5bc8131a151e5dd1a01abb"},
		{AlgorithmChaCha20Poly1305, "37d3ec76c766e0b128fd45fe71a429281c305058faea345fc51a9fcad00b5e32"},
		{AlgorithmAES256GCM, "9d3ae8a494fe2f34fb39b7729ea2ed53a3222bfbe35c43b8af45317bbfaa58b9"},
	}

	for _, tt := range tests {
		key, err := ControlKey(secret, tt.alg)
		if err != nil {
			t.Fatal(err)
		}

		if got := hex.EncodeToString(key); got != tt.want {
			t.Errorf("control key (algorithm %d) = %s; want %s", tt.alg, got, tt.want)
		}
	}
}

func TestControlKeyErrors(t *testing.T) {
	t.Parallel()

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

			if _, err := ControlKey(tt.secret, tt.alg); err == nil {
				t.Errorf("ControlKey(%v) error = nil; want error", tt.alg)
			}
		})
	}
}

// Every key of a session comes from one secret, and the control key is sent to
// the server. It must not be a key that encrypts traffic or keys the
// confirmation tag, nor the secret itself.
func TestKeysSeparateLabels(t *testing.T) {
	t.Parallel()

	labels := []string{labelClientToServer, labelServerToClient, labelConfirm, labelControl}

	for _, ta := range algorithms {
		t.Run(ta.name, func(t *testing.T) {
			t.Parallel()

			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				t.Fatal(err)
			}

			keys := make([][]byte, 0, len(labels))

			for _, label := range labels {
				key, err := deriveKey(secret, ta.alg, label)
				if err != nil {
					t.Fatalf("deriveKey(%s): %v", label, err)
				}

				if bytes.Equal(key, secret) {
					t.Fatalf("the %s key is the secret", label)
				}

				for i, other := range keys {
					if bytes.Equal(key, other) {
						t.Fatalf("the %s key equals the %s key", label, labels[i])
					}
				}

				keys = append(keys, key)
			}

			control, err := ControlKey(secret, ta.alg)
			if err != nil {
				t.Fatalf("ControlKey: %v", err)
			}

			if !bytes.Equal(control, keys[len(keys)-1]) {
				t.Fatal("ControlKey is not the key of the control label")
			}
		})
	}
}

// The algorithm is part of the derivation, so two algorithms never share a
// control key.
func TestControlKeySeparateAlgorithms(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}

	seen := make(map[string]string, len(algorithms))

	for _, ta := range algorithms {
		key, err := ControlKey(secret, ta.alg)
		if err != nil {
			t.Fatalf("ControlKey(%s): %v", ta.name, err)
		}

		if other, ok := seen[string(key)]; ok {
			t.Fatalf("%s and %s share a control key", ta.name, other)
		}

		seen[string(key)] = ta.name
	}
}
