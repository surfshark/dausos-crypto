// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package encryption

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aegis-aead/go-libaegis/common"
)

var algorithms = []struct {
	name string
	alg  Algorithm
}{
	{"aegis256x2", AlgorithmAEGIS256x2},
	{"chacha20poly1305", AlgorithmChaCha20Poly1305},
	{"aes256gcm", AlgorithmAES256GCM},
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	t.Parallel()

	directions := []struct {
		name           string
		senderIsServer bool
	}{
		{"client to server", false},
		{"server to client", true},
	}

	for _, ta := range algorithms {
		for _, td := range directions {
			t.Run(ta.name+"/"+td.name, func(t *testing.T) {
				t.Parallel()

				secret := make([]byte, 32)
				if _, err := rand.Read(secret); err != nil {
					t.Fatal(err)
				}

				send, err := NewSend(ta.alg, td.senderIsServer, secret)
				if err != nil {
					t.Fatalf("NewSend: %v", err)
				}

				recv, err := NewReceive(ta.alg, !td.senderIsServer, secret)
				if err != nil {
					t.Fatalf("NewReceive: %v", err)
				}

				msg := []byte("hello tunnel")
				ns, ov := send.GetNonceAndOverheadSizes()

				dst := make([]byte, ns+len(msg)+ov)
				packet := send.Encrypt(dst, msg, len(msg))

				if len(packet) != ns+len(msg)+ov {
					t.Fatalf("packet len = %d; want %d", len(packet), ns+len(msg)+ov)
				}

				got, err := recv.Decrypt(packet, len(packet))
				if err != nil {
					t.Fatalf("Decrypt: %v", err)
				}

				if !bytes.Equal(got, msg) {
					t.Fatalf("Decrypt = %q; want %q", got, msg)
				}
			})
		}
	}
}

func TestGetEncryptionOverhead(t *testing.T) {
	t.Parallel()

	for _, ta := range algorithms {
		t.Run(ta.name, func(t *testing.T) {
			t.Parallel()

			send, err := NewSend(ta.alg, false, make([]byte, 32))
			if err != nil {
				t.Fatalf("NewSend: %v", err)
			}

			ns, ov := send.GetNonceAndOverheadSizes()
			if got := GetEncryptionOverhead(ta.alg); got != ns+ov {
				t.Fatalf("GetEncryptionOverhead(%v) = %d; want %d", ta.alg, got, ns+ov)
			}
		})
	}

	t.Run("unknown algorithm falls back to aegis", func(t *testing.T) {
		t.Parallel()

		if got, want := GetEncryptionOverhead(Algorithm(99)), GetEncryptionOverhead(AlgorithmAEGIS256x2); got != want {
			t.Fatalf("GetEncryptionOverhead(99) = %d; want %d", got, want)
		}
	})
}

func TestNewSendNewReceiveErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		alg    Algorithm
		secret []byte
	}{
		{"unknown algorithm", Algorithm(99), make([]byte, 32)},
		{"aegis bad key size", AlgorithmAEGIS256x2, make([]byte, 17)},
		{"chacha bad key size", AlgorithmChaCha20Poly1305, make([]byte, 17)},
		{"aes bad key size", AlgorithmAES256GCM, make([]byte, 17)},
		{"nil secret", AlgorithmAES256GCM, nil},
		{"empty secret", AlgorithmAES256GCM, []byte{}},
		{"long secret", AlgorithmAES256GCM, make([]byte, 33)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewSend(tt.alg, false, tt.secret); err == nil {
				t.Errorf("NewSend(%v) error = nil; want error", tt.alg)
			}

			if _, err := NewReceive(tt.alg, false, tt.secret); err == nil {
				t.Errorf("NewReceive(%v) error = nil; want error", tt.alg)
			}
		})
	}
}

// AEGIS-256X2 is built only with cgo. Without it, choosing AEGIS is an
// error, not a panic.
func TestAEGISNeedsCgo(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)

	_, sendErr := NewSend(AlgorithmAEGIS256x2, false, secret)
	_, recvErr := NewReceive(AlgorithmAEGIS256x2, true, secret)

	if common.Available {
		if sendErr != nil || recvErr != nil {
			t.Fatalf("with cgo: NewSend error = %v, NewReceive error = %v; want nil", sendErr, recvErr)
		}

		return
	}

	if sendErr == nil || recvErr == nil {
		t.Fatalf("without cgo: NewSend error = %v, NewReceive error = %v; want errors", sendErr, recvErr)
	}
}

func TestDecryptErrors(t *testing.T) {
	t.Parallel()

	for _, ta := range algorithms {
		t.Run(ta.name, func(t *testing.T) {
			t.Parallel()

			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				t.Fatal(err)
			}

			send, err := NewSend(ta.alg, false, secret)
			if err != nil {
				t.Fatalf("NewSend: %v", err)
			}

			msg := []byte("hello tunnel")
			ns, ov := send.GetNonceAndOverheadSizes()
			dst := make([]byte, ns+len(msg)+ov)
			packet := send.Encrypt(dst, msg, len(msg))

			recv, err := NewReceive(ta.alg, true, secret)
			if err != nil {
				t.Fatalf("NewReceive: %v", err)
			}

			t.Run("packet too short", func(t *testing.T) {
				if _, err := recv.Decrypt(append([]byte{}, packet...), ns-1); err == nil {
					t.Error("Decrypt error = nil; want error")
				}
			})

			t.Run("tampered ciphertext", func(t *testing.T) {
				tampered := append([]byte{}, packet...)
				tampered[len(tampered)-1] ^= 0x01

				if _, err := recv.Decrypt(tampered, len(tampered)); err == nil {
					t.Error("Decrypt error = nil; want error")
				}
			})

			t.Run("wrong direction", func(t *testing.T) {
				recvWrong, err := NewReceive(ta.alg, false, secret)
				if err != nil {
					t.Fatalf("NewReceive: %v", err)
				}

				if _, err := recvWrong.Decrypt(append([]byte{}, packet...), len(packet)); err == nil {
					t.Error("Decrypt error = nil; want error")
				}
			})

			t.Run("wrong key", func(t *testing.T) {
				badSecret := make([]byte, 32)
				if _, err := rand.Read(badSecret); err != nil {
					t.Fatal(err)
				}

				recvBad, err := NewReceive(ta.alg, true, badSecret)
				if err != nil {
					t.Fatalf("NewReceive: %v", err)
				}

				if _, err := recvBad.Decrypt(append([]byte{}, packet...), len(packet)); err == nil {
					t.Error("Decrypt error = nil; want error")
				}
			})

			t.Run("replay", func(t *testing.T) {
				if _, err := recv.Decrypt(append([]byte{}, packet...), len(packet)); err != nil {
					t.Fatalf("first Decrypt: %v", err)
				}

				_, err := recv.Decrypt(append([]byte{}, packet...), len(packet))
				if err == nil || !strings.Contains(err.Error(), "replay") {
					t.Errorf("second Decrypt error = %v; want replay error", err)
				}
			})
		})
	}
}

func TestSendNonceCounterIncrements(t *testing.T) {
	t.Parallel()

	send, err := NewSend(AlgorithmChaCha20Poly1305, false, make([]byte, 32))
	if err != nil {
		t.Fatalf("NewSend: %v", err)
	}

	msg := []byte("hello")
	ns, ov := send.GetNonceAndOverheadSizes()

	for want := uint64(1); want <= 3; want++ {
		dst := make([]byte, ns+len(msg)+ov)
		packet := send.Encrypt(dst, msg, len(msg))

		if got := binary.LittleEndian.Uint64(packet[ns-nonceCounterSize : ns]); got != want {
			t.Fatalf("nonce counter = %d; want %d", got, want)
		}
	}
}

func TestDirectionKey(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}

	// HKDF-SHA256(salt = none, ikm = 00..1f, L = 32) with
	// info = "dausos/v1/<algorithm>/<direction>".
	tests := []struct {
		alg            Algorithm
		clientToServer bool
		want           string
	}{
		{AlgorithmAEGIS256x2, true, "2b8297559cc22c51814c68370c27dc01703ec97b278a10d515f7a1448db9870f"},
		{AlgorithmAEGIS256x2, false, "0be610e4f5d5624d48a3fa4f5c684f505e2e97be5136f501bc4079e70368dc97"},
		{AlgorithmChaCha20Poly1305, true, "6b288777ec0428354b628165a1c9b5e937afbe278ac438ec599ffc84b19290e8"},
		{AlgorithmChaCha20Poly1305, false, "4cea9d6efa46896463ff0e3430e018908b3dc6ad58e317b9a279f91aa2b681d2"},
		{AlgorithmAES256GCM, true, "959f9922a88e725ca723c67c62647e796d0a8808ca185d4f78cefeca0f52f2b1"},
		{AlgorithmAES256GCM, false, "32021d1a6df41b33c841c177d613aeed2609f16e4f342fe4435a0a737f055a05"},
	}

	for _, tt := range tests {
		key, err := DirectionKey(secret, tt.alg, tt.clientToServer)
		if err != nil {
			t.Fatal(err)
		}

		if got := hex.EncodeToString(key); got != tt.want {
			t.Errorf("key (algorithm %d, client to server %v) = %s; want %s", tt.alg, tt.clientToServer, got, tt.want)
		}
	}
}

// The algorithm is part of the key derivation, so an algorithm it cannot
// name is an error.
func TestDirectionKeyUnknownAlgorithm(t *testing.T) {
	t.Parallel()

	if _, err := DirectionKey(make([]byte, 32), Algorithm(99), true); err == nil {
		t.Error("DirectionKey(unknown algorithm) error = nil; want error")
	}
}

// The key never is the secret itself, so the caller may wipe or reuse the
// secret once the keys are derived.
func TestDirectionKeyIsNotTheSecret(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}

	for _, ta := range algorithms {
		send, err := NewSend(ta.alg, false, secret)
		if err != nil {
			t.Fatalf("NewSend: %v", err)
		}

		recv, err := NewReceive(ta.alg, true, bytes.Clone(secret))
		if err != nil {
			t.Fatalf("NewReceive: %v", err)
		}

		msg := []byte("hello")
		ns, ov := send.GetNonceAndOverheadSizes()

		clear(secret)

		packet := send.Encrypt(make([]byte, ns+len(msg)+ov), msg, len(msg))

		if _, err := recv.Decrypt(packet, len(packet)); err != nil {
			t.Fatalf("%s: wiping the caller's secret changed the sender's key: %v", ta.name, err)
		}

		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
	}
}

// With the direction AAD left out, a side still cannot open its own packets,
// because it sends and receives with different keys.
func TestKeysSeparateDirections(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}

	clientSend, err := DirectionKey(secret, AlgorithmAES256GCM, true)
	if err != nil {
		t.Fatal(err)
	}

	clientRecv, err := DirectionKey(secret, AlgorithmAES256GCM, false)
	if err != nil {
		t.Fatal(err)
	}

	send, err := newEncryption(AlgorithmAES256GCM, clientSend, nil)
	if err != nil {
		t.Fatal(err)
	}

	recv, err := newEncryption(AlgorithmAES256GCM, clientRecv, nil)
	if err != nil {
		t.Fatal(err)
	}

	nonce := make([]byte, send.ns)
	sealed := send.aead.Seal(nil, nonce, []byte("hello"), nil)

	if _, err := recv.aead.Open(nil, nonce, sealed, nil); err == nil {
		t.Fatal("client opened its own packet with its receive key")
	}
}

func TestDecryptRejectsCounterZero(t *testing.T) {
	t.Parallel()

	recv, err := NewReceive(AlgorithmAES256GCM, true, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	ns, ov := recv.GetNonceAndOverheadSizes()
	packet := make([]byte, ns+ov)

	if _, err := recv.Decrypt(packet, len(packet)); err == nil || !strings.Contains(err.Error(), "counter zero") {
		t.Fatalf("Decrypt error = %v; want counter zero error", err)
	}
}
