// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package exchange

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"testing"
)

const testLabel = "test-label"

func TestExchangeRoundTrip(t *testing.T) {
	t.Parallel()

	sender, err := NewExchangeSender(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeSender: %v", err)
	}

	curvePub, kemPub, err := sender.StartExchange()
	if err != nil {
		t.Fatalf("StartExchange: %v", err)
	}

	if len(curvePub) != 32 {
		t.Fatalf("curve public len = %d; want 32", len(curvePub))
	}

	if len(kemPub) != mlkem.EncapsulationKeySize1024 {
		t.Fatalf("kem public len = %d; want %d", len(kemPub), mlkem.EncapsulationKeySize1024)
	}

	receiver, err := NewExchangeReceiver(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeReceiver: %v", err)
	}

	res, err := receiver.AcceptExchange(curvePub, kemPub)
	if err != nil {
		t.Fatalf("AcceptExchange: %v", err)
	}

	if len(res.Secret) != 32 {
		t.Fatalf("receiver secret len = %d; want 32", len(res.Secret))
	}

	if len(res.CurvePublic) != 32 {
		t.Fatalf("result curve public len = %d; want 32", len(res.CurvePublic))
	}

	if len(res.KemCT) != mlkem.CiphertextSize1024 {
		t.Fatalf("kem ct len = %d; want %d", len(res.KemCT), mlkem.CiphertextSize1024)
	}

	secret, err := sender.FinishExchange(res.CurvePublic, res.KemCT)
	if err != nil {
		t.Fatalf("FinishExchange: %v", err)
	}

	if !bytes.Equal(secret, res.Secret) {
		t.Fatalf("sender secret %x != receiver secret %x", secret, res.Secret)
	}
}

func TestExchangeUniqueSecrets(t *testing.T) {
	t.Parallel()

	secrets := make([][]byte, 2)
	for i := range secrets {
		sender, err := NewExchangeSender(testLabel)
		if err != nil {
			t.Fatalf("NewExchangeSender: %v", err)
		}

		curvePub, kemPub, err := sender.StartExchange()
		if err != nil {
			t.Fatalf("StartExchange: %v", err)
		}

		receiver, err := NewExchangeReceiver(testLabel)
		if err != nil {
			t.Fatalf("NewExchangeReceiver: %v", err)
		}

		res, err := receiver.AcceptExchange(curvePub, kemPub)
		if err != nil {
			t.Fatalf("AcceptExchange: %v", err)
		}

		secrets[i] = res.Secret
	}

	if bytes.Equal(secrets[0], secrets[1]) {
		t.Fatalf("two exchanges produced the same secret %x", secrets[0])
	}
}

func TestAcceptExchangeErrors(t *testing.T) {
	t.Parallel()

	sender, err := NewExchangeSender(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeSender: %v", err)
	}

	curvePub, kemPub, err := sender.StartExchange()
	if err != nil {
		t.Fatalf("StartExchange: %v", err)
	}

	tests := []struct {
		name     string
		curvePub []byte
		kemPub   []byte
	}{
		{"bad curve public", make([]byte, 16), kemPub},
		{"low order curve point", make([]byte, 32), kemPub},
		{"bad kem public", curvePub, make([]byte, 16)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			receiver, err := NewExchangeReceiver(testLabel)
			if err != nil {
				t.Fatalf("NewExchangeReceiver: %v", err)
			}

			if _, err := receiver.AcceptExchange(tt.curvePub, tt.kemPub); err == nil {
				t.Error("AcceptExchange error = nil; want error")
			}
		})
	}
}

func TestFinishExchangeErrors(t *testing.T) {
	t.Parallel()

	sender, err := NewExchangeSender(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeSender: %v", err)
	}

	curvePub, kemPub, err := sender.StartExchange()
	if err != nil {
		t.Fatalf("StartExchange: %v", err)
	}

	receiver, err := NewExchangeReceiver(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeReceiver: %v", err)
	}

	res, err := receiver.AcceptExchange(curvePub, kemPub)
	if err != nil {
		t.Fatalf("AcceptExchange: %v", err)
	}

	tests := []struct {
		name     string
		curvePub []byte
		kemCT    []byte
	}{
		{"bad curve public", make([]byte, 16), res.KemCT},
		{"low order curve point", make([]byte, 32), res.KemCT},
		{"bad kem ct", res.CurvePublic, make([]byte, 16)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := sender.FinishExchange(tt.curvePub, tt.kemCT); err == nil {
				t.Error("FinishExchange error = nil; want error")
			}
		})
	}
}

func TestFinishExchangeTamperedCT(t *testing.T) {
	t.Parallel()

	sender, err := NewExchangeSender(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeSender: %v", err)
	}

	curvePub, kemPub, err := sender.StartExchange()
	if err != nil {
		t.Fatalf("StartExchange: %v", err)
	}

	receiver, err := NewExchangeReceiver(testLabel)
	if err != nil {
		t.Fatalf("NewExchangeReceiver: %v", err)
	}

	res, err := receiver.AcceptExchange(curvePub, kemPub)
	if err != nil {
		t.Fatalf("AcceptExchange: %v", err)
	}

	tampered := append([]byte{}, res.KemCT...)
	tampered[0] ^= 0x01

	secret, err := sender.FinishExchange(res.CurvePublic, tampered)
	if err != nil {
		t.Fatalf("FinishExchange: %v", err)
	}

	if bytes.Equal(secret, res.Secret) {
		t.Fatal("tampered kem ct produced the receiver's secret")
	}
}

// testTranscript returns a transcript with the field sizes of a real
// exchange.
func testTranscript() transcript {
	return transcript{
		senderCurve:   bytes.Repeat([]byte{3}, 32),
		receiverCurve: bytes.Repeat([]byte{4}, 32),
		kemPublic:     bytes.Repeat([]byte{5}, mlkem.EncapsulationKeySize1024),
		kemCT:         bytes.Repeat([]byte{6}, mlkem.CiphertextSize1024),
	}
}

func TestSharedSecret(t *testing.T) {
	t.Parallel()

	curveSS := []byte("curve-shared-secret")
	kemSS := []byte("kem-shared-secret")

	s1 := sharedSecret(testLabel, curveSS, kemSS, testTranscript())
	s2 := sharedSecret(testLabel, curveSS, kemSS, testTranscript())

	if len(s1) != 32 {
		t.Fatalf("secret len = %d; want 32", len(s1))
	}

	if !bytes.Equal(s1, s2) {
		t.Fatalf("same inputs produced %x and %x", s1, s2)
	}

	if s3 := sharedSecret(testLabel, []byte("other"), kemSS, testTranscript()); bytes.Equal(s1, s3) {
		t.Fatal("different curve secret produced the same output")
	}

	if s4 := sharedSecret(testLabel, curveSS, []byte("other"), testTranscript()); bytes.Equal(s1, s4) {
		t.Fatal("different kem secret produced the same output")
	}

	if s5 := sharedSecret("other-label", curveSS, kemSS, testTranscript()); bytes.Equal(s1, s5) {
		t.Fatal("different label produced the same output")
	}
}

// The secret is tied to every public value of the exchange.
func TestSharedSecretTranscript(t *testing.T) {
	t.Parallel()

	curveSS := bytes.Repeat([]byte{1}, 32)
	kemSS := bytes.Repeat([]byte{2}, 32)

	changes := []struct {
		name   string
		change func(*transcript)
	}{
		{"sender curve", func(tr *transcript) { tr.senderCurve[0] ^= 1 }},
		{"receiver curve", func(tr *transcript) { tr.receiverCurve[0] ^= 1 }},
		{"kem public", func(tr *transcript) { tr.kemPublic[0] ^= 1 }},
		{"kem ct", func(tr *transcript) { tr.kemCT[0] ^= 1 }},
	}

	want := sharedSecret(testLabel, curveSS, kemSS, testTranscript())

	for _, tc := range changes {
		tr := testTranscript()
		tc.change(&tr)

		if got := sharedSecret(testLabel, curveSS, kemSS, tr); bytes.Equal(got, want) {
			t.Errorf("a different %s produced the same secret", tc.name)
		}
	}

	// The length prefixes keep a byte from moving between two fields
	// unnoticed.
	moved := sharedSecret(testLabel+"\x01", curveSS[1:], kemSS, testTranscript())
	if bytes.Equal(moved, want) {
		t.Error("moving a byte from the curve secret to the label produced the same secret")
	}
}

// The derivation is part of the protocol: both ends, and every other
// implementation, must get these bytes for these inputs.
func TestSharedSecretKnownAnswer(t *testing.T) {
	t.Parallel()

	curveSS := bytes.Repeat([]byte{1}, 32)
	kemSS := bytes.Repeat([]byte{2}, 32)

	// SHAKE256 over "dausos/v1/exchange", "label", 01 x32, 02 x32, 03 x32,
	// 04 x32, 05 x1568, 06 x1568, each after its length as 4 big-endian
	// bytes.
	const want = "be0e6cb668fe46e2d7b8b2fac5f8564adfc1429bfd8c1516a99bd39d673e3186"

	if got := hex.EncodeToString(sharedSecret("label", curveSS, kemSS, testTranscript())); got != want {
		t.Fatalf("sharedSecret = %s; want %s", got, want)
	}
}

func TestNewExchangeRejectsEmptyLabel(t *testing.T) {
	t.Parallel()

	if _, err := NewExchangeSender(""); err == nil {
		t.Fatal("NewExchangeSender with an empty label: want an error")
	}

	if _, err := NewExchangeReceiver(""); err == nil {
		t.Fatal("NewExchangeReceiver with an empty label: want an error")
	}
}

func BenchmarkNewExchangeReceiver(b *testing.B) {
	for b.Loop() {
		if _, err := NewExchangeReceiver(testLabel); err != nil {
			b.Fatal(err)
		}
	}
}
