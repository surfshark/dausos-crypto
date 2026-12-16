// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package certificate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"testing"
)

type keyTestKit struct {
	t *testing.T
}

func (k *keyTestKit) seed() []byte {
	return bytes.Repeat([]byte{0x42}, 32)
}

func (k *keyTestKit) key() *mldsa.PrivateKey {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), k.seed())
	if err != nil {
		k.t.Fatalf("new private key: %v", err)
	}

	return key
}

func (k *keyTestKit) keyPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func (k *keyTestKit) seedOnlyPEM() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k.key())
	if err != nil {
		k.t.Fatalf("marshal pkcs8: %v", err)
	}

	return k.keyPEM(der)
}

// expandedKey has the size of an expanded key. Its content is not checked.
func (k *keyTestKit) expandedKey() []byte {
	return bytes.Repeat([]byte{0x01}, mldsa87ExpandedKeySize)
}

// keyInfo encodes fields, a struct of byte strings, as the key info of the
// seed-with-expanded-key form.
func (k *keyTestKit) keyInfo(fields any) []byte {
	der, err := asn1.Marshal(fields)
	if err != nil {
		k.t.Fatalf("marshal key info: %v", err)
	}

	return der
}

func (k *keyTestKit) seedExpandedInfo(seed, expanded []byte) []byte {
	return k.keyInfo(struct {
		Seed        []byte
		ExpandedKey []byte
	}{seed, expanded})
}

func (k *keyTestKit) pkcs8DER(algo pkix.AlgorithmIdentifier, keyInfo []byte) []byte {
	der, err := asn1.Marshal(struct {
		Version        int
		Algo           pkix.AlgorithmIdentifier
		PrivateKeyInfo []byte
	}{0, algo, keyInfo})
	if err != nil {
		k.t.Fatalf("marshal pkcs8: %v", err)
	}

	return der
}

func (k *keyTestKit) seedExpandedPEM(oid asn1.ObjectIdentifier, seed, expanded []byte) []byte {
	return k.keyPEM(k.pkcs8DER(pkix.AlgorithmIdentifier{Algorithm: oid}, k.seedExpandedInfo(seed, expanded)))
}

func TestParseMLDSA87KeySeedOnly(t *testing.T) {
	kit := &keyTestKit{t: t}

	key, err := ParseMLDSA87Key(kit.seedOnlyPEM())
	if err != nil {
		t.Fatalf("ParseMLDSA87Key: %v", err)
	}

	if !key.PublicKey().Equal(kit.key().PublicKey()) {
		t.Fatal("ParseMLDSA87Key: returned a different key")
	}
}

func TestParseMLDSA87KeySeedExpanded(t *testing.T) {
	kit := &keyTestKit{t: t}

	key, err := ParseMLDSA87Key(kit.seedExpandedPEM(oidMLDSA87, kit.seed(), kit.expandedKey()))
	if err != nil {
		t.Fatalf("ParseMLDSA87Key: %v", err)
	}

	if !key.PublicKey().Equal(kit.key().PublicKey()) {
		t.Fatal("ParseMLDSA87Key: returned a different key")
	}
}

func TestParseMLDSA87KeyErrors(t *testing.T) {
	kit := &keyTestKit{t: t}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}

	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal ecdsa key: %v", err)
	}

	mldsa65Key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), kit.seed())
	if err != nil {
		t.Fatalf("new ml-dsa-65 key: %v", err)
	}

	mldsa65DER, err := x509.MarshalPKCS8PrivateKey(mldsa65Key)
	if err != nil {
		t.Fatalf("marshal ml-dsa-65 key: %v", err)
	}

	algo := pkix.AlgorithmIdentifier{Algorithm: oidMLDSA87}
	keyInfo := kit.seedExpandedInfo(kit.seed(), kit.expandedKey())

	tests := []struct {
		name     string
		pemBytes []byte
	}{
		{"no pem block", []byte("not pem")},
		{"wrong pem type", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x01}})},
		{"garbage der", kit.keyPEM([]byte{0xff, 0xff})},
		{"wrong oid", kit.seedExpandedPEM(asn1.ObjectIdentifier{1, 2, 3}, kit.seed(), kit.expandedKey())},
		{"bad seed length", kit.seedExpandedPEM(oidMLDSA87, []byte{0x01, 0x02}, kit.expandedKey())},
		{"no expanded key", kit.seedExpandedPEM(oidMLDSA87, kit.seed(), nil)},
		{"short expanded key", kit.seedExpandedPEM(oidMLDSA87, kit.seed(), kit.expandedKey()[1:])},
		{"long expanded key", kit.seedExpandedPEM(oidMLDSA87, kit.seed(), append(kit.expandedKey(), 0x01))},
		{"extra field in key info", kit.keyPEM(kit.pkcs8DER(algo, kit.keyInfo(struct {
			Seed        []byte
			ExpandedKey []byte
			Extra       []byte
		}{kit.seed(), kit.expandedKey(), []byte{0x01}})))},
		{"trailing data in key info", kit.keyPEM(kit.pkcs8DER(algo, append(bytes.Clone(keyInfo), 0x00)))},
		{"algorithm parameters", kit.keyPEM(kit.pkcs8DER(pkix.AlgorithmIdentifier{
			Algorithm:  oidMLDSA87,
			Parameters: asn1.NullRawValue,
		}, keyInfo))},
		{"ecdsa key", kit.keyPEM(ecDER)},
		{"ml-dsa-65 key", kit.keyPEM(mldsa65DER)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseMLDSA87Key(tt.pemBytes); err == nil {
				t.Fatal("ParseMLDSA87Key: expected error, got nil")
			}
		})
	}
}
