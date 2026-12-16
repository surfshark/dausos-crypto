// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package certificate

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

type certTestKit struct {
	t      *testing.T
	serial int64
}

func (k *certTestKit) mldsa87Key(seedByte byte) *mldsa.PrivateKey {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{seedByte}, 32))
	if err != nil {
		k.t.Fatalf("new ml-dsa-87 key: %v", err)
	}

	return key
}

func (k *certTestKit) mldsa65Key(seedByte byte) *mldsa.PrivateKey {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seedByte}, 32))
	if err != nil {
		k.t.Fatalf("new ml-dsa-65 key: %v", err)
	}

	return key
}

func (k *certTestKit) ecdsaKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		k.t.Fatalf("generate ecdsa key: %v", err)
	}

	return key
}

func (k *certTestKit) caTemplate(commonName string) *x509.Certificate {
	k.serial++

	return &x509.Certificate{
		SerialNumber:          big.NewInt(k.serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func (k *certTestKit) leafTemplate(hostname string) *x509.Certificate {
	k.serial++

	return &x509.Certificate{
		SerialNumber: big.NewInt(k.serial),
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{hostname},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
}

// cert issues tmpl for pub, signed by signer as parent.
func (k *certTestKit) cert(
	tmpl *x509.Certificate,
	parent *x509.Certificate,
	pub crypto.PublicKey,
	signer crypto.Signer,
) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		k.t.Fatalf("create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		k.t.Fatalf("parse certificate: %v", err)
	}

	return cert
}

func (k *certTestKit) certPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func TestParse(t *testing.T) {
	kit := &certTestKit{t: t}

	key := kit.mldsa87Key(0x01)
	tmpl := kit.caTemplate("test root")
	root := kit.cert(tmpl, tmpl, key.PublicKey(), key)

	cert, err := Parse(kit.certPEM(root))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if !cert.Equal(root) {
		t.Fatal("Parse: returned a different certificate")
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name     string
		pemBytes []byte
	}{
		{"no pem block", []byte("not pem")},
		{"wrong pem type", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x01}})},
		{"garbage der", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0xff, 0xff}})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.pemBytes); err == nil {
				t.Fatal("Parse: expected error, got nil")
			}
		})
	}
}

func TestRequireMLDSA87(t *testing.T) {
	kit := &certTestKit{t: t}

	rootKey := kit.mldsa87Key(0x01)
	rootTmpl := kit.caTemplate("test root")
	root := kit.cert(rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)

	intermediateKey := kit.mldsa87Key(0x02)
	intermediate := kit.cert(kit.caTemplate("test intermediate"), root, intermediateKey.PublicKey(), rootKey)

	leafKey := kit.mldsa87Key(0x03)
	leaf := kit.cert(kit.leafTemplate("vpn.example.com"), intermediate, leafKey.PublicKey(), intermediateKey)

	for _, cert := range []*x509.Certificate{root, intermediate, leaf} {
		if err := RequireMLDSA87(cert); err != nil {
			t.Errorf("RequireMLDSA87(%q): %v", cert.Subject, err)
		}
	}
}

func TestRequireMLDSA87Errors(t *testing.T) {
	kit := &certTestKit{t: t}

	mldsaRootKey := kit.mldsa87Key(0x01)
	mldsaRootTmpl := kit.caTemplate("ml-dsa-87 root")
	mldsaRoot := kit.cert(mldsaRootTmpl, mldsaRootTmpl, mldsaRootKey.PublicKey(), mldsaRootKey)

	ecRootKey := kit.ecdsaKey()
	ecRootTmpl := kit.caTemplate("ecdsa root")
	ecRoot := kit.cert(ecRootTmpl, ecRootTmpl, &ecRootKey.PublicKey, ecRootKey)

	mldsa65Key := kit.mldsa65Key(0x05)
	mldsa65Tmpl := kit.caTemplate("ml-dsa-65 root")

	leafKey := kit.mldsa87Key(0x03)
	ecLeafKey := kit.ecdsaKey()

	tests := []struct {
		name string
		cert *x509.Certificate
	}{
		{
			"ecdsa key, ecdsa signature",
			ecRoot,
		},
		{
			// The hybrid case: a classical leaf issued under the ML-DSA-87 root.
			"ecdsa key, ml-dsa-87 signature",
			kit.cert(kit.leafTemplate("vpn.example.com"), mldsaRoot, &ecLeafKey.PublicKey, mldsaRootKey),
		},
		{
			"ml-dsa-87 key, ecdsa signature",
			kit.cert(kit.leafTemplate("vpn.example.com"), ecRoot, leafKey.PublicKey(), ecRootKey),
		},
		{
			"ml-dsa-65 key, ml-dsa-65 signature",
			kit.cert(mldsa65Tmpl, mldsa65Tmpl, mldsa65Key.PublicKey(), mldsa65Key),
		},
		{
			"ml-dsa-65 key, ml-dsa-87 signature",
			kit.cert(kit.leafTemplate("vpn.example.com"), mldsaRoot, mldsa65Key.PublicKey(), mldsaRootKey),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := RequireMLDSA87(tt.cert); err == nil {
				t.Fatal("RequireMLDSA87: expected error, got nil")
			}
		})
	}
}
