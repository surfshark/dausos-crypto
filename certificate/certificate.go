// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

// Package certificate loads the ML-DSA-87 key and certificates that
// authenticate the TLS handshake, and checks that they are ML-DSA-87.
package certificate

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// Parse decodes a single PEM certificate.
func Parse(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}

	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("expected PEM type CERTIFICATE, got %q", block.Type)
	}

	return x509.ParseCertificate(block.Bytes)
}

// RequireMLDSA87 fails unless cert holds an ML-DSA-87 key and was signed with ML-DSA-87.
func RequireMLDSA87(cert *x509.Certificate) error {
	if cert.SignatureAlgorithm != x509.MLDSA87 {
		return fmt.Errorf(
			"certificate %q is signed with %s, want ML-DSA-87",
			cert.Subject, cert.SignatureAlgorithm,
		)
	}

	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf(
			"certificate %q public key is %T, want ML-DSA-87",
			cert.Subject, cert.PublicKey,
		)
	}

	if pub.Parameters() != mldsa.MLDSA87() {
		return fmt.Errorf(
			"certificate %q public key is %s, want ML-DSA-87",
			cert.Subject, pub.Parameters(),
		)
	}

	return nil
}
