// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package certificate

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
)

const mldsa87ExpandedKeySize = 4896

var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

// ParseMLDSA87Key decodes a PEM PKCS #8 private key and fails unless it is
// ML-DSA-87. Both the seed-only and the seed-with-expanded-key encodings are
// accepted; the key is always rebuilt from the seed.
func ParseMLDSA87Key(pemBytes []byte) (*mldsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}

	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("expected PEM type PRIVATE KEY, got %q", block.Type)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return parseSeedExpandedKey(block.Bytes)
	}

	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("parse ml-dsa-87 key: unexpected key type %T", parsed)
	}

	return key, nil
}

// parseSeedExpandedKey handles the PKCS #8 form that carries both the seed
// and the expanded key, which x509.ParsePKCS8PrivateKey does not accept.
func parseSeedExpandedKey(der []byte) (*mldsa.PrivateKey, error) {
	var pkcs8key struct {
		Version        int
		Algo           pkix.AlgorithmIdentifier
		PrivateKeyInfo []byte
	}

	var keyInfo struct {
		Seed        []byte
		ExpandedKey []byte
	}

	if _, err := asn1.Unmarshal(der, &pkcs8key); err != nil {
		return nil, fmt.Errorf("parse ml-dsa-87 key: unmarshal pkcs8: %w", err)
	}

	if !pkcs8key.Algo.Algorithm.Equal(oidMLDSA87) {
		return nil, fmt.Errorf(
			"parse ml-dsa-87 key: unexpected algorithm OID %v",
			pkcs8key.Algo.Algorithm,
		)
	}

	if len(pkcs8key.Algo.Parameters.FullBytes) != 0 {
		return nil, errors.New("parse ml-dsa-87 key: unexpected algorithm parameters")
	}

	if _, err := asn1.Unmarshal(pkcs8key.PrivateKeyInfo, &keyInfo); err != nil {
		return nil, fmt.Errorf("parse ml-dsa-87 key: unmarshal key info: %w", err)
	}

	if len(keyInfo.ExpandedKey) != mldsa87ExpandedKeySize {
		return nil, fmt.Errorf(
			"parse ml-dsa-87 key: expanded key is %d bytes; want %d",
			len(keyInfo.ExpandedKey), mldsa87ExpandedKeySize,
		)
	}

	canonical, err := asn1.Marshal(keyInfo)
	if err != nil || !bytes.Equal(canonical, pkcs8key.PrivateKeyInfo) {
		return nil, errors.New("parse ml-dsa-87 key: key info is not a seed and an expanded key only")
	}

	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), keyInfo.Seed)
	if err != nil {
		return nil, fmt.Errorf("parse ml-dsa-87 key: new private key from seed: %w", err)
	}

	return key, nil
}
