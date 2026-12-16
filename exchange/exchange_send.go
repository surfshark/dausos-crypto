// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package exchange

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"fmt"
)

// ExchangeSender starts the exchange. It holds the ephemeral X25519 and
// ML-KEM-1024 private keys until the receiver's answer arrives.
type ExchangeSender struct {
	label string
	curve *ecdh.PrivateKey
	kem   *mlkem.DecapsulationKey1024
}

func NewExchangeSender(label string) (*ExchangeSender, error) {
	if label == "" {
		return nil, errors.New("no shared label configured")
	}

	curve, err := newCurveKey()
	if err != nil {
		return nil, err
	}

	kem, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("generate kem: %w", err)
	}

	return &ExchangeSender{
		label: label,
		curve: curve,
		kem:   kem,
	}, nil
}

func (s *ExchangeSender) StartExchange() (curvePublic, kemPublic []byte, err error) {
	return s.curve.PublicKey().Bytes(), s.kem.EncapsulationKey().Bytes(), nil
}

// FinishExchange derives the session secret from the receiver's answer.
func (s *ExchangeSender) FinishExchange(remoteCurvePublic, remoteKemCT []byte) ([]byte, error) {
	remoteCurve, err := ecdh.X25519().NewPublicKey(remoteCurvePublic)
	if err != nil {
		return nil, fmt.Errorf("get curve: %w", err)
	}

	kemSS, err := s.kem.Decapsulate(remoteKemCT)
	if err != nil {
		return nil, fmt.Errorf("get kem: %w", err)
	}

	curveSS, err := s.curve.ECDH(remoteCurve)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}

	return sharedSecret(s.label, curveSS, kemSS, transcript{
		senderCurve:   s.curve.PublicKey().Bytes(),
		receiverCurve: remoteCurve.Bytes(),
		kemPublic:     s.kem.EncapsulationKey().Bytes(),
		kemCT:         remoteKemCT,
	}), nil
}
