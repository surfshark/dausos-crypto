// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package exchange

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"fmt"
)

type ExchangeResults struct {
	Secret      []byte
	CurvePublic []byte
	KemCT       []byte
}

// ExchangeReceiver answers the exchange. It holds only an ephemeral X25519
// private key: the ML-KEM half is an encapsulation to the sender's key.
type ExchangeReceiver struct {
	label string
	curve *ecdh.PrivateKey
}

func NewExchangeReceiver(label string) (*ExchangeReceiver, error) {
	if label == "" {
		return nil, errors.New("no shared label configured")
	}

	curve, err := newCurveKey()
	if err != nil {
		return nil, err
	}

	return &ExchangeReceiver{
		label: label,
		curve: curve,
	}, nil
}

// AcceptExchange answers the sender's public keys and derives the session secret.
func (r *ExchangeReceiver) AcceptExchange(
	remoteCurvePublic,
	remoteKemPublic []byte,
) (*ExchangeResults, error) {
	remoteCurve, err := ecdh.X25519().NewPublicKey(remoteCurvePublic)
	if err != nil {
		return nil, fmt.Errorf("get curve: %w", err)
	}

	remoteKem, err := mlkem.NewEncapsulationKey1024(remoteKemPublic)
	if err != nil {
		return nil, fmt.Errorf("get kem: %w", err)
	}

	kemSS, kemCT := remoteKem.Encapsulate()

	curveSS, err := r.curve.ECDH(remoteCurve)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}

	curvePublic := r.curve.PublicKey().Bytes()

	return &ExchangeResults{
		Secret: sharedSecret(r.label, curveSS, kemSS, transcript{
			senderCurve:   remoteCurve.Bytes(),
			receiverCurve: curvePublic,
			kemPublic:     remoteKem.Bytes(),
			kemCT:         kemCT,
		}),
		CurvePublic: curvePublic,
		KemCT:       kemCT,
	}, nil
}
