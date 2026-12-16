# dausos-crypto

<img src="https://raw.githubusercontent.com/surfshark/dausos/main/.github/logo.svg" alt="Dausos logo" width="160">

Cryptography for the Dausos protocol: hybrid key exchange, per-direction keys, key confirmation, the control key, packet AEAD with nonces and replay protection, and the ML-DSA-87 certificates and keys that authenticate the control plane. Used by dausos-core, dausos-client and dausos-server.

## Install

```sh
go get github.com/surfshark/dausos-crypto
```

Requires Go 1.27.4 or newer.

AEGIS-256X2 uses the libaegis C implementation through cgo. Builds with `CGO_ENABLED=0` compile but fail at runtime when AEGIS is selected; use ChaCha20-Poly1305 or AES-256-GCM there. `go test ./...` without cgo fails the AEGIS cases.

## Contents

| Package | Purpose | Spec |
| --- | --- | --- |
| `exchange` | X25519 + ML-KEM-1024 exchange; session secret `SHAKE256` over the length-prefixed domain, label, shared secrets, public keys and ciphertext | §4.1–4.3 |
| `encryption` | HKDF direction keys and control key, HMAC-SHA256 key confirmation tag, AEAD seal/open, nonce counter, replay window | §4.4–4.6, §5.1–5.5 |
| `certificate` | ML-DSA-87 certificate and PKCS#8 key parsing, algorithm check for the TLS chain | §3.3 |

Implements the [Dausos Protocol Specification v1.0](https://github.com/surfshark/dausos/blob/v1.1.0/SPECIFICATION.md).

## Test

```sh
go test -race ./...
```

## License

Dausos is licensed under the Apache License 2.0 (see LICENSE). That licence includes a patent licence for this code (section 3).
Implementing the protocol without this code is a different matter: see
[PATENTS.md](https://github.com/surfshark/dausos/blob/main/PATENTS.md) in the dausos repository.

## Trademarks

"Dausos" and the Dausos logo are trademarks of Surfshark Holding B.V. See [TRADEMARKS.md](https://github.com/surfshark/dausos/blob/main/TRADEMARKS.md).
If you build on this code, please say so: "based on Dausos by Surfshark".

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the DCO (`git commit -s`).

## Governance

Dausos is maintained by Netflow UAB (Surfshark), part of the Surfshark group.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md).
