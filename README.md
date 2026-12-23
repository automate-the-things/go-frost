# go-frost

> **Status: REFERENCE** · Last verified: 2026-12-23
> What go-frost is, how to install it, and how to make a first signature.

go-frost is a Go implementation of FROST (Flexible Round-Optimized Schnorr Threshold signatures), as specified in [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html).

**This is an alpha version** (see [VERSION](VERSION)), and no security audit of it is recorded in this repository. Assess it yourself before you protect anything of value with it.

[![Go Version](https://img.shields.io/badge/go-%3E%3D1.27.2-blue.svg)](https://golang.org/dl/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![RFC 9591](https://img.shields.io/badge/RFC-9591-green.svg)](https://www.rfc-editor.org/rfc/rfc9591.html)

## Overview

FROST is a threshold signature scheme that enables a threshold number of participants to cooperatively generate a signature, providing improved distribution of trust and redundancy with respect to secret keys.

### Key Features

- Two-round signing from RFC 9591, with its 5 ciphersuites
- Key generation by a trusted dealer or by distributed key generation (DKG)
- A service layer with typed errors for applications that hold the key packages in one process
- Participant, aggregator and coordinator types for signing across machines
- Authentication, error sanitization and misbehavior tracking that the application can add
- Type safe: no `unsafe` in the library packages; it is confined to the C bindings in `cmd/libfrost`

### Supported Ciphersuites

All 5 RFC 9591 ciphersuites are implemented:

- **FROST(Ed25519, SHA-512)** - RFC 6.1 (Edwards curve, 128-bit security)
- **FROST(ristretto255, SHA-512)** - RFC 6.2 (default)
- **FROST(Ed448, SHAKE256)** - RFC 6.3 (highest security, 224-bit security)
- **FROST(P-256, SHA-256)** - RFC 6.4 (NIST standard, 128-bit security)
- **FROST(secp256k1, SHA-256)** - RFC 6.5 (Bitcoin curve, 128-bit security)

### Selecting a ciphersuite

Import a ciphersuite package directly when the suite is fixed at compile time.
When it arrives at run time instead — from a flag, a config file, or a peer's
session information — resolve it through
`pkg/frost/ciphersuite/suites`:

```go
// Fragment. By name: the RFC context string also works, and "" is the default.
suite, err := suites.ByName("p256")
```

```go
// Fragment. By identifier.
suite, err := suites.Get(ciphersuite.P256SHA256)
```

Names are matched case-insensitively and accept three spellings: the short
name (`p256`), the long name (`p256-sha256`), and the RFC 9591 context string
(`FROST-P256-SHA256-v1`). An unrecognized name is an error — `ErrUnknownCiphersuite`
— never a silent substitution.

### FIPS 140-3

> **Nothing go-frost produces is FIPS-compliant, and the library does not
> claim otherwise.** Two independent reasons, either one sufficient:
>
> 1. **FROST is not a FIPS-approved signature scheme.** FIPS 186-5 approves
>    ECDSA, EdDSA and RSA. FROST is threshold Schnorr, which is none of them,
>    and NIST's threshold cryptography work (the NISTIR 8214 series) is a
>    project rather than an approved standard. Choosing P-256 does not make a
>    FROST signature compliant.
> 2. **go-frost is not a validated cryptographic module.** Even for P-256,
>    point arithmetic comes from `crypto/elliptic` but scalar field arithmetic
>    runs through `filippo.io/bigmod` — a re-export of Go's internal
>    `fips140/bigmod`, and outside the validated boundary all the same.

What the library offers is a selection *policy*, `suites.FIPSSelectable`:
while FIPS enforcement is active it hands out only FROST(P-256, SHA-256),
because P-256 and SHA-256 are the only underlying primitives FIPS approves at
all — the other four suites are built on Curve25519, Ed448 or secp256k1, which
are not approved curves in any scheme. That is a comparative choice among
non-approved options, not an approval.

Selection follows the runtime:

| Runtime | `suites.Default()` | `suites.Get` on a non-selectable suite |
|---|---|---|
| no FIPS | ristretto255 | resolves |
| `GODEBUG=fips140=on` | **P-256** | resolves |
| `GODEBUG=fips140=only` | **P-256** | `ErrNotFIPSSelectable` |

A ceremony started under FIPS defaults to P-256 because shares outlive the
ceremony that produced them, and shares on a non-approved curve are the less
defensible of two non-approved options. ristretto255 remains the default
everywhere else, so existing shares are unaffected.

Whether this library should run under `fips140=only` at all is open; see
issue #14.

Import a ciphersuite package directly to bypass this policy — the gate is on
selection by name, not on the implementations.

## Quick Start

This program holds every share in one process, so it shows the API and gives no
threshold protection. To keep the shares apart, see the
[CLI walkthrough](#cli-distributed-threshold-signing).

```go
package main

import (
    "fmt"
    "github.com/jeremyhahn/go-frost/pkg/frost"
    "github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
    "github.com/jeremyhahn/go-frost/pkg/frost/service"
)

func main() {
    // Create FROST service with ristretto255 ciphersuite
    suite := ristretto255_sha512.New()
    frostService := service.NewFrostService(suite)

    // Configure 2-of-3 threshold signature scheme
    config := frost.Configuration{
        MinSigners: 2,  // Threshold
        MaxSigners: 3,  // Total participants
        Group:      suite.Group(),
    }

    // Generate keys for 3 participants
    participantIDs := []frost.Identifier{1, 2, 3}
    keyPackages, groupPublicKey, err := frostService.GenerateKeys(config, participantIDs)
    if err != nil {
        panic(err)
    }

    // Sign a message using participants 1 and 2
    message := []byte("Hello, FROST!")
    signingPackages := []frost.KeyPackage{keyPackages[0], keyPackages[1]}
    signature, err := frostService.Sign(signingPackages, message)
    if err != nil {
        panic(err)
    }

    // Verify the signature
    err = frostService.Verify(message, signature, groupPublicKey)
    if err != nil {
        fmt.Println("Signature verification failed:", err)
        return
    }

    fmt.Println("Signature verified successfully!")
}
```

### CLI: Distributed Threshold Signing

With the `frost` CLI, participants on different machines sign together. No
participant needs a file that holds another participant's share.

You need [`jq`](https://jqlang.org/) and the `frost` binary on your `PATH`.
`make build` writes the binary to the repository root.

This walkthrough runs on one machine, in an empty directory, with one
subdirectory per role. Each `mv` or `cp` between subdirectories stands for
sending that file to another machine.

```bash
umask 077
mkdir dealer p1 p2 p3 coordinator

# Dealer: generate the keys. keys.json holds every participant's share.
cd dealer
frost keygen --min 2 --max 3 --output keys.json

# Dealer: write one file per participant, with only that participant's package.
for i in 1 2 3; do
  jq --argjson id "$i" '.key_packages |= map(select(.identifier == $id))' \
    keys.json > "keys-$i.json"
done

# Dealer: write the group file. It has the group public key and no shares.
jq '.key_packages = []' keys.json > group.json

# Dealer: send each participant its own file, over a confidential and
# authenticated channel. Then delete the combined file.
mv keys-1.json ../p1/
mv keys-2.json ../p2/
mv keys-3.json ../p3/
cp group.json ../coordinator/
rm keys.json
cd ..

# Round 1, participant 1: send commitment-1.json, keep nonces-1.json private.
cd p1
frost commit --keys keys-1.json --id 1
cp commitment-1.json ../coordinator/
cd ..

# Round 1, participant 2: send commitment-2.json, keep nonces-2.json private.
cd p2
frost commit --keys keys-2.json --id 2
cp commitment-2.json ../coordinator/
cd ..

# Coordinator: combine the commitments and send them to the signers.
cd coordinator
frost collect-commitments --output commitments.json
cp commitments.json ../p1/
cp commitments.json ../p2/
cd ..

# Round 2, participant 1: sign, send share-1.json, delete the used nonces.
cd p1
frost sign-share --keys keys-1.json --id 1 --commitments commitments.json --message "Hello FROST"
rm nonces-1.json
cp share-1.json ../coordinator/
cd ..

# Round 2, participant 2: sign, send share-2.json, delete the used nonces.
cd p2
frost sign-share --keys keys-2.json --id 2 --commitments commitments.json --message "Hello FROST"
rm nonces-2.json
cp share-2.json ../coordinator/
cd ..

# Coordinator: combine the shares into the signature. No key share is needed.
cd coordinator
frost collect-shares --output shares.json
frost aggregate --keys group.json --commitments commitments.json --shares shares.json --message "Hello FROST"

# Verifier: check the signature, then check whose key and which message it is.
frost verify --signature frost-signature.json
test "$(jq -r .public_key frost-signature.json)" = "$(jq -r .group_public_key group.json)" \
  && echo "Group key matches"
test "$(jq -r .message frost-signature.json)" = "Hello FROST" \
  && echo "Message matches"
```

What each role must do:

- **Dealer**: the dealer sees every share, so run `keygen` on a machine you
  trust with the whole key. Keep no copy of `keys.json` or of a participant's
  file.
- **Participant**: check the message before you sign it. Use each nonce for one
  signature, keep it private, and discard it afterwards.
- **Verifier**: `frost verify` reads the public key and the message from the
  signature file. Success shows that the file is consistent, not who signed.
  Get the group public key from the dealer over an authenticated channel and
  compare it, as the last step does.

If you pass `--ciphersuite` to `keygen`, pass the same value to `commit`,
`sign-share`, `aggregate` and `verify`.

See the [CLI reference](docs/frost-cli/cli.md) for every command and flag.

## Installation

```bash
go get github.com/jeremyhahn/go-frost
```

### Requirements

- Go 1.27.2 or higher
- The Go modules listed in [go.mod](go.mod), which `go get` downloads
- Optional: your own storage backend or `crypto.Signer`, for example for an HSM or a TPM

## Documentation

Documentation is in the [docs/](docs/) directory:

- **[Getting Started](docs/getting-started/README.md)** - Installation and first signature
- **[Examples](docs/examples/README.md)** - Complete code examples
- **[API Reference](docs/api/reference.md)** - Full API documentation
- **[All documentation](docs/README.md)** - Index of every feature and guide
- **[Security](docs/security/README.md)** - Security considerations and best practices
- **[Architecture](docs/architecture/README.md)** - System design and architecture
- **[RFC Compliance](docs/rfc-compliance/README.md)** - RFC 9591 compliance status

## Building and Testing

```bash
# Clone the repository
git clone https://github.com/jeremyhahn/go-frost
cd go-frost

# Build
make build

# Run unit tests
make test

# Generate coverage report
make coverage

# Run benchmarks
make bench

# Run linters
make lint
```

## Architecture

The implementation follows a clean, layered architecture:

```
pkg/
├── frost/
│   ├── types.go              # Core type definitions
│   ├── errors.go             # Typed error definitions
│   ├── group/                # Prime-order group interface and implementations
│   ├── ciphersuite/          # Ciphersuite implementations
│   ├── helpers/              # Protocol helper functions
│   ├── signing/              # Two-round signing protocol
│   │   ├── participant.go    # Participant implementation
│   │   ├── aggregator.go     # Signature aggregation
│   │   └── coordinator.go    # Optional coordinator
│   ├── keygen/               # Key generation (trusted dealer, DKG, refresh, repair)
│   ├── keystore/             # Key package storage
│   ├── security/             # Authentication and security
│   └── service/              # High-level service API
├── secmem/                   # Protected memory for secret bytes
├── storage/                  # Storage backends (file, memory)
└── signer/                   # Signer interface over crypto.Signer
```

See [Architecture Documentation](docs/architecture/README.md) for details.

### Storage and Key Management

**Key store** (`pkg/frost/keystore/`) saves key packages and group public keys
through a `keystore.StorageBackend`:

- `keystore.NewFileStorage` keeps them in files. Put the directory on an encrypted file system that only this participant can read.
- `keystore.NewMemoryStorage` keeps them in memory, for tests and development.
- For any other store, implement `keystore.StorageBackend`.

`pkg/storage` has the general file and memory backends under these two. Its
`storage.Backend` is a different interface, so you cannot pass one to the key
store directly.

```go
package main

import (
    "log"

    "github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
    "github.com/jeremyhahn/go-frost/pkg/frost/keystore"
)

func main() {
    backend, err := keystore.NewFileStorage("frost-keystore")
    if err != nil {
        log.Fatal(err)
    }

    store, err := keystore.NewKeychainStore(&keystore.Config{
        Group:   ristretto255_sha512.New().Group(),
        Storage: backend,
    })
    if err != nil {
        log.Fatal(err)
    }
    defer store.Close()

    // Use store.StoreKeyPackage and store.GetKeyPackage from here.
}
```

**Signers** (`pkg/signer/`) sign protocol messages, so that others can check
which participant sent them. They do not hold FROST key shares.

- `signer.GenerateEd25519Signer` makes an Ed25519 key in software.
- `signer.FromCryptoSigner` wraps any `crypto.Signer`, such as one from an HSM library.

```go
// Fragment. participantID is a frost.Identifier and commitment is the
// frost.SigningCommitments from round one.
frostSigner, err := signer.GenerateEd25519Signer()
if err != nil {
    return err
}

proof, err := security.SignCommitmentWithSigner(participantID, commitment, frostSigner)
```

## Key Generation

- **Trusted dealer**: `FrostService.GenerateKeys` and `frost keygen`. The dealer sees the whole key.
- **DKG**: `Part1`, `Part2` and `Part3` in `pkg/frost/keygen/dkg`. No single party sees the whole key. Your application carries the messages: broadcast the round 1 packages so that everyone sees the same ones, and send each round 2 package over a confidential and authenticated channel.

## Security

What the library gives you, and what you must do:

- **Nonces**: use each nonce for one signature, keep it private, and discard it afterwards.
- **Shares**: give each participant only its own share, over a confidential and authenticated channel.
- **Timing**: not every operation is constant time, and it differs by ciphersuite. Read the comments of the package you use under `pkg/frost/group/`.
- **Invalid shares**: `AggregateWithVerification` checks each signature share and names the participant whose share fails. Give it one verification key per signer: that signer's secret share times the group generator. `Aggregate` does not check shares, so verify the signature it returns.
- **Errors**: errors carry detail. Pass them through `security.SanitizeError` before you send them to another party.
- **Protected memory**: `pkg/secmem` keeps the secret bytes you give it encrypted in memory, and opens them in locked memory with guard pages.

**IMPORTANT**: Before deploying to production, read the [Security Documentation](docs/security/README.md), especially [Error Sanitization](docs/error-sanitization/user.md) to prevent signing oracle attacks.

## Testing

- **Unit tests**: `make test` runs the tests under `pkg/`.
- **RFC tests**: `make test-rfc` runs the tests under `test/rfc/`. `make test-rfc-full` adds the long timing tests.
- **RFC test vectors**: `go test ./test/testvectors/` compares all 5 ciphersuites with the RFC 9591 vectors.
- **Integration tests**: `make integration-test` signs over HTTP between nodes on this host. `make test-transport` runs them in Docker.
- **Coverage**: `make coverage` measures it and writes a report to `coverage/`.
- **Benchmarks**: `make bench` runs the benchmarks under `pkg/`.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## Related Projects

- [go-frostdkg](https://github.com/jeremyhahn/go-frostdkg) - FROST Distributed Key Generation for trustless key setup
- [go-xkms](https://github.com/jeremyhahn/go-xkms) - Key management and storage
- [go-trusted-ca](https://github.com/jeremyhahn/go-trusted-ca) - Certificate Authority
- [go-trusted-platform](https://github.com/jeremyhahn/go-trusted-platform) - Trusted Computing Platform

## References

- [RFC 9591: The FROST Protocol for Two-Round Schnorr Signatures](https://www.rfc-editor.org/rfc/rfc9591.html)
- [FROST20: Flexible Round-Optimized Schnorr Threshold Signatures](https://eprint.iacr.org/2020/852)

## Acknowledgments

This implementation is based on the FROST protocol as specified in RFC 9591 and the original FROST20 paper by Komlo and Goldberg.

## Support

- **Documentation**: [docs/](docs/)
- **Issues**: [GitHub Issues](https://github.com/jeremyhahn/go-frost/issues)
