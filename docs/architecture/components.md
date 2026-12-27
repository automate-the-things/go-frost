# go-frost Architecture Design Summary

> **Status: REFERENCE** · Last verified: 2026-12-27
> As-built component summary of go-frost. Package paths are relative to the repository root.

## Overview

go-frost implements RFC 9591 FROST (Flexible Round-Optimized Schnorr Threshold) signatures. The layers below are listed from the lowest up, and a layer imports only from layers listed before it and from supporting packages. An application can use the service layer, or call the key generation and signing packages directly.

## Architecture Layers

### Layer 1: Group Abstraction (`pkg/frost/group/`)

**Purpose**: Abstract prime-order group operations

**Key Components**:
- `Element` interface: Group element operations (add, negate, equality, copy)
- `Scalar` interface: Scalar field operations (add, sub, mul, inv, compare, zeroize)
- `Group` interface: Group operations (scalar multiplication, serialization, random generation, cofactor)

**Design Decisions**:
- Interface-based design allows multiple group implementations (Ed25519, Ed448, ristretto255, P-256, secp256k1)
- Fixed-length serialization for each group

### Layer 2: Ciphersuite Abstraction (`pkg/frost/ciphersuite/`)

**Purpose**: Combine group + hash functions for complete FROST instantiation

**Key Components**:
- `Ciphersuite` interface: Combines group with domain-separated hash functions
- Five standard ciphersuite IDs (Ed25519, ristretto255, Ed448, P-256, secp256k1)
- `suites` subpackage: resolves an identifier or name to a ciphersuite, and is
  where FIPS 140-3 selection policy is applied

**Design Decisions**:
- H1-H5 domain-separated hash functions as RFC 9591 requires, plus `HDKG` and `HID`
- `HashToCurve` maps bytes to a group element. The signing protocol does not use it
- `Hooks` and `GetHooks` define optional customization points. The library does not call them; an application that uses hooks calls them itself
- The selectable set is closed to exactly the five RFC 9591 suites. An
  extensible registry would admit a suite the FIPS policy table knows nothing
  about, and `suites.Get` would then pass it. Code needing a non-standard suite
  constructs it directly and passes the `Ciphersuite` value along; it does not
  become selectable by name

### Layer 3: Helpers (`pkg/frost/helpers/`)

**Purpose**: Protocol helper functions

**Key Components**:
- `NonceGenerator`: Nonce generation (RFC 9591 Section 4.1). The signing layer does not use it; `Participant.RoundOne` generates its own nonces
- `PolynomialHelper`: Polynomial operations (evaluate, interpolate)
- `BindingFactorComputer`: Compute binding factors per RFC 9591
- `GroupCommitmentComputer`: Aggregate participant commitments
- `ChallengeComputer`: Compute signature challenge
- `CommitmentListEncoder`: Encode/validate commitment lists

**Design Decisions**:
- Each helper has its own interface, so it can be tested alone

### Layer 4: Key Generation (`pkg/frost/keygen/`)

**Purpose**: Create, refresh and repair key shares

**Key Components**:
- `TrustedDealerKeygen` and the `Dealer` interface: Trusted dealer key generation (RFC 9591 Appendix C)
- `VSS` interface: Verifiable Secret Sharing (Appendix C.2)
- `Reconstruct`: Recover the group secret from enough shares
- `keygen/dkg`: Distributed key generation in three steps (`Part1`, `Part2`, `Part3`), with no dealer
- `keygen/refresh`: Replace the shares and keep the group key (`ComputeRefreshingShares`, `ApplyRefreshShare`)
- `keygen/repairable`: Rebuild a lost share with the help of other participants (`RepairShareStep1`, `RepairShareStep2`, `RepairShareStep3`)

**Design Decisions**:
- Shares are points on a Shamir polynomial of degree `minSigners - 1`
- `minSigners` is at least 2
- DKG, refresh and repair are extensions. RFC 9591 does not define them
- The packages compute messages and do not send them. The application delivers secret shares over a private, authenticated channel

### Layer 5: Signing Protocol (`pkg/frost/signing/`)

**Purpose**: Two-round FROST signing protocol

**Key Components**:
- `Participant` interface: Individual signer (round 1, round 2, verification)
- `Aggregator` interface: Signature share aggregation
- `Coordinator` interface: Optional protocol orchestration

**Design Decisions**:
- `Participant` performs one signer's local operations. `Coordinator` runs a set of `Participant` values in one process
- `Coordinator` is optional. Signers on separate hosts use `Participant` and `Aggregator` with the application's own transport
- Share checking depends on the call:
  - `Aggregator.AggregateWithVerification` and `signing.Aggregate` check each share and name the first bad signer
  - `AggregateWithStrategy` checks no shares, stops at the first bad one, or reports all of them, as the strategy says
  - `Aggregator.Aggregate` and `Coordinator.Sign` do not check shares
- No aggregation call verifies the finished signature. The caller does, with `Aggregator.Verify` or `signing.VerifySignature`
- The caller uses each nonce for one signature, keeps it private, and discards it afterwards

See [two-round signing](../two-round-signing/engineering.md) for the full contract.

### Layer 6: Service Layer (`pkg/frost/service/`)

**Purpose**: Key generation, signing and verification for a process that holds every signer's key package

**Key Components**:
- `FrostService` interface: `GenerateKeys`, `Sign`, `Verify`, `VerifyKeyShare`
- `SigningSession` interface: Collects the commitments and shares of one signing
- `SessionManager` interface: Creates, finds, lists and deletes sessions, in memory

**Design Decisions**:
- The service layer is optional. Distributed signing calls the signing layer directly
- `GenerateKeys` uses a trusted dealer. DKG, refresh and repair are called through their own packages
- `Sign` does not check shares or verify the result. The caller calls `Verify` afterwards
- A session does not check or aggregate shares. The caller does that with an `Aggregator`
- Sessions have no timeout. The application sets its own deadlines

## Core Type Definitions (`pkg/frost/types.go`)

**Key Types**:
- `Identifier`: Participant identifier (`uint32`, non-zero)
- `SigningCommitments`: Round 1 commitments (hiding + binding)
- `SigningNonces`: Secret nonces from round 1
- `SignatureShare`: Participant's signature contribution
- `Signature`: Complete FROST signature (R, z)
- `KeyPackage`: Participant's key material
- `Polynomial`: Secret sharing polynomial
- `Configuration`: FROST parameters (min/max signers, group)

`DeriveIdentifier` and `DeriveIdentifierFromString` in `pkg/frost/identifier.go` derive an `Identifier` from arbitrary bytes or a string.

## Error Handling (`pkg/frost/errors.go`)

**Base Errors**:
- `ErrInvalidParameters`, `ErrInvalidParticipant`
- `ErrInvalidCommitment`, `ErrInvalidSignatureShare`
- `ErrInvalidThreshold`, `ErrInsufficientParticipants`
- `ErrDeserializationFailed`, `ErrIdentityElement`
- `pkg/frost/errors.go` holds the full list

**Wrapped Errors**:
- `ParameterError`: Contextual parameter validation errors
- `ParticipantError`: Participant-specific errors with ID
- `VerificationError`: Verification failure context
- `SignatureShareError`, `ProofOfKnowledgeError`, `SecretShareError`: Failures that name the participants at fault

All wrappers support `errors.Is` and `errors.As`. `GetCulprits` returns the participants named by an error that implements `CulpritError`.

## Build System (Makefile)

**Targets**:
- `make test`: Run unit tests on the host, for the `pkg/` packages that have in-package tests. `go test ./pkg/...` runs every package
- `make integration-test`: Run the transport tests in `test/transport/`, on the host
- `make test-transport`: Build `test/transport/Dockerfile` and run the same tests in a container
- `make test-rfc`: Run the RFC 9591 tests in `test/rfc/`
- `make test-rfc-full`: The same, with the timing tests
- `make coverage`: Generate coverage reports
- `make coverage-<package>`: Per-package coverage (frost, group, ciphersuite, helpers, signing, keygen, service, rfc)
- `make bench`: Run benchmarks
- `make lint`: Run golangci-lint and actionlint
- `make fmt`: Format code
- `make docker-build`, `make docker-run`: Build and run a container image of the `frost` CLI

## Security

- Random values come from `crypto/rand`
- No `unsafe` in the library packages (only the `cmd/libfrost` C bindings use it)
- `secmem.ZeroBytes` overwrites a byte slice. Go may keep other copies of the same value in memory. See [secure memory](../secure-memory/engineering.md)
- The caller uses each nonce for one signature, keeps it private, and discards it afterwards
- The caller authenticates commitments and shares that arrive over a network. See [participant authentication](../participant-authentication/user.md)

### Timing

Timing behavior depends on the ciphersuite, because each group uses a different arithmetic library:

| Group | Arithmetic | Known variable-time operations in the group package |
|---|---|---|
| Ed25519 | `filippo.io/edwards25519` | `Scalar.Compare` |
| ristretto255 | `github.com/gtank/ristretto255` | `Scalar.Compare` |
| Ed448 | `github.com/cloudflare/circl/ecc/goldilocks` | `Scalar.Compare`; `Scalar.Inv` and the range check in `DeserializeScalar`, which use `math/big`; element comparison |
| P-256 | `crypto/elliptic` for points, `filippo.io/bigmod` for scalars | `Scalar.Compare`, `Scalar.Inv`; point coordinates are held in `math/big`; `ScalarMult` returns early for a zero scalar or the identity |
| secp256k1 | `gitlab.com/yawning/secp256k1-voi` | `Scalar.Compare` |

The library calls `Inv` only on values computed from public participant identifiers, and does not call `Compare`. Do not call either with a secret scalar. The timing tests in `test/rfc/` are statistical and do not prove constant time.

## RFC 9591 Compliance

Where each part of the RFC is implemented:

| RFC 9591 | Package |
|---|---|
| Prime-order group (Section 3.1) | `pkg/frost/group/` |
| Hash functions (Section 3.2), ciphersuites (Section 6) | `pkg/frost/ciphersuite/` |
| Nonce generation (4.1) | `pkg/frost/signing/` (`RoundOne`), `pkg/frost/helpers/` (`NonceGenerator`) |
| Polynomials (4.2), list operations (4.3), binding factors (4.4), group commitment (4.5), signature challenge (4.6) | `pkg/frost/helpers/` |
| Two-round signing protocol (Section 5) | `pkg/frost/signing/` |
| Trusted dealer key generation (Appendix C), VSS (Appendix C.2) | `pkg/frost/keygen/` |

## Tests

- Unit tests sit beside the code in `pkg/` and `cmd/`. They run in one process. The storage tests write to temporary directories
- `test/rfc/` checks behavior against RFC 9591 section by section
- `test/testvectors/` checks the RFC 9591 Appendix E vectors
- `test/transport/` runs signers as separate HTTP nodes on loopback addresses. It needs the `integration` build tag
- Benchmarks are in `_test.go` files under `pkg/` and `test/rfc/`

## File Structure

```
go-frost/
├── pkg/frost/               # Core FROST library
│   ├── types.go
│   ├── errors.go
│   ├── identifier.go
│   ├── group/              # Group abstraction + implementations
│   │   ├── ed25519/
│   │   ├── ed448/
│   │   ├── p256/
│   │   ├── ristretto255/
│   │   └── secp256k1/
│   ├── ciphersuite/        # Ciphersuite abstraction + implementations
│   │   ├── ed25519_sha512/
│   │   ├── ed448_shake256/
│   │   ├── p256_sha256/
│   │   ├── ristretto255_sha512/
│   │   ├── secp256k1_sha256/
│   │   └── suites/         # Ciphersuite selection by name
│   ├── helpers/            # Protocol helpers
│   │   └── testutil/       # Mock group and ciphersuite for tests
│   ├── signing/            # Signing protocol
│   ├── keygen/             # Key generation (dealer, DKG, refresh, repairable)
│   │   ├── dkg/
│   │   ├── refresh/
│   │   └── repairable/
│   ├── keystore/           # Key package storage
│   ├── security/           # Authentication, validation, reputation, error sanitization
│   ├── serialization/      # Binary encoding of protocol messages
│   └── service/            # Service layer
├── pkg/secmem/             # Secure memory (memguard enclaves, byte-slice zeroing)
├── pkg/signer/             # Signer abstraction
├── pkg/storage/            # Storage backends
├── cmd/frost/              # Command-line tool
├── cmd/libfrost/           # C bindings
├── test/rfc/               # RFC 9591 section tests
├── test/testvectors/       # RFC 9591 Appendix E vectors
├── test/transport/         # Signing over HTTP
├── docs/                   # Documentation
├── Dockerfile
├── Makefile
├── go.mod
└── README.md
```
