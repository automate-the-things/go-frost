# go-frost specification

> **Status: NORMATIVE** · Scope: go-frost · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

## Purpose

go-frost is a Go implementation of the FROST threshold Schnorr signature scheme specified in RFC 9591, covering all five RFC ciphersuites.
It is a library layer: it owns the cryptographic protocol (key generation, two-round signing, aggregation, verification) and the key-share handling around it.
Go applications consume it through `pkg/frost/service` and the protocol packages; operators use the `frost` CLI; C and other FFI callers use `libfrost`.

## Boundaries

- Owns: the RFC 9591 protocol, its five ciphersuites and prime-order groups, and the RFC test vectors.
- Owns: trusted-dealer key generation, VSS, distributed key generation rounds, key refresh and share repair.
- Owns: key-share storage interfaces with memory and file backends, and a `crypto.Signer` abstraction for message authentication.
- Owns: secure memory for secrets, and library types for nonce tracking, participant authentication, misbehavior tracking and error sanitization. The application wires these types in.
- Never: provides a network transport or a long-running service; callers carry protocol messages between participants.
- Never: claims FIPS compliance; FIPS mode is a ciphersuite selection policy only.
- Never: substitutes a ciphersuite silently; an unknown name or enum is an error.
- Never: uses `unsafe` in shipped code outside the C bindings in `cmd/libfrost`.

## Features

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| rfc9591-ciphersuites | shipped | Implements FROST(Ed25519, SHA-512), FROST(ristretto255, SHA-512), FROST(Ed448, SHAKE256), FROST(P-256, SHA-256) and FROST(secp256k1, SHA-256) in `pkg/frost/ciphersuite` over the groups in `pkg/frost/group`. `test/testvectors` checks each suite against its RFC 9591 Appendix E vector. | [docs/rfc-compliance/](rfc-compliance/README.md) |
| ciphersuite-selection | shipped | `pkg/frost/ciphersuite/suites` resolves a suite by identifier, short name, long name or RFC context string, case-insensitively. An empty name resolves to the default, which is ristretto255 outside FIPS mode. An unknown name returns `ErrUnknownCiphersuite`. | none |
| fips-selection-policy | shipped | Under `GODEBUG=fips140=on` or `fips140=only` the default suite is P-256. Under `fips140=only` a non-selectable suite returns `ErrNotFIPSSelectable`; under `fips140=on` an explicit choice is honoured. The policy claims nothing beyond selection. | none |
| trusted-dealer-keygen | shipped | `pkg/frost/keygen` generates key packages and the group public key for a MinSigners-of-MaxSigners configuration. Shares carry VSS commitments that participants can verify. Secret reconstruction is available for recovery. | [docs/guides/implementation.md](guides/implementation.md) |
| distributed-keygen | shipped | `pkg/frost/keygen/dkg` generates a group key without a dealer in three parts. Part 1 creates a commitment and a proof of knowledge, part 2 verifies every proof, and part 3 verifies each received share and derives the group public key and verifying shares. An invalid proof or share returns an error that names its sender, and the run stops there. The caller supplies the broadcast and confidential channels. | none |
| dkg | planned | Distributed key generation round functions with identifiable abort. A DKG among n participants yields a group key whose threshold signs. A cheating participant is named. | none |
| key-refresh | shipped | `pkg/frost/keygen/refresh` replaces the shares of an existing group and keeps its group key, participants and threshold. A trusted dealer runs `ComputeRefreshingShares`. `ApplyRefreshShare` verifies a refresh share against its commitment before applying it. | none |
| resharing | planned | A group key is reshared to a new participant set and threshold without changing the group key. After resharing, the new set signs under the same key and the old shares sign nothing. | none |
| share-repair | shipped | `pkg/frost/keygen/repairable` implements the repairable threshold scheme. At least two helper participants restore a lost participant's share. The restored share is verified when the caller supplies the VSS commitment. | none |
| two-round-signing | shipped | `pkg/frost/signing` provides the participant, coordinator and aggregator roles of the RFC two-round protocol. `signing.Aggregate` and `AggregateWithVerification` verify each signature share before aggregation. `Coordinator.Sign` and the service aggregate without checking shares, so their callers verify the final signature. | [docs/architecture/](architecture/README.md) |
| identifiable-abort | shipped | `signing.AggregateWithStrategy` verifies signature shares and names the participants who sent invalid ones. The caller can stop at the first cheater, collect all of them or disable the check. `frost.GetCulprits` returns the named participants from an error. The caller supplies each participant's verification key. | [docs/guides/abort-protocol.md](guides/abort-protocol.md) |
| nonce-preprocessing | shipped | `signing.Preprocess` generates batches of nonces and commitments ahead of signing. `PreprocessedNonces.Next` hands out each nonce once. | none |
| rerandomized-signing | shipped | `pkg/frost/signing` implements rerandomized FROST for unlinkable signatures. A signature verifies under the randomized public key. | none |
| batch-verification | shipped | `signing.NewBatchVerifier` verifies many signatures for one ciphersuite together. A failed batch does not say which signature is invalid. | none |
| pre-hashing | shipped | The guide states how an application can hash a large or streamed message before signing under RFC 9591 §7.6. The library has no pre-hashing API and signs exactly the bytes it is given. | [docs/guides/pre-hashing.md](guides/pre-hashing.md) |
| service-api | shipped | `pkg/frost/service` wraps trusted-dealer key generation, signing and verification behind one service per ciphersuite. A session manager tracks signing sessions and collects their commitments and shares; it does not aggregate a signature. Errors are typed. | [docs/api/reference.md](api/reference.md) |
| versioned-serialization | shipped | `pkg/frost/serialization` encodes signatures, signing commitments, signature shares, public keys and secret shares behind a header with version, ciphersuite and data type. Decoding rejects a mismatch in any of the three with a typed error. | none |
| keystore | shipped | `pkg/frost/keystore` stores key packages in memory, on file or through a caller's `StorageBackend`. `keystore.NewMemoryStorage` and `keystore.NewFileStorage` are the built-in backends. `pkg/storage` has its own `Backend` interface, which does not satisfy `StorageBackend`. The file backend does not encrypt shares at rest; it relies on file permissions. | [docs/guides/keystore.md](guides/keystore.md) |
| crypto-signer | shipped | `pkg/signer` exposes software Ed25519 keys and any caller-supplied `crypto.Signer` through one interface. An HSM or TPM key works through its own `crypto.Signer`; no hardware driver ships. | none |
| nonce-reuse-prevention | shipped | `pkg/frost/security` provides trackers that report a commitment already recorded in the same session. The application calls them. | [docs/security/](security/README.md) |
| participant-authentication | shipped | `pkg/frost/security` signs and verifies commitments and signature shares with Ed25519 or a `crypto.Signer`. The application verifies the proofs; `Coordinator.Sign` does not. | [docs/security/channel-security.md](security/channel-security.md) |
| misbehavior-tracking | shipped | A reputation tracker records misbehaving participants and excludes them at configured thresholds. A coordinator built with a tracker refuses commitments from excluded participants. No tracker is active unless the caller supplies one. | [docs/security/misbehavior-tracking.md](security/misbehavior-tracking.md) |
| error-sanitization | shipped | `security.SanitizeError` strips detail that could serve as a signing oracle. The application calls it before returning an error to a remote party. | [docs/security/error-sanitization.md](security/error-sanitization.md) |
| secure-memory | shipped | `pkg/secmem` holds secret bytes in locked memory with guard pages and an encrypted enclave. `secmem.ZeroBytes` scrubs owned byte slices. Scalars inside the group libraries are outside its control. | [docs/security/side-channel-protection.md](security/side-channel-protection.md) |
| frost-cli | shipped | `cmd/frost` provides keygen, sign, commit, collect-commitments, sign-share, collect-shares, aggregate, verify, version and help. `sign` takes exactly two signers; a larger set uses the commit, sign-share and aggregate commands. An unknown `--ciphersuite` exits 1. | [docs/getting-started/](getting-started/README.md) |
| c-library | shipped | `cmd/libfrost` builds a shared and a static library exporting key generation, signing and verification. `frost_sign` does not yet accept the key packages that `frost_generate_keys` returns. An unknown ciphersuite enum returns `FROST_ERR_INVALID_PARAMS`. A suite excluded by FIPS enforcement returns `FROST_ERR_CIPHERSUITE_NOT_ALLOWED`. | none |
| fips-builds | shipped | `make build-fips` and `make build-lib-fips` build the CLI and the libraries with `GOFIPS140=latest`. The builds claim no FIPS validation. | none |
| distributed-transport-tests | shipped | `test/transport` runs a coordinator and participant nodes that exchange protocol messages over HTTP. `make integration-test` runs it on the host and `make test-transport` runs it in a Docker container. | none |
| release-alpha | shipped | `make release-alpha VERSION=vX.Y.Z-alpha` cuts a signed, annotated tag from an explicit version. It refuses without a matching CHANGELOG section or while a `changelog.d/` fragment remains. `make changelog-assemble` folds fragments into the release section. | none |
| docs-match-main | in progress | The SPEC statuses, every docs/<feature>/ folder, the README, the API and SDK reference and the operator guides describe what main does today (#90). | none |
| sbom | planned | Every release publishes a signed CycloneDX JSON SBOM for each artifact it ships, attached to the GitHub release. Every pull request checks the licences of all resolved dependencies against `docs/licence-allowlist`. A licence off the allowlist fails the pull request. | none |
| fips140-only-operation | future | The project states its compliance position for P-256 scalar arithmetic that runs outside the Go Cryptographic Module boundary. It also states whether the library supports `GODEBUG=fips140=only`. | none |

## Interfaces

- SDK: Go module `github.com/jeremyhahn/go-frost`; entry points `pkg/frost/service`, `pkg/frost/signing`, `pkg/frost/keygen`, `pkg/frost/ciphersuite/suites`.
- CLI: `frost` (`cmd/frost`), file-based distributed signing with JSON key, commitment, share and signature files.
- API: C ABI `libfrost` (`cmd/libfrost`): `frost_version`, `frost_generate_keys`, `frost_sign`, `frost_verify`, `frost_free_string`, `frost_free_bytes`.

## Release criteria

- Every feature row that the Dev complete milestone covers is `shipped`, and the exported API is stable.
- `make ci` passes: lint, security, static analysis, unit tests and build.
- `make test-rfc` and `go test ./test/testvectors/...` pass, covering the RFC 9591 vectors on all five ciphersuites.
- The `fips` CI job passes the RFC 9591 Appendix E.4 check and a P-256 keygen, sign and verify through the selection API.
- `make integration-test` and `make test-transport` pass.
- `CHANGELOG.md` carries the release section and no `changelog.d/` fragment remains.
