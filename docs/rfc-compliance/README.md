# RFC 9591 Compliance

> **Status: NORMATIVE** · Scope: RFC 9591 conformance of go-frost · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

go-frost implements the FROST threshold signature scheme specified in [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html). This page maps each part of the RFC to the code, and lists what the RFC leaves to the application. RFC 9591 is an informational document of the Crypto Forum Research Group; it is not an IETF standard, and this page is not a certification of conformance.

## RFC 9591 Overview

FROST (Flexible Round-Optimized Schnorr Threshold) lets any `MIN_PARTICIPANTS` of `MAX_PARTICIPANTS` key holders produce one Schnorr signature in two rounds.

### What the RFC claims

Section 7 states the security goal and its assumptions:

- **Goal**: existential unforgeability under chosen message attacks (EUF-CMA). The hash function is modeled as a random oracle.
- **Corruption bound**: the Coordinator and at most `MIN_PARTICIPANTS-1` participants may be corrupted.
- **Key shares**: they are generated and distributed securely.
- **Channel**: signing messages may travel over a public channel, as long as it is authenticated and reliable.

### What the RFC does not claim

- **Robustness**: FROST does not provide it (Sections 5.4 and 7). Every participant selected for a signing run must complete it honestly. One participant that sends a bad share or stops answering prevents the signature.
- **Post-quantum security, downgrade prevention and metadata protection** are also outside its goals (Section 7).

## Implemented Components

### Core Protocol (RFC 9591 Sections 3 to 6)

| RFC section | Title | Code |
|---|---|---|
| 3.1 | Prime-Order Group | `pkg/frost/group` |
| 3.2 | Cryptographic Hash Function | `pkg/frost/ciphersuite` |
| 4 | Helper Functions | `pkg/frost/helpers` |
| 5.1 | Round One - Commitment | `Participant.RoundOne` in `pkg/frost/signing` |
| 5.2 | Round Two - Signature Share Generation | `Participant.RoundTwo` |
| 5.3 | Signature Share Aggregation | `Aggregator.Aggregate`, `Aggregator.Verify` |
| 5.4 | Identifiable Abort | `Aggregator.AggregateWithVerification` |
| 6 | Ciphersuites | `pkg/frost/ciphersuite`, one package per suite |
| Appendix C | Trusted Dealer Key Generation | `NewDealer` in `pkg/frost/keygen` |

### Caller Duties in the Signing Protocol

- **Input validation (5.2, 5.3)**: deserialize every received element and scalar with the group's `DeserializeElement` and `DeserializeScalar`, and stop if either fails. Before round two, each signer checks that its own identifier and commitments are in the commitment list.
- **Signature check (5.3)**: `FrostService.Sign`, `Coordinator.Sign` and `Aggregator.Aggregate` return the aggregate without verifying it. Verify it with the group public key before releasing it.
- **Identifiable abort (5.4)**: the same three calls do not say which signer sent a bad share. To find out, call `AggregateWithVerification` with each signer's public verification key (the generator multiplied by that signer's secret share). It stops at the first invalid share and returns an error that carries that signer's identifier. It cannot identify a participant that does not answer.

Acting on a misbehaving participant is out of scope for the RFC. See [Identifiable Abort](../identifiable-abort/engineering.md).

### Security Considerations (RFC 9591 Section 7)

| RFC section | Title | In go-frost |
|---|---|---|
| 7.1 | Side-Channel Mitigations | See [Secure Memory](../secure-memory/engineering.md) |
| 7.2 | Optimizations | The RFC recommends against the optimization it describes. go-frost does not use it: each participant has its own binding factor |
| 7.3 | Nonce Reuse Attacks | Caller duty: use each nonce for one signature, keep it private, discard it afterwards |
| 7.4 | Protocol Failures | Functions return an error. The caller aborts the run, and a retry starts again at round one |
| 7.5 | Removing the Coordinator Role | No dedicated mode. Any party that holds the commitments and signature shares can run an `Aggregator` |
| 7.6 | Input Message Hashing | Signing takes the message as given. Pre-hashing is up to the application: see [Pre-Hashing](../pre-hashing/user.md) |
| 7.7 | Input Message Validation | `MessageValidator` in `pkg/frost/security`. Signing does not call it, so each signer runs its checks before round two |

**Authentication.** Section 7 assumes an authenticated channel, and Section 5.4 relies on it to name the signer that misbehaved. Without it, a bad share can be blamed on the wrong participant. `pkg/frost/security` has `ParticipantAuthenticator` and an Ed25519 implementation. The signing calls do not run it on their own: call the authenticator's `AuthenticateCommitment` and `AuthenticateSignatureShare` for every message received. See [Participant Authentication](../participant-authentication/user.md).

The rest of the security documentation is indexed in [../security/README.md](../security/README.md).

## Test Coverage

- **RFC test vectors (Appendix E)**: `test/testvectors`, for all five ciphersuites
- **Section-by-section tests**: `test/rfc`. Most of them use the ristretto255 suite
- **Unit tests**: next to each package
- **Transport tests**: `test/transport`, behind the `integration` build tag

CI does not run `test/rfc` or `test/testvectors`. Run them locally.

## Ciphersuite Support

All five ciphersuites of RFC 9591 Section 6 are implemented:

| RFC section | Ciphersuite | Test vectors |
|---|---|---|
| 6.1 | FROST(Ed25519, SHA-512) | E.1 |
| 6.2 | FROST(ristretto255, SHA-512), the RFC's recommended suite | E.3 |
| 6.3 | FROST(Ed448, SHAKE256) | E.2 |
| 6.4 | FROST(P-256, SHA-256) | E.4 |
| 6.5 | FROST(secp256k1, SHA-256) | E.5 |

## Compliance Verification

```bash
# Check the implementation against the RFC test vectors
go test -v ./test/testvectors/

# Run the section-by-section tests without the intensive timing tests
make test-rfc

# Run all of them, timing tests included
make test-rfc-full
```

The timing tests can fail on a busy machine, or because of the race detector, which both targets use. See the [Testing Guide](../guides/testing.md#rfc-compliance-tests).

## Beyond the RFC

These parts are not specified by RFC 9591:

1. **Service layer** (`pkg/frost/service`): `FrostService` runs key generation, signing and verification in one process.
2. **Sessions** (`SessionManager`): collects commitments and signature shares for a signing run. It does not aggregate them; use an `Aggregator` for that.
3. **Other key operations** (`pkg/frost/keygen`): distributed key generation (`dkg`), share refresh (`refresh`) and share repair (`repairable`). The RFC leaves key generation out of scope apart from the trusted dealer in Appendix C.
4. **Security helpers** (`pkg/frost/security`): participant authentication, reputation tracking, message validation and error sanitization. The caller wires them in.

## References

- [RFC 9591: The FROST Protocol](https://www.rfc-editor.org/rfc/rfc9591.html)
- [FROST20 Paper](https://eprint.iacr.org/2020/852)
- [Security Documentation](../security/README.md)
