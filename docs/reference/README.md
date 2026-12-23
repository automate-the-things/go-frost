# Reference Documents

> **Status: REFERENCE** · Last verified: 2026-12-23
> The published documents go-frost is built from, kept here for reference.
> They belong to their authors; this index says which code follows them.

| File | Title | Authors | Date | Implementing packages |
|---|---|---|---|---|
| [rfc9591.txt](rfc9591.txt) | RFC 9591, *The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures* | D. Connolly, C. Komlo, I. Goldberg, C. A. Wood | June 2024 | `pkg/frost/signing`, `pkg/frost/helpers`, `pkg/frost/ciphersuite`, `pkg/frost/group`, `pkg/frost/keygen` |
| [2020-852.pdf](2020-852.pdf) | *FROST: Flexible Round-Optimized Schnorr Threshold Signatures* | Chelsea Komlo, Ian Goldberg | December 22, 2020 | `pkg/frost/keygen/dkg`, `pkg/frost/signing` (`Preprocess`) |

## RFC 9591

Source: <https://www.rfc-editor.org/info/rfc9591>, the address printed in the document. It is an Informational RFC of the IRTF, a product of the Crypto Forum Research Group.

The RFC is the specification for two-round signing, the ciphersuites and trusted dealer key generation.

| Section | Subject | Code |
|---|---|---|
| 3.1 | Prime-order group | `pkg/frost/group` |
| 3.2 | Hash functions H1 to H5 | `pkg/frost/ciphersuite` |
| 4 | Helper functions | `pkg/frost/helpers` |
| 5.1, 5.2 | Commitment and signature share generation | `Participant.RoundOne` and `Participant.RoundTwo` in `pkg/frost/signing` |
| 5.3 | Signature share aggregation | `Aggregator.Aggregate` in `pkg/frost/signing` |
| 5.4 | Identifiable abort | `Aggregator.AggregateWithVerification` in `pkg/frost/signing` |
| 6.1 | FROST(Ed25519, SHA-512) | `pkg/frost/ciphersuite/ed25519_sha512` |
| 6.2 | FROST(ristretto255, SHA-512) | `pkg/frost/ciphersuite/ristretto255_sha512` |
| 6.3 | FROST(Ed448, SHAKE256) | `pkg/frost/ciphersuite/ed448_shake256` |
| 6.4 | FROST(P-256, SHA-256) | `pkg/frost/ciphersuite/p256_sha256` |
| 6.5 | FROST(secp256k1, SHA-256) | `pkg/frost/ciphersuite/secp256k1_sha256` |
| Appendix C | Trusted dealer key generation | `pkg/frost/keygen` |
| Appendix E | Test vectors | `test/testvectors` |

`test/rfc` holds further tests, in files named after the RFC's sections.

## FROST paper

Source: <https://eprint.iacr.org/2020/852.pdf>. The paper does not print its own address; this is the one RFC 9591 cites for it as [FROST20].

The paper covers two subjects that RFC 9591 leaves out of scope or to the application:

| Part | Subject | Code |
|---|---|---|
| Section 5.1, Figure 1 | Distributed key generation | `pkg/frost/keygen/dkg` is based on it: `Part1`, `Part2`, `Part3` |
| Section 5.2, Figure 2 | Generating commitments before the message is known | `Preprocess` in `pkg/frost/signing` |

Where the paper and the RFC describe signing differently, go-frost follows the RFC. For example, `pkg/frost/helpers` computes binding factors as in RFC 9591 Section 4.4, with the group public key among the inputs.
