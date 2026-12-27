# RFC 9591 Compliance Tests

> **Status: REFERENCE** · Last verified: 2026-12-27
> The tests in `test/rfc`: which part of RFC 9591 each file covers and how to run it.

These tests follow the section structure of RFC 9591, so the tests for one part of the protocol can be found and run on their own. Except for `endianness_consistency_test.go`, they use the FROST(ristretto255, SHA-512) ciphersuite or no ciphersuite at all. The checks against the RFC test vectors for all five ciphersuites are in [test/testvectors](../testvectors/).

## Files

### Protocol sections

| File | RFC 9591 section | Covers |
|---|---|---|
| `section3_test.go` | 3.1, 3.2 | Prime-order group operations; hash functions H1 to H5 |
| `section4_test.go` | 4.1 to 4.6 | Nonce generation, polynomials, list operations, binding factors, group commitment, signature challenge |
| `section5_test.go` | 5.1 to 5.4 | Round one, round two, share aggregation, identifiable abort, complete signing flows |
| `section6_test.go` | 6.2, 6.6 | Sizes, identifier, group and hash functions of FROST(ristretto255, SHA-512) |

### Security considerations

| File | Covers |
|---|---|
| `section7_1_sidechannel_test.go` | Statistical timing tests and benchmarks (Section 7.1) |
| `section7_2_authentication_test.go` | Authenticated commitments and signature shares |
| `section7_3_nonce_reuse_test.go` | The commitment tracker in `pkg/frost/security` (Section 7.3) |
| `section7_4_abort_test.go` | Misbehavior records, exclusion and reinstatement of participants |
| `section7_5_error_handling_test.go` | Error sanitization modes |
| `section7_6_input_message_hashing_test.go` | Signing the full message; domain separation for a caller's pre-hash (Section 7.6) |
| `section7_7_validation_test.go` | Message validators (Section 7.7) |

The numbers in three of these file names do not match the RFC: its Section 7.2 is "Optimizations", its Section 7.4 is "Protocol Failures" and its Section 7.5 is "Removing the Coordinator Role". Those three files test go-frost features, not requirements of the sections they are numbered after.

### Appendices

| File | RFC 9591 appendix | Covers |
|---|---|---|
| `appendixc_test.go` | C, C.1, C.2 | Trusted dealer key generation, Shamir secret sharing, verifiable secret sharing |
| `appendixd_test.go` | D, D.1, D.2 | Random scalar generation, rejection sampling, wide reduction |
| `appendixe_test.go` | E, E.3 | The ristretto255 test vector is present and complete; its values are checked in `test/testvectors` |

### Other files

| File | Covers |
|---|---|
| `endianness_consistency_test.go` | Participant identifiers are encoded the same way in key generation and signing. The tests whose names end in `_AllCiphersuites` run on all five ciphersuites |
| `helper.go` | Helpers shared by the tests |

## Running the tests

Run these from the repository root.

| Command | Runs |
|---|---|
| `make test-rfc` | The suite with `-short`, which skips the timing tests except `TestNonceGenerationTiming` and `TestHashOperationTiming` |
| `make test-rfc-full` | The whole suite, timing tests included |
| `make coverage-rfc` | The whole suite, with a coverage profile in `coverage/rfc.out`. The profile covers the helpers in `test/rfc`, not the library in `pkg/` |

These targets use the race detector, which needs cgo and a C compiler.

The timing tests compare measurements of very short operations and can fail on a busy machine. Run them on an idle one. `make test` and the CI workflows do not run this directory.

Select tests by name with `-run`:

```bash
# One section or appendix
go test ./test/rfc -v -run Section3
go test ./test/rfc -v -run Section4
go test ./test/rfc -v -run Section5
go test ./test/rfc -v -run Section6
go test ./test/rfc -v -run AppendixC
go test ./test/rfc -v -run AppendixD
go test ./test/rfc -v -run AppendixE

# One subsection
go test ./test/rfc -v -run Section4_4
go test ./test/rfc -v -run Section7_6

# The timing tests (Section 7.1)
go test ./test/rfc -v -run Timing

# The benchmarks, without the tests
go test ./test/rfc -run '^$' -bench . -benchmem

# Identifier encoding
go test ./test/rfc -v -run 'TestEndianness|TestIdentifier'
```

## Test names

Most tests are named after the section they belong to:

```
TestSection<X>_<Y>_<Description>
TestAppendix<X>_<Y>_<Description>
```

`<X>` is the section number or appendix letter. `<Y>` is the subsection and is left out when a test covers the whole section. Examples: `TestSection3_1_PrimeOrderGroup`, `TestSection4_4_BindingFactors`, `TestSection5_1_RoundOneCommitment`, `TestAppendixC_TrustedDealerKeyGeneration`.

Two files do not follow the pattern. Tests in `section7_1_sidechannel_test.go` end in `Timing`, and tests in `endianness_consistency_test.go` start with `TestEndianness_` or `TestIdentifier`.

## Related tests

- Unit tests sit next to the code in `pkg/` and `cmd/`.
- [test/testvectors](../testvectors/) checks the RFC 9591 Appendix E vectors for all five ciphersuites.
- [test/transport](../transport/README.md) runs the signing protocol over HTTP.

## References

- [RFC 9591: The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures](../../docs/reference/rfc9591.txt)
- [FROST: Flexible Round-Optimized Schnorr Threshold Signatures](../../docs/reference/2020-852.pdf)
