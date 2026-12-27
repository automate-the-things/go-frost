# Timing tests

> **Status: NORMATIVE** · Scope: `test/rfc/section7_1_sidechannel_test.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The timing tests look for a relation between secret data and running time. They measure two groups of inputs and compare the means with Welch's t-test. A pass means that this run found no large difference. It does not prove that an operation is constant-time.

## Run the tests

```bash
go test -v -run Timing ./test/rfc/
```

Run them on an idle machine and repeat a failed run before you act on it: other load, frequency scaling and virtual machines all change the result.

| Target | Timing tests | Notes |
|---|---|---|
| `make test-rfc` | Only the two that ignore `-short` | Uses the race detector |
| `make test-rfc-full` | All | Uses the race detector |
| `make coverage-rfc` | All | Uses the race detector. Prints no coverage figure if a test fails |

The race detector changes timings. With it, `TestScalarEqualityTiming` can fail on a machine where the command above passes. Use the command above to judge a result.

CI does not run the timing tests.

## What each test measures

| Test | Compares | Skipped with `-short` |
|---|---|---|
| `TestScalarMultiplicationTiming` | `ScalarMult` with three groups of random scalars | Yes |
| `TestScalarBaseMultiplicationTiming` | `ScalarBaseMult` with two groups of random scalars | Yes |
| `TestNonceGenerationTiming` | Nonce generation with two groups of random secrets | No |
| `TestSignatureShareVerificationTiming` | Verification of valid and invalid shares | Yes |
| `TestScalarEqualityTiming` | `Equal` on equal and unequal scalars | Yes |
| `TestElementEqualityTiming` | `Equal` on equal and unequal elements | Yes |
| `TestHashOperationTiming` | SHA-512 on two groups of random 32-byte inputs | No |

## When a test fails

Each group has 2,000 samples, taken after 200 warm-up runs (1,000 in `TestScalarEqualityTiming`). A test fails when the absolute t-statistic is above 5.0. There are two exceptions:

- `TestHashOperationTiming` only logs its result. It never fails.
- `TestScalarEqualityTiming` does not fail when the t-statistic is above 5.0 and the means differ by less than 5 ns. It logs a note instead. Such a run is over the threshold: read the log, and do not count it as evidence of constant time.

## Limits

- **One ciphersuite.** The tests use `ristretto255_sha512`. They say nothing about `ed25519`, `ed448`, `p256` or `secp256k1`.
- **Random scalars only.** The scalar tests name their groups "small", "large" and "random", but all scalars are uniformly random. Zero, very small scalars and scalars with few set bits are not tested.
- **Means only.** The t-test compares averages. It does not detect a leak that changes the spread, or a leak through the cache.
- **Share verification uses public data.** Its timing does not have to be constant.

## Hashing and secret data

Hashing public data does not have to be constant-time. `H3` is different: its input contains the participant's secret share. Its running time must not depend on the content of that input. `TestHashOperationTiming` calls SHA-512 directly on random data and only logs the result, so it is not a check of `H3`.

## Benchmarks

The same file has benchmarks for speed, not for side channels:

```bash
go test -run '^$' -bench . -benchmem ./test/rfc/
```

## Related

- [Secure memory and side channels](engineering.md)
- [RFC 9591](../reference/rfc9591.txt), Section 7.1
