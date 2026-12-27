# Two-Round Signing: Engineering

> **Status: NORMATIVE** · Scope: go-frost · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Two-round signing implements RFC 9591 Section 5. The code is in `pkg/frost/signing/`, on top of `pkg/frost/helpers/`. `pkg/frost/service/` wraps it for a process that holds every signer's key package.

Related pages: [user guide](user.md), [architecture](architecture.md), [identifiable abort](../identifiable-abort/engineering.md), [component summary](../architecture/components.md).

## Exported surface

### Interfaces

| Type | Constructor | Methods |
|---|---|---|
| `Participant` | `NewParticipant(keyPackage, suite)` | `Identifier`, `MinSigners`, `RoundOne`, `RoundTwo`, `VerifySignatureShare` |
| `Aggregator` | `NewAggregator(suite, minSigners)` | `Aggregate`, `AggregateWithVerification`, `Verify` |
| `Coordinator` | `NewCoordinator`, `NewCoordinatorWithPublicKey`, `NewCoordinatorWithAuthenticator`, `NewCoordinatorWithSecurity` | `RequestCommitments`, `RequestSignatureShares`, `Sign` |

A `Coordinator` calls its `Participant` values directly, in one process. It has no network transport. An application whose signers run on separate hosts carries the messages itself and uses `Participant` and `Aggregator`. `test/transport/` shows this over HTTP.

`Coordinator.Sign` needs a group public key, so build the coordinator with any constructor except `NewCoordinator`.

### Functions

| Function | Purpose |
|---|---|
| `GenerateNonces` | Round one for one signer. Returns a `NoncePackage` |
| `Sign` | Round two for one signer. Returns a `SignatureShare` |
| `Aggregate` | Checks every share, then combines them |
| `AggregateWithStrategy` | Combines shares with a chosen `CheaterDetectionStrategy` |
| `VerifySignature` | Verifies a finished signature against the group public key |
| `Preprocess`, `PreprocessDeterministic` | Round one for several later signings. Return `PreprocessedNonces` |
| `VerifyAll` | Verifies several signatures in one call |

`Sign` and `Aggregate` take commitments as a map and sort them. The interface methods take a `frost.CommitmentList`, which the caller sorts.

### Supporting types

- `SigningPackage` holds a message and its commitment list. `NewSigningPackage` requires a sorted list. `SigningPackageBuilder.Build` sorts the list and rejects duplicates.
- `BatchVerifier` collects signatures with `Add` and checks them together with `Verify`. A failed batch does not name the bad signature, so verify each one separately to find it.
- `RandomizedParams`, `RerandomizedParticipant`, `RerandomizedAggregator` and the functions `NewRandomizedParams`, `ComputeRandomizer`, `RandomizeKeyPackage`, `RerandomizedSign`, `RerandomizedAggregate` and `RerandomizedVerify` sign under a randomized group key. All signers use the same randomizer, sent to them over a confidential channel. The signature verifies against `RandomizedParams.RandomizedVerifyingKey`, not the original group key.

### Call order

This is a fragment. It leaves out key generation, transport and the surrounding function.

```go
// Each signer, round one. Send the commitments, keep the nonces private.
participant := signing.NewParticipant(keyPackage, suite)
nonces, commitments, err := participant.RoundOne()
if err != nil {
	return err
}

// Each signer, round two. commitmentList is sorted by identifier.
share, err := participant.RoundTwo(nonces, msg, commitmentList)
if err != nil {
	return err
}

// The aggregating party. shares holds one share per entry in commitmentList.
aggregator := signing.NewAggregator(suite, minSigners)
signature, err := aggregator.AggregateWithVerification(
	groupPublicKey, commitmentList, msg, shares, verificationShares)
if err != nil {
	return err // frost.GetCulprits(err) lists the signers at fault, if known
}
if err := aggregator.Verify(msg, signature, groupPublicKey); err != nil {
	return err
}
```

## Which call checks what

No aggregation call verifies the finished signature. The caller does that before using or publishing it.

| Call | Checks each share | Verifies the result |
|---|---|---|
| `Aggregator.Aggregate` | No | No |
| `Aggregator.AggregateWithVerification` | Yes, stops at the first bad share | No |
| `signing.Aggregate` | Yes, stops at the first bad share | No |
| `AggregateWithStrategy`, `CheaterDetectionDisabled` | No | No |
| `AggregateWithStrategy`, `CheaterDetectionFirstCheater` | Yes, stops at the first bad share | No |
| `AggregateWithStrategy`, `CheaterDetectionAllCheaters` | Yes, reports every bad share | No |
| `RerandomizedAggregate`, `RerandomizedAggregator.Aggregate` | Yes, stops at the first bad share | No |
| `Coordinator.Sign` | No | No |
| `FrostService.Sign` | No | No |

After `Coordinator.Sign`, call `Aggregator.Verify` or `signing.VerifySignature`. After `FrostService.Sign`, call `FrostService.Verify`.

## Invariants

The library enforces these:

- A commitment list is non-empty and in strictly ascending identifier order. `RoundTwo` and every aggregation call reject any other list.
- No commitment in the list is the identity element.
- Aggregation rejects a group commitment that is the identity element.
- `RoundTwo` rejects a commitment list shorter than `KeyPackage.MinSigners` when that field is greater than zero.
- `Aggregator` rejects fewer shares than the `minSigners` it was built with.
- `Verify` rejects an identity `R` and an identity public key.

The caller must ensure these:

- Every signer and the aggregating party use the same ciphersuite, message, commitment list and group public key.
- Aggregation receives exactly one share from each participant in the commitment list.
- `signing.Aggregate` takes no threshold. Check that at least `KeyPackage.MinSigners` signers contributed before calling it.
- `verificationShares` holds one `frost.VerificationShare` per signer: the signer's identifier, and the generator multiplied by that signer's secret share. `keygen.TrustedDealerKeygen` returns this list as `PublicKeyPackage.VerificationShares`.
- Each nonce is used for one signature, kept private, and discarded afterwards.
- `PreprocessDeterministic` gets a new, secret seed for each signer and each call.
- Commitments and shares that arrive over a network are authenticated before use. See [participant authentication](../participant-authentication/user.md).
- The message is one the signer agrees to sign. See [pre-hashing](../pre-hashing/user.md) for large messages.

### Concurrency

- `Participant` and `Aggregator` hold no state that changes between calls.
- A `Coordinator` holds the state of one signing. Use one per concurrent signing.
- `SigningPackageBuilder`, `BatchVerifier` and `PreprocessedNonces` have no locking. Use each from one goroutine at a time.
- `service.SigningSession` and `service.SessionManager` are protected by mutexes.

## Service layer

`service.NewFrostService(suite)` returns a `FrostService`:

- `GenerateKeys` runs trusted dealer key generation. DKG, refresh and share repair are called through their own packages under `pkg/frost/keygen/`.
- `Sign` runs both rounds in one process. It takes the key packages of all signers, as returned by `GenerateKeys`. It requires at least two, with distinct identifiers and the same group public key.
- `Verify` checks a finished signature.
- `VerifyKeyShare` checks a key package returned by `GenerateKeys`.

`service.NewSessionManager(frostService)` returns a `SessionManager`, which keeps `SigningSession` values in memory. A session collects commitments and shares for a fixed set of participants. It does not check shares. Aggregate them with a `signing.Aggregator`, which takes the group public key.

There is no timeout, retry or saved state in either package. An application sets its own deadlines, and starts again from round one after a failure.

## Errors

Sentinel errors and wrapper types are in `pkg/frost/errors.go`. Match sentinels with `errors.Is` and types with `errors.As`.

| Condition | Matches | Type |
|---|---|---|
| Empty commitment list | `ErrEmptyCommitmentList` | |
| Unsorted commitment list | `ErrUnsortedCommitments` | |
| Duplicate participant in a commitment list | `ErrDuplicateParticipant`; `ErrUnsortedCommitments` from `NewSigningPackage` | |
| Too few shares given to an `Aggregator` | `ErrInsufficientParticipants` | |
| Too few commitments given to `RoundTwo` | `ErrInsufficientParticipants` | `ParameterError` |
| Missing group key, or empty `verificationShares` | `ErrInvalidParameters` | `ParameterError` |
| No verification share for a signer | `ErrInvalidParameters` | `ParticipantError` |
| The same, with `CheaterDetectionAllCheaters` | `ErrInvalidSignatureShare` | `SignatureShareError` |
| Share fails its check during aggregation | `ErrInvalidSignatureShare` | `SignatureShareError` |
| Share fails `Participant.VerifySignatureShare` | `ErrInvalidSignatureShare` | `VerificationError` |
| Group commitment is the identity during aggregation | `ErrIdentityElement` | `VerificationError` |
| Signature equation fails | `ErrInvalidSignature` | `VerificationError` |
| Signature with a nil `R` or `Z` | `ErrInvalidSignature` | `ParameterError` |
| Participant excluded by the reputation tracker | `security.ErrParticipantExcluded` | `ParticipantError` |

`frost.GetCulprits(err)` returns the identifiers carried by any error that implements `CulpritError`, or nil. `ParticipantError` implements it too, and it also reports local problems such as a missing verification share. Treat a participant as at fault for a bad share only when the error matches `ErrInvalidSignatureShare`.

Every error path returns no usable signature or share. Error text can name participants and parameters. See [error sanitization](../error-sanitization/user.md) before returning it to a remote peer.

## Configuration

Signing reads no files or environment variables. All settings are arguments:

| Setting | Where |
|---|---|
| Ciphersuite | `suite` argument, from a ciphersuite package or `suites.ByName` |
| Threshold | `KeyPackage.MinSigners` for `RoundTwo`, `minSigners` for `NewAggregator` and `AggregateWithStrategy` |
| Share checking | The aggregation call, or the `CheaterDetectionStrategy` value |
| Reputation tracking | `NewCoordinatorWithSecurity` |

`suites.Get`, `suites.ByName` and `suites.Default` depend on Go's FIPS 140-3 mode (`GODEBUG=fips140`). The package comment in `pkg/frost/ciphersuite/suites/suites.go` gives the policy.

## Tests

| What | Where | Command |
|---|---|---|
| Unit tests | `pkg/frost/signing/*_test.go`, `pkg/frost/service/*_test.go` | `make test` |
| Signing package coverage | `pkg/frost/signing/` | `make coverage-signing` |
| RFC 9591 section tests | `test/rfc/` | `make test-rfc` |
| The same, with timing tests | `test/rfc/` | `make test-rfc-full` |
| RFC 9591 Appendix E vectors | `test/testvectors/` | `go test ./test/testvectors/` |
| Signers over HTTP, on the host | `test/transport/` | `make integration-test` |
| Signers over HTTP, in Docker | `test/transport/Dockerfile` | `make test-transport` |
| Benchmarks | `pkg/` | `make bench` |

The transport tests carry the `integration` build tag, so a plain `go test ./...` skips them. They run several nodes on loopback addresses and cover node failure, timeouts and parallel sessions.
