# Rerandomized signing

> **Status: NORMATIVE** · Scope: signing under a randomized public key with go-frost · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Rerandomized signing lets a group sign without showing its public key. Each session uses a secret random scalar, the randomizer, to turn the group key into a new public key. The signature verifies under that **randomized public key**. It does not verify under the group key.

Without the randomizer, a verifier cannot tell from the randomized key which group signed. This hides the key only: messages, timing and network addresses can still link sessions.

Rerandomized signing is not part of [RFC 9591](../reference/rfc9591.txt).

## Who does what

| Question | Answer |
|---|---|
| Who chooses the randomizer? | Your application, usually the coordinator. go-frost does not choose one for you. |
| How is it made? | From a fresh random scalar: `suite.Group().RandomScalar()`. |
| How does it reach the signers? | Your application sends it over a confidential, authenticated channel. go-frost sends nothing. |
| Who needs it? | Every signer in the session and the aggregator, all with the same value. |
| What does a verifier need? | The randomized public key, the message and the signature. Never the randomizer. |

### What must stay secret

| Value | Why |
|---|---|
| The randomizer, and the `randomness` given to `ComputeRandomizer` | They link the randomized key to the group key |
| `RandomizerElement` | Subtracting it from the randomized key gives the group key |
| Secret shares and key packages, original or randomized | Anyone with the randomizer can turn a randomized share back into the original |
| Signing nonces | Use each nonce for one signature, keep it private, and discard it afterwards |

The group public key is not secret in itself. But do not show it to a verifier next to a randomized key if the two must stay unlinked.

## Prerequisites

- Key packages for enough signers, and the group public key.
- The verification share of each signer: that signer's own public key, its secret share times the generator. `keygen.TrustedDealerKeygen` returns these in `PublicKeyPackage.VerificationShares`.
- A confidential, authenticated channel from the coordinator to each signer.

## First run

This program signs with two of three signers. One process plays every role only to keep the example short.

```go
package main

import (
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

func main() {
	suite := ristretto255_sha512.New()
	message := []byte("hello")

	keyPackages, public, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}

	// Coordinator: choose a fresh randomizer for this session.
	randomizer, err := suite.Group().RandomScalar()
	if err != nil {
		log.Fatal(err)
	}

	// Everyone in the session: derive the parameters from the randomizer.
	params, err := signing.NewRandomizedParams(randomizer, public.GroupPublicKey, suite)
	if err != nil {
		log.Fatal(err)
	}

	// Signers 1 and 2 take part. Pass the original key packages.
	signers := make([]*signing.RerandomizedParticipant, 2)
	for i := range signers {
		signers[i] = signing.NewRerandomizedParticipant(*keyPackages[i], params, suite)
	}

	// Round one. The commitment list is in ascending order of identifier.
	nonces := make([]frost.SigningNonces, len(signers))
	commitments := make(frost.CommitmentList, len(signers))
	for i, signer := range signers {
		nonces[i], commitments[i], err = signer.RoundOne()
		if err != nil {
			log.Fatal(err)
		}
	}

	// Round two.
	shares := make([]frost.SignatureShare, len(signers))
	for i, signer := range signers {
		shares[i], err = signer.RoundTwo(nonces[i], message, commitments)
		if err != nil {
			log.Fatal(err)
		}
	}

	// Aggregator: combine the shares, then verify the result.
	aggregator := signing.NewRerandomizedAggregator(suite, 2, params)
	signature, err := aggregator.Aggregate(commitments, message, shares, public.VerificationShares)
	if err != nil {
		log.Fatal(err)
	}
	if err := aggregator.Verify(message, signature); err != nil {
		log.Fatal(err)
	}

	// Verifier: needs only the randomized key, the message and the signature.
	randomizedKey := aggregator.GetRandomizedPublicKey()
	fmt.Println("randomized key:", signing.VerifySignature(message, signature, randomizedKey, suite) == nil)
	fmt.Println("group key:", signing.VerifySignature(message, signature, public.GroupPublicKey, suite) == nil)
}
```

Expected output:

```text
randomized key: true
group key: false
```

## Common tasks

### Send the randomizer to a signer

Send the scalar, not the finished parameters. Each signer then builds the parameters from its own copy of the group key, so it does not depend on a randomized key computed by someone else. Fragments:

```go
// Coordinator
data := suite.Group().SerializeScalar(randomizer) // send over the confidential channel

// Signer
randomizer, err := suite.Group().DeserializeScalar(data)
if err != nil {
	return err
}
params, err := signing.NewRandomizedParams(randomizer, keyPackage.GroupPublicKey, suite)
```

As the caller you must:

- draw a new random scalar for each session. Never use zero, a fixed value or a value someone could guess. Zero leaves the group key unchanged, and reusing a randomizer produces the same randomized key again.
- use the same randomizer for every signer and the aggregator.
- keep the randomizer out of logs and out of what you send to verifiers.

### Bind the randomizer to the session

`signing.ComputeRandomizer` hashes a random scalar together with the round-one commitments and the message, and returns the parameters. It needs the commitments, so run round one first. Round one does not use the randomizer; signers can use `signing.GenerateNonces` for it. Fragment:

```go
randomness, err := suite.Group().RandomScalar()
if err != nil {
	return err
}
params, err := signing.ComputeRandomizer(message, commitments, randomness, groupPublicKey, suite)
```

You supply `randomness`, and it must not be nil. Follow the same rules as for a randomizer: fresh, random and secret. The same inputs give the same result, and the order of the commitments counts. Send signers either `params.Randomizer`, or `randomness` with the commitment list so they can compute it themselves.

### Sign with functions instead of types

`RerandomizedSign`, `RerandomizedAggregate` and `RerandomizedVerify` do the same work with maps keyed by identifier. They sort the commitments for you. Nonces come from `signing.GenerateNonces`. Fragment:

```go
share, err := signing.RerandomizedSign(message, keyPackage, noncePackage, commitments, params, suite)

signature, err := signing.RerandomizedAggregate(message, commitments, shares, verificationShares, params, suite)

err = signing.RerandomizedVerify(message, signature, params, suite)
```

`RerandomizedAggregate` takes no threshold. Check that you have shares from enough signers before you call it.

### Pass original keys, not randomized ones

Every signing and aggregation call above takes the **original** key package or verification shares and applies the randomizer itself. If you pass values that are already randomized, the randomizer is applied twice and the signature is wrong.

`signing.RandomizeKeyPackage` is for code that calls the ordinary signing functions. It returns a randomized copy; use that copy with `signing.Sign`, not with `RerandomizedSign`. The copy holds a secret share, so protect it like the original.

### Verify

Always verify the aggregated signature before you release it. Aggregation alone does not confirm it.

Give verifiers the randomized public key. How they come to trust that key is up to your application: the signature shows that the holders of the randomized key signed, not which group they are.

## Reference

All names are in `github.com/jeremyhahn/go-frost/pkg/frost/signing`.

| Name | Purpose |
|---|---|
| `RandomizedParams` | The session values: `Randomizer`, `RandomizerElement` (the randomizer times the generator) and `RandomizedVerifyingKey` (the group key plus that element). Only the last is for verifiers. |
| `NewRandomizedParams(randomizer, groupPublicKey, suite)` | Builds the parameters from a randomizer you chose |
| `ComputeRandomizer(msg, commitmentList, randomness, groupPublicKey, suite)` | Derives the randomizer from the session, then builds the parameters |
| `RandomizeKeyPackage(keyPackage, params, suite)` | Returns a randomized copy of a key package |
| `RerandomizedSign(msg, keyPackage, noncePkg, commitments, params, suite)` | Round two for one signer |
| `RerandomizedAggregate(msg, commitments, signatureShares, verificationShares, params, suite)` | Combines signature shares |
| `RerandomizedVerify(msg, signature, params, suite)` | Verifies under the randomized key |
| `RerandomizedParticipant` | One signer in one session |
| `NewRerandomizedParticipant(keyPackage, params, suite)` | Creates a signer |
| `RerandomizedParticipant.RoundOne()` | Returns the nonces (private) and the commitments (to share) |
| `RerandomizedParticipant.RoundTwo(nonces, msg, commitmentList)` | Returns the signature share |
| `RerandomizedAggregator` | Combines and verifies for one session |
| `NewRerandomizedAggregator(suite, minSigners, params)` | Creates an aggregator that requires at least `minSigners` shares |
| `RerandomizedAggregator.Aggregate(commitmentList, msg, signatureShares, verificationShares)` | Combines signature shares |
| `RerandomizedAggregator.Verify(msg, signature)` | Verifies under the randomized key |
| `RerandomizedAggregator.GetRandomizedPublicKey()` | Returns the randomized public key |

Where a call takes `params`, it must not be nil.

## Troubleshooting

Match errors with `errors.Is`.

| Symptom | Cause | What to do |
|---|---|---|
| The signature fails under the group key | Expected: it belongs to the randomized key | Verify with the randomized public key |
| `frost.ErrInvalidSignatureShare` from aggregation | A signer used another randomizer, message or commitment list, or sent a bad share | `frost.GetCulprits(err)` names one signer whose share failed; other shares may not have been checked. Compare the inputs before you blame a signer. |
| `frost.ErrInsufficientParticipants` | Fewer signers than the threshold | Collect more commitments and shares |
| `frost.ErrUnsortedCommitments` or `frost.ErrDuplicateParticipant` | The commitment list is not in ascending order, or names a signer twice | Sort by identifier, one entry per signer |
| `frost.ErrInvalidParameters` from `NewRandomizedParams` or `ComputeRandomizer` | The group key is nil, or the randomizer given to `NewRandomizedParams` is nil. `ComputeRandomizer` does not check `randomness`: a nil value panics | Supply both |
| `frost.ErrIdentityElement` from `NewRandomizedParams` or `ComputeRandomizer` | The randomizer cancels the group key | Draw a new random scalar |

For the two signing rounds themselves, see [Two-round signing](../two-round-signing/user.md). For what a list of culprits proves, see [Identifiable abort](../identifiable-abort/engineering.md).
