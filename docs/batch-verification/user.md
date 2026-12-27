# Batch verification

> **Status: NORMATIVE** · Scope: checking many signatures together with go-frost · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`signing.BatchVerifier` checks many signatures with one combined test. The signatures may come from different groups and cover different messages, but they must all use the same ciphersuite.

A batch gives one answer for all its signatures. When it fails, it does not say which signature is invalid.

## Prerequisites

For each signature you need:

- the public key it was made for, from a source you trust
- the signature
- the exact message

You also need the ciphersuite. No secret is involved.

## First run

This program signs two messages with a 2-of-3 group and checks both signatures together. It then builds a batch with a wrong message and finds the bad item. One process holds every key share only to keep the example short.

```go
package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

func main() {
	suite := ristretto255_sha512.New()
	keyPackages, public, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}

	messages := [][]byte{[]byte("first"), []byte("second")}
	signatures := make([]frost.Signature, len(messages))
	for i, message := range messages {
		signatures[i], err = sign(message, keyPackages[:2], public, suite)
		if err != nil {
			log.Fatal(err)
		}
	}

	// Check both signatures together.
	batch := signing.NewBatchVerifier(suite)
	for i := range signatures {
		if err := batch.Add(public.GroupPublicKey, signatures[i], messages[i]); err != nil {
			log.Fatalf("item %d: %v", i, err)
		}
	}
	if err := batch.Verify(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("valid signatures:", batch.Size())

	// Start again, with a wrong message for the second signature.
	batch.Clear()
	messages[1] = []byte("changed")
	for i := range signatures {
		if err := batch.Add(public.GroupPublicKey, signatures[i], messages[i]); err != nil {
			log.Fatalf("item %d: %v", i, err)
		}
	}
	if err := batch.Verify(); errors.Is(err, frost.ErrInvalidSignature) {
		// The batch does not name the bad item, so check them one by one.
		for i := range signatures {
			if err := signing.VerifySignature(messages[i], signatures[i], public.GroupPublicKey, suite); err != nil {
				fmt.Printf("item %d is invalid\n", i)
			}
		}
	}
}

// sign runs both signing rounds in one process.
func sign(
	message []byte,
	signers []*frost.KeyPackage,
	public *keygen.PublicKeyPackage,
	suite ciphersuite.Ciphersuite,
) (frost.Signature, error) {
	nonces := make(map[frost.Identifier]*signing.NoncePackage)
	commitments := make(map[frost.Identifier]*frost.SigningCommitments)
	for _, kp := range signers {
		n, err := signing.GenerateNonces(kp.Identifier, kp.SecretShare, suite)
		if err != nil {
			return frost.Signature{}, err
		}
		nonces[kp.Identifier] = n
		commitments[kp.Identifier] = n.Commitments
	}

	shares := make(map[frost.Identifier]*signing.SignatureShare)
	for _, kp := range signers {
		share, err := signing.Sign(message, kp, nonces[kp.Identifier], commitments, suite)
		if err != nil {
			return frost.Signature{}, err
		}
		shares[kp.Identifier] = share
	}

	verificationShares := make(map[frost.Identifier]frost.VerificationShare)
	for _, vs := range public.VerificationShares {
		verificationShares[vs.Identifier] = vs
	}
	return signing.Aggregate(message, commitments, shares, verificationShares, public.GroupPublicKey, suite)
}
```

Expected output:

```text
valid signatures: 2
item 1 is invalid
```

Use each signing nonce for one signature, keep it private, and discard it afterwards. See [Two-round signing](../two-round-signing/user.md).

## Common tasks

### Check slices in one call

`signing.VerifyAll` builds the batch and verifies it. The three slices must have the same length, and position `i` in each belongs to the same signature. Fragment:

```go
err := signing.VerifyAll(verifyingKeys, signatures, messages, suite)
```

If one item cannot be added, `VerifyAll` returns that error without its position. Use `Add` yourself when you need to know the position.

### Find the invalid signature

Keep your own list of the keys, signatures and messages. The verifier does not hand them back. When `Verify` fails, call `signing.VerifySignature` on each entry, as the program above does.

If strangers can submit signatures, one bad entry makes you check the whole batch again. Limit the batch size.

### Reuse a verifier

`Verify` leaves the batch as it is. Call `Clear` before you start the next batch, or the old signatures are checked again.

### Use several goroutines

A `BatchVerifier` has no locking. Give each goroutine its own, or guard it yourself.

### Decide whether to batch

Measure with your ciphersuite and batch size before you choose a batch for speed. This page promises no gain over checking signatures one by one.

## Behavior to rely on

| Batch | What `Verify` does |
|---|---|
| Empty | Returns an error that matches `frost.ErrInvalidParameters`. An empty batch is not a success. |
| One signature | Runs the plain signature equation. Uses no randomness. |
| Two or more | Multiplies each signature's equation by its own random scalar and checks the sum. |

The random scalars stop errors in different signatures from cancelling out. They are drawn anew on each call from the operating system's secure random source, through Go's `crypto/rand`. You cannot supply another source. If a scalar cannot be drawn, `Verify` returns an error; treat it as "not verified".

## Reference

All names are in `github.com/jeremyhahn/go-frost/pkg/frost/signing`.

| Name | Purpose |
|---|---|
| `NewBatchVerifier(suite)` | Returns an empty `*BatchVerifier` for one ciphersuite |
| `BatchVerifier` | Holds the signatures to check |
| `Add(verifyingKey, signature, message)` | Adds one signature. Checks that its parts are usable, not that it is valid. A rejected signature is not added. |
| `Verify()` | Checks everything added so far. Returns nil when the check passes. |
| `Size()` | Number of signatures in the batch |
| `Clear()` | Empties the batch |
| `VerifyAll(verifyingKeys, signatures, messages, suite)` | Adds and verifies in one call |
| `BatchItem` | One entry: `VerifyingKey`, `Signature` and the computed `Challenge`. No exported function takes or returns it, so you do not need it. |

## Troubleshooting

Match errors with `errors.Is`.

| Error | From | Cause | What to do |
|---|---|---|---|
| `frost.ErrInvalidParameters` | `Add` | The key is nil | Supply the key |
| `frost.ErrIdentityElement` | `Add` | The key or the signature's `R` is the identity element | Reject the signature |
| `frost.ErrInvalidSignature` | `Add` | The signature's `R` or `Z` is nil | Reject the signature |
| `frost.ErrInvalidParameters` | `Verify` | The batch is empty | Add a signature, or skip the call when there is nothing to check |
| `frost.ErrInvalidSignature` | `Verify` | At least one signature does not match its key and message | [Find the invalid signature](#find-the-invalid-signature) |
| `frost.ErrInvalidParameters` | `VerifyAll` | The slices are empty, their lengths differ, or a key is nil | Check the input |

`VerifyAll` also returns the errors of `Add` and `Verify`.

If every signature fails, check that the ciphersuite, the key and the exact message bytes are those used for signing. A [rerandomized signature](../rerandomized-signing/user.md) needs the randomized public key, not the group key.
