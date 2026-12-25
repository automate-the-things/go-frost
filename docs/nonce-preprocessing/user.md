# Nonce preprocessing

> **Status: NORMATIVE** · Scope: generating signing nonces ahead of time with go-frost · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

[Two-round signing](../two-round-signing/user.md) normally needs two round trips between the coordinator and each signer. Round one does not need the message, so signers can run it early, for many signatures at once. Signing a message then takes one round trip: the coordinator sends the message and the commitment list, and each signer returns its signature share.

The price is state. Each signer must keep unused secret nonces, and the coordinator must keep the commitments that belong to them. If you do not need the saved round trip, use `Participant.RoundOne` instead.

## Who does what

| Party | Before the message is known | For each message |
|---|---|---|
| Signer | Generates a batch, keeps the nonces private, sends the commitments | Finds the nonces for its entry in the list, takes them out of its store, signs once, discards them |
| Coordinator | Stores the commitments of each signer | Takes one unused entry per signer, sends the message and the sorted list, combines the shares |

The `signing` package sends and stores nothing for you.

## Prerequisites

- Key packages for enough signers, and the group public key.
- An authenticated channel between the coordinator and each signer. See [participant authentication](../participant-authentication/user.md).
- A private place for each signer's unused nonces. See [Store nonces](#store-nonces).

## First run

This program prepares two pairs of nonces for each of two signers, then signs two messages. One process plays every role only to keep the example short.

```go
package main

import (
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

func main() {
	suite := ristretto255_sha512.New()
	messages := [][]byte{[]byte("first"), []byte("second")}

	keyPackages, public, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}
	signers := keyPackages[:2]

	// Each signer, ahead of time: keep the batch, send only the commitments.
	batches := make([]*signing.PreprocessedNonces, len(signers))
	published := make([][]frost.SigningCommitments, len(signers))
	for i, kp := range signers {
		batches[i], err = signing.Preprocess(len(messages), kp.Identifier, kp.SecretShare, suite)
		if err != nil {
			log.Fatal(err)
		}
		published[i] = slices.Clone(batches[i].Commitments)
	}

	aggregator := signing.NewAggregator(suite, 2)
	for n, message := range messages {
		// Coordinator: one unused entry per signer, in ascending order of identifier.
		list := frost.CommitmentList{published[0][n], published[1][n]}

		// Each signer: one share per message.
		shares := make([]frost.SignatureShare, len(signers))
		for i, kp := range signers {
			shares[i], err = sign(kp, batches[i], message, list, suite)
			if err != nil {
				log.Fatal(err)
			}
		}

		// Coordinator: combine the shares, then verify the result.
		signature, err := aggregator.AggregateWithVerification(
			public.GroupPublicKey, list, message, shares, public.VerificationShares)
		if err != nil {
			log.Fatal(err)
		}
		if err := aggregator.Verify(message, signature, public.GroupPublicKey); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s: verified, %d left\n", message, batches[0].Len())
	}
}

// sign takes the next pair from the batch and uses it for one signature share.
func sign(
	kp *frost.KeyPackage,
	batch *signing.PreprocessedNonces,
	message []byte,
	list frost.CommitmentList,
	suite ciphersuite.Ciphersuite,
) (frost.SignatureShare, error) {
	nonces, own, ok := batch.Next()
	if !ok {
		return frost.SignatureShare{}, errors.New("no nonces left")
	}
	defer nonces.Zeroize() // one signature only: discard, also on error

	if err := checkOwnEntry(own, list); err != nil {
		return frost.SignatureShare{}, err
	}
	return signing.NewParticipant(*kp, suite).RoundTwo(nonces, message, list)
}

// checkOwnEntry reports an error unless list carries exactly the commitments
// that belong to the nonces this signer is about to use.
func checkOwnEntry(own frost.SigningCommitments, list frost.CommitmentList) error {
	for _, entry := range list {
		if entry.Identifier != own.Identifier {
			continue
		}
		if entry.HidingNonceCommitment == nil || entry.BindingNonceCommitment == nil ||
			!entry.HidingNonceCommitment.Equal(own.HidingNonceCommitment) ||
			!entry.BindingNonceCommitment.Equal(own.BindingNonceCommitment) {
			return errors.New("the list does not match this signer's nonces")
		}
		return nil
	}
	return errors.New("the list does not include this signer")
}
```

Expected output:

```text
first: verified, 1 left
second: verified, 0 left
```

A real signer also decides whether it is willing to sign the message before it calls `RoundTwo`. See [Run a signer](../two-round-signing/user.md#run-a-signer).

## Choose a function

| Function | Use it when |
|---|---|
| `Participant.RoundOne` | You sign now and then, or cannot keep state between signatures |
| `Preprocess` | You want batches. This is the normal choice. |
| `PreprocessDeterministic` | You need a repeatable batch, for example in a test, or must supply the secret randomness yourself |

### Use `PreprocessDeterministic` safely

The same seed gives the same nonces. As the caller you must:

- make the seed secret and random, at least 32 bytes from a secure random source. Never use a counter, a date, a password or a session name.
- give each signer its own seed.
- use each seed for one call. A second call with the same seed starts with the same nonces, also when `count` is larger. To get more nonces, draw a new seed.
- protect the seed like the nonces, and discard it after the call.

Do not keep the seed to rebuild a batch after a restart. The rebuilt batch contains the pairs you have already used. Fixed seeds belong in tests only, with keys that protect nothing.

## How a batch is consumed

A `PreprocessedNonces` holds pairs: the nonces for one signature and the commitments to them. Position `i` in `Commitments` belongs to position `i` in `Nonces`.

- `Next` returns the first pair and removes it from the batch. The pairs come out in the order in which they were generated.
- `Len` returns how many pairs are left.
- When the batch is empty, `Next` returns `false`. The other two values are then empty; do not use them.
- A batch does not refill itself. Call `Preprocess` again for a new one.

To publish commitments early, read `Commitments`, as the program above does. Take nonces out with `Next` only; do not read `Nonces` directly.

The type has no locking. Use a batch from one goroutine at a time, and do not copy it: two copies hand out the same nonces.

## Keep commitments and nonces matched

A signature share is valid only if the signer uses the nonces that belong to its own entry in the commitment list. Counting positions, as the first program does, works while every message reaches every signer in order. One lost request or two parallel sessions put the two sides out of step.

### Signer: look nonces up by commitment

Move each batch into a store whose key is the commitments themselves. The commitment list then tells the signer which nonces to take. Fragment:

```go
import (
	"errors"
	"sync"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/serialization"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// noncePool holds unused nonces, keyed by the commitments that belong to them.
type noncePool struct {
	mu         sync.Mutex
	serializer *serialization.Serializer
	unused     map[string]frost.SigningNonces
}

func newNoncePool(suite ciphersuite.Ciphersuite) *noncePool {
	return &noncePool{
		serializer: serialization.NewSerializer(suite),
		unused:     make(map[string]frost.SigningNonces),
	}
}

// add empties the batch into the pool and returns the commitments to publish.
func (p *noncePool) add(batch *signing.PreprocessedNonces) ([]frost.SigningCommitments, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	published := make([]frost.SigningCommitments, 0, batch.Len())
	for {
		nonces, commitments, ok := batch.Next()
		if !ok {
			return published, nil
		}
		key, err := p.serializer.SerializeSigningCommitments(commitments)
		if err != nil {
			return nil, err
		}
		p.unused[string(key)] = nonces
		published = append(published, commitments)
	}
}

// take removes and returns the nonces for this signer's entry in the list.
func (p *noncePool) take(id frost.Identifier, list frost.CommitmentList) (frost.SigningNonces, error) {
	for _, entry := range list {
		if entry.Identifier != id {
			continue
		}
		key, err := p.serializer.SerializeSigningCommitments(entry)
		if err != nil {
			return frost.SigningNonces{}, err
		}

		p.mu.Lock()
		defer p.mu.Unlock()
		nonces, ok := p.unused[string(key)]
		if !ok {
			return frost.SigningNonces{}, errors.New("no unused nonces for these commitments")
		}
		delete(p.unused, string(key))
		return nonces, nil
	}
	return frost.SigningNonces{}, errors.New("the list does not include this signer")
}
```

`take` does two jobs. It finds the matching nonces, which also confirms that the list carries commitments this signer made. And it removes them under the lock, so a repeated or parallel request with the same entry gets an error instead of a second signature.

First decide whether to sign the message, then call `take`, then `RoundTwo`. Once taken, the nonces are spent, even if `RoundTwo` fails. Never put them back.

### Coordinator: spend each entry once

- Store the commitments per signer. Accept them only over an authenticated channel, and check that the identifier in each entry is that of the sender.
- For each message, pick at least the threshold number of signers and take one unused entry from each. Mark the entries as spent **before** you send the list.
- Sort the list by identifier. Send the same message and the same list to every chosen signer.
- If a session fails or times out, its entries stay spent. Start again with new entries, also for the same message.
- Do not send a different message or list with entries you have sent before.

`Serializer.SerializeSigningCommitments` and `DeserializeSigningCommitments` turn commitments into bytes and back. See [Serialization](../api/reference.md#serialization).

### Refill

Let each signer watch how many unused pairs it holds, and send new commitments before the coordinator runs out. When there are none left, fall back to an ordinary round one or generate a new batch. Never reuse an old entry to bridge the gap.

## Store nonces

Unused nonces are as sensitive as the secret share: whoever has the nonces behind a signature share can compute the signer's secret share from it.

**Prefer memory.** Keep the batch in the signer's process. After a restart, generate a new batch and tell the coordinator to drop the old commitments. This is the simplest way to be sure that no pair is used twice.

The `signing` package has no function that saves nonces. If your application saves them anyway, you must:

- encrypt them and restrict access, as you do for the key package.
- record a pair as spent, durably, **before** you compute the share. If the process stops in between, the pair is lost, which is safe.
- keep them out of logs, backups, disk snapshots and virtual machine images. A restored copy brings spent pairs back.
- give each batch to one signer process only. Two processes with the same batch will use the same pair.

Keep batches small. A large batch means more secrets to protect, and for longer. Discard the pairs you no longer need, for example when the key is replaced or the signer leaves the group, and tell the coordinator to drop their commitments.

## One use per nonce

Use each pair for one signature, keep it private, and discard it afterwards. Two shares made with the same nonces can reveal the secret share. This holds for a retry too: a new commitment list or a new message needs new nonces, whatever happened to the first attempt.

RFC 9591 requires the same: a participant must delete the nonce after signing and must not use it again ([section 5.2](https://www.rfc-editor.org/rfc/rfc9591.html#section-5.2)).

## Other signing calls

Pairs from a batch work wherever round-one output does. For `signing.Sign`, wrap a pair in a `NoncePackage`. Fragment:

```go
nonces, commitments, ok := batch.Next()
if !ok {
	return errors.New("no nonces left")
}
noncePackage := &signing.NoncePackage{Nonces: nonces, Commitments: &commitments}
```

The duties on this page stay the same.

## Reference

All names are in `github.com/jeremyhahn/go-frost/pkg/frost/signing`. For the signatures, see the [API reference](../api/reference.md#preprocessing).

| Name | Purpose |
|---|---|
| `Preprocess(count, identifier, secretShare, suite)` | Generates `count` pairs for one signer |
| `PreprocessDeterministic(count, identifier, seed, suite)` | Derives `count` pairs from a seed |
| `PreprocessedNonces` | The batch: `Nonces` (secret) and `Commitments` (to publish) |
| `PreprocessedNonces.Next()` | Removes and returns the first pair, and whether there was one |
| `PreprocessedNonces.Len()` | Number of pairs left |
| `PreprocessedNonces.Zeroize()` | Call it when you discard the rest of a batch. Do not use the batch afterwards. |

## Limits

- The whole batch is generated in one call and held in memory.
- A batch belongs to one signer and one ciphersuite.
- There is no expiry, no refill and no saved state. Your application provides these.
- Preprocessing saves a round trip, not work: each signer still computes two commitments per signature, only earlier.

## Troubleshooting

Match errors with `errors.Is`.

| Symptom | Cause | What to do |
|---|---|---|
| `frost.ErrInvalidParameters` from `Preprocess` | `count` is zero or negative, or the secret share is nil | Correct the argument |
| `frost.ErrInvalidParameters` from `PreprocessDeterministic` | `count` is zero or negative, or the seed is empty | Correct the argument |
| Any other error from either function | No batch was made | Do not sign. Try again with a new batch, and with a new seed if you use one. |
| `Next` returns `false` | The batch is empty | Generate a new batch and publish its commitments |
| The signer finds no nonces for its entry | The entry is spent, or the signer has restarted, or the list was changed | Refuse. The coordinator starts again with an unused entry. |
| `frost.ErrInvalidSignatureShare` from aggregation | Among other causes, a signer used nonces that do not belong to its entry | [Look nonces up by commitment](#signer-look-nonces-up-by-commitment). Start again with new entries. |
| `frost.ErrUnsortedCommitments` or `frost.ErrDuplicateParticipant` | The list is not in ascending order, or names a signer twice | Sort by identifier, one entry per signer |

For errors of the signing rounds, see [Two-round signing](../two-round-signing/user.md#troubleshooting).
