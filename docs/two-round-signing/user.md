# Two-Round Signing

> **Status: NORMATIVE** · Scope: signing a message with go-frost · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

FROST lets any `t` of `n` key holders produce one Schnorr signature. No key
holder reveals its share, and the group secret is never assembled during signing.
This page explains the two rounds and shows how to run them.

For why the feature is shaped this way, and what each step costs, see the
[architecture page](architecture.md). For the packages behind it, see the
[engineering page](engineering.md).

## Roles

| Role | Holds | Does |
|------|-------|------|
| Signer | One secret share, the group public key | Creates commitments, checks its input, computes a signature share |
| Coordinator | Public data only | Collects commitments, sends the message and the commitment list, adds up the shares |

- `n` (`MaxSigners`): participants in the group.
- `t` (`MinSigners`): participants needed to sign. At least 2.

## Prerequisites

- **Key packages.** A trusted dealer creates them (`keygen.NewDealer` or
  `keygen.TrustedDealerKeygen`), or the participants run distributed key
  generation (`dkg.Part1`, `dkg.Part2`, `dkg.Part3`) so that no single party
  ever holds the group secret.
- **Channels.** go-frost opens no network connections. Your application moves
  the messages, and must make the channels authenticated and reliable. See
  [participant authentication](../participant-authentication/user.md).
- **One ciphersuite.** All signers, the coordinator and every verifier must use
  the same one.

## First Run

This program plays every role in one process: a 2-of-3 group in which
participants 1 and 3 sign.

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
	msg := []byte("message to sign")

	// 2-of-3 group; the arguments are maxSigners, then minSigners.
	keyPackages, public, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}

	// Participants 1 and 3 sign. Keep this order: the list must be ascending.
	signers := []signing.Participant{
		signing.NewParticipant(*keyPackages[0], suite),
		signing.NewParticipant(*keyPackages[2], suite),
	}

	// Round one: each signer keeps its nonces and sends its commitments.
	nonces := make([]frost.SigningNonces, len(signers))
	commitments := make(frost.CommitmentList, len(signers))
	for i, signer := range signers {
		nonces[i], commitments[i], err = signer.RoundOne()
		if err != nil {
			log.Fatal(err)
		}
	}

	// Round two: each signer gets the message and the whole commitment list.
	shares := make([]frost.SignatureShare, len(signers))
	for i, signer := range signers {
		shares[i], err = signer.RoundTwo(nonces[i], msg, commitments)
		nonces[i].Zeroize() // one signature only: discard, also on error
		if err != nil {
			log.Fatal(err)
		}
	}

	// The coordinator checks every share, then adds them up.
	aggregator := signing.NewAggregator(suite, 2)
	signature, err := aggregator.AggregateWithVerification(
		public.GroupPublicKey, commitments, msg, shares, public.VerificationShares)
	if err != nil {
		log.Fatal(err)
	}

	// Verify before releasing the signature.
	if err := aggregator.Verify(msg, signature, public.GroupPublicKey); err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature verified")
}
```

## The Protocol

Notation: `G` is the group generator, `Y` the group public key, `sᵢ` the secret
share of signer `i`. `H1` to `H5` are the hash functions of the ciphersuite
([RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html) §6).

```
Signer i                                    Coordinator
────────                                    ───────────
Round one
  pick nonces dᵢ, eᵢ
  Dᵢ = dᵢ·G, Eᵢ = eᵢ·G
             ──────── (i, Dᵢ, Eᵢ) ────────▶
                                            choose the signers
                                            sort: B = [(i, Dᵢ, Eᵢ), ...]
Round two
             ◀─────── msg and all of B ────
  check msg and B
  compute every ρⱼ, then R, c and λᵢ
  zᵢ = dᵢ + eᵢ·ρᵢ + λᵢ·sᵢ·c
             ──────────── zᵢ ─────────────▶
                                            compute every ρⱼ, then R
                                            check each zᵢ
                                            z = Σ zᵢ
                                            verify and release (R, z)
```

**A signer never accepts `R`, a binding factor or the challenge from the
coordinator.** It computes them itself from the message and the full commitment
list. A signer that used values handed to it could be led to sign something other
than what it checked.

### Round One: Commitments

Each signer picks a hiding nonce `dᵢ` and a binding nonce `eᵢ`, both secret, and
sends the public commitments to the coordinator:

```
Dᵢ = dᵢ·G
Eᵢ = eᵢ·G
```

In code: `Participant.RoundOne`. It needs neither the message nor the list of
other signers.

### Between the Rounds: The Commitment List

The coordinator chooses at least `t` signers and sorts their commitments by
ascending identifier. It then sends the message and the complete list to every
chosen signer. All signers must receive the same message and the same list, or
the shares do not combine into a valid signature.

### Round Two: Signature Shares

From its nonces, the message and the commitment list, each signer computes:

1. A binding factor for every entry in the list, where `B` is the encoded list:
   ```
   ρⱼ = H1(Y ‖ H4(msg) ‖ H5(B) ‖ j)
   ```
2. The group commitment:
   ```
   R = Σⱼ (Dⱼ + ρⱼ·Eⱼ)
   ```
3. Its Lagrange coefficient for the identifiers in the list:
   ```
   λᵢ = Πⱼ≠ᵢ j / (j − i)
   ```
4. The challenge:
   ```
   c = H2(R ‖ Y ‖ msg)
   ```
5. Its signature share, which it sends to the coordinator:
   ```
   zᵢ = dᵢ + eᵢ·ρᵢ + λᵢ·sᵢ·c
   ```

In code: `Participant.RoundTwo(nonces, msg, commitmentList)`. It returns an error
when the list is empty, unsorted, holds an identifier twice, lacks the signer's
own identifier or contains an identity element. When the key package has
`MinSigners` set, a list with fewer entries is an error too.

### Aggregation

The coordinator computes the binding factors and `R` in the same way and adds up
the shares:

```
z = Σᵢ zᵢ        signature = (R, z)
```

### Verification

A FROST signature is verified like any Schnorr signature of the same
ciphersuite. The verifier needs only the group public key:

```
z·G = R + c·Y        with c = H2(R ‖ Y ‖ msg)
```

This holds because the Lagrange coefficients give `Σᵢ λᵢ·sᵢ = s`, the group
secret, so `Σᵢ zᵢ·G = R + c·s·G`.

## Common Tasks

### Run a Signer

The signer keeps its nonces between the rounds. Before it calls `RoundTwo`, it
must:

1. Decide that it is willing to sign this message (RFC 9591 §7.7). Have the
   coordinator send the message itself, not a digest you cannot check.
2. Check that the list contains its own identifier with exactly the commitments
   it sent in round one (RFC 9591 §5.2).
3. Check that the list holds only participants it knows, and at least `t`.

Fragment (step 2 in Go; also needs the `errors` import):

```go
// checkOwnEntry reports an error unless list carries the commitments this
// signer sent in round one.
func checkOwnEntry(own frost.SigningCommitments, list frost.CommitmentList) error {
	for _, entry := range list {
		if entry.Identifier != own.Identifier {
			continue
		}
		if entry.HidingNonceCommitment == nil || entry.BindingNonceCommitment == nil ||
			!entry.HidingNonceCommitment.Equal(own.HidingNonceCommitment) ||
			!entry.BindingNonceCommitment.Equal(own.BindingNonceCommitment) {
			return errors.New("commitment list changes this signer's commitments")
		}
		return nil
	}
	return errors.New("commitment list does not include this signer")
}
```

### Handle Nonces

- Use each pair of nonces for one signature. Two shares made with the same
  nonces can reveal the secret share.
- Keep nonces private, always. Only the commitments leave the signer.
- Discard them after round two, and also when the session is abandoned or fails.
  Start again from round one with new nonces.
- Do not put them in logs, backups or snapshots that could be restored.

### Move Values Between Machines

Encode group elements with `Group.SerializeElement` and scalars with
`Group.SerializeScalar`. Decode with `Group.DeserializeElement` and
`Group.DeserializeScalar`, and stop the session when either returns an error.
`suite.Group()` returns the group.

To encode whole commitments, signature shares and signatures in one call, use
`serialization.NewSerializer(suite)`. See
[versioned serialization](../versioned-serialization/user.md).

### Find a Bad Share

`Aggregator.Aggregate` only adds up shares. `Aggregator.AggregateWithVerification`
checks each share first and stops at the first bad one with an error that names
its sender. It needs one public key share `sᵢ·G` per signer:

- After `keygen.TrustedDealerKeygen`: `VerificationShares` of the public key
  package.
- After distributed key generation: `VerificationShares` of the key package that
  `dkg.Part3` returns.
- Otherwise: collect `sᵢ·G` from each signer.

See [identifiable abort](../identifiable-abort/engineering.md).

### Verify the Result

Verify the signature against the group public key before you release it (RFC 9591
§5.3). Use `Aggregator.Verify`, `signing.VerifySignature` or
`FrostService.Verify`. `Coordinator.Sign` and `FrostService.Sign` return the
signature without this check, so make it yourself.

### Sign in One Process

When all shares are in one process, as in tests, `FrostService.GenerateKeys` and
`FrostService.Sign` (`service.NewFrostService`) run the whole flow. This gives up
the point of splitting the key, so do not use it to protect a production key.

## Security

RFC 9591 §7 describes the security model. In short, nobody can forge a signature
while an attacker controls fewer than `t` signers, even if it also controls the
coordinator. This assumes that key generation was secure and that signers follow
the duties above.

**What the binding factors do.** They tie every share to one message, one group
key and one commitment list, so shares from different sessions cannot be
combined.

**What they do not do.** They are no defence against rogue keys. That defence
belongs to key generation: either a dealer you trust, or the proof of knowledge
in distributed key generation, which `dkg.Part2` checks for each participant.

**No robustness.** FROST does not guarantee that signing completes (RFC 9591
§5.4). One signer that stays silent or sends a bad share stops the session. Your
application must set timeouts, decide whom to exclude, and start a new session,
from round one, with other signers.
[Misbehavior tracking](../misbehavior-tracking/user.md) helps with the
bookkeeping.

**Metadata is not hidden.** The signature does not list its signers, but the
coordinator, and anyone who can read the traffic, sees who took part.

## Troubleshooting

Match these with `errors.Is`. All are in package `frost`.

| Error | Cause | Action |
|-------|-------|--------|
| `ErrEmptyCommitmentList` | No commitments in the list | Collect commitments first |
| `ErrUnsortedCommitments` | List not in ascending order | Sort by `Identifier` before sending |
| `ErrDuplicateParticipant` | Same identifier twice | Send one entry per signer |
| `ErrInsufficientParticipants` | Fewer than `t` entries or shares | Bring in more signers, start a new session |
| `ErrIdentityElement` | A commitment is the identity element | Reject the sender, start a new session |
| `ErrInvalidSignatureShare` | A share failed its check | The error names the sender; exclude it and start a new session |
| `ErrInvalidSignature` | The signature does not verify | Check that all signers got the same message and list; use `AggregateWithVerification` to find a bad share |

`RoundTwo` also fails when the signer's own identifier is not in the list. That
error matches `ErrInvalidParameters`.

## See Also

- [Two-round signing architecture](architecture.md)
- [Keystore](../keystore/user.md)
- [Pre-hashing large messages](../pre-hashing/user.md)
- [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html)
- [FROST paper](https://eprint.iacr.org/2020/852)
