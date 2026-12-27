# Service API

> **Status: NORMATIVE** · Scope: `pkg/frost/service`, the FROST service and the session manager · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Package `service` generates keys, signs and verifies with a few calls. `Sign`
runs both FROST rounds and the aggregation in one process.

The package also has a session manager. It tracks signing sessions and collects
commitments and signature shares. Your application aggregates the signature.

## When to Use It

| Your situation | Use |
|---|---|
| One process holds the key packages of all signers | `FrostService` |
| Tests, demos, or a first integration | `FrostService` |
| Each signer runs in its own process or on its own machine | [`pkg/frost/signing`](../two-round-signing/user.md) |
| A coordinator must track several signing runs | `SessionManager`, together with `pkg/frost/signing` |

A process that holds enough key packages to sign can sign alone. If no single
machine may have that power, keep the packages apart and use
`pkg/frost/signing`.

## Prerequisites

- go-frost is [installed](../getting-started/installation.md#installation).
- You know which [ciphersuite](../ciphersuite-selection/user.md) you need.

## First Run

This program creates a 2-of-3 group, signs with participants 1 and 3, and
verifies the signature. It then tries to sign with one package and matches the
error.

```go
package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/service"
)

func main() {
	suite := ristretto255_sha512.New()
	svc := service.NewFrostService(suite)

	config := frost.Configuration{
		MinSigners: 2,
		MaxSigners: 3,
		Group:      suite.Group(),
	}
	packages, groupKey, err := svc.GenerateKeys(config, []frost.Identifier{1, 2, 3})
	if err != nil {
		log.Fatal(err)
	}

	msg := []byte("release 1.4.0")
	signers := []frost.KeyPackage{packages[0], packages[2]}
	signature, err := svc.Sign(signers, msg)
	if err != nil {
		log.Fatal(err)
	}
	if err := svc.Verify(msg, signature, groupKey); err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature is valid")

	_, err = svc.Sign(packages[:1], msg)
	if errors.Is(err, frost.ErrInsufficientParticipants) {
		fmt.Println("one signer is not enough")
	}
}
```

Output:

```text
signature is valid
one signer is not enough
```

## Common Tasks

A service works with the one ciphersuite you pass to `NewFrostService`. To use two
suites, create two services.

### Generate Keys

`GenerateKeys` acts as a trusted dealer: this process creates the group secret
and sees every share. To split a secret you already have, or to give the shares
to other machines, see [Trusted dealer key generation](../trusted-dealer-keygen/user.md).

- Set `Group` in the configuration to `suite.Group()` of the service's suite.
- Pass exactly `MaxSigners` identifiers. Number them from 1 and use each one
  once.
- The packages come back in the order of the identifiers.
- Store the group public key. Verifiers need it.

To store packages, see [Keystore](../keystore/user.md).

### Sign

Pass `Sign` at least `MinSigners` packages that `GenerateKeys` returned for the
same group. Their order does not matter. List each participant once.

`Sign` creates new nonces for each call. You do not handle them.

### Verify

Call `Verify` on every signature before you use or publish it. A `nil` error
means that the signature is valid for this message and this group public key.
A verifier needs no key package.

### Check a Key Share

`VerifyKeyShare` checks the secret share in a package that `GenerateKeys`
returned. See
[Verifying Key Shares](../getting-started/installation.md#pattern-3-verifying-key-shares)
for a sample.

### Track a Signing Session

Use the session manager in a coordinator. The signers run
`signing.Participant` and send their messages to it. The coordinator:

1. Calls `CreateSession` with the signers and the message.
2. Passes each commitment to `AddCommitment`.
3. Calls `GetCommitmentList` and sends the message and the list to every signer.
4. Passes each signature share to `AddSignatureShare` and keeps its own copy.
5. Aggregates the copies with `pkg/frost/signing` and verifies the result.
6. Calls `DeleteSession`.

Fragment: steps 4 and 5. `shares` holds the messages received from the signers.

```go
import (
	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/service"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// finish records the shares, aggregates them and verifies the signature.
func finish(
	session service.SigningSession,
	aggregator signing.Aggregator,
	groupKey group.Element,
	msg []byte,
	shares []frost.SignatureShare,
	verificationShares []frost.VerificationShare,
) (frost.Signature, error) {
	for _, share := range shares {
		if err := session.AddSignatureShare(share); err != nil {
			return frost.Signature{}, err
		}
	}
	list, err := session.GetCommitmentList()
	if err != nil {
		return frost.Signature{}, err
	}
	signature, err := aggregator.AggregateWithVerification(groupKey, list, msg, shares, verificationShares)
	if err != nil {
		return frost.Signature{}, err
	}
	return signature, aggregator.Verify(msg, signature, groupKey)
}
```

Create the aggregator with `signing.NewAggregator(suite, minSigners)`.
[Find a Bad Share](../two-round-signing/user.md#find-a-bad-share) explains where
the verification shares come from.

Your duties in this setup:

- List each signer once in `CreateSession`. Do not change the identifier and
  message slices afterwards.
- Accept messages only over
  [authenticated channels](../participant-authentication/user.md).
- Each signer uses a nonce pair for one signature and then discards it.

`Cancel` stops a session: it accepts no more messages. The manager still lists
it until you call `DeleteSession`.

## Errors

Match errors with `errors.Is`. Use `errors.As` when you need the details:

- `*frost.ParameterError`: `Parameter` and `Reason` describe a wrong argument.
- `*frost.ParticipantError`: `Identifier` names the participant whose step
  failed. The cause can be the call itself, such as too few signers. Do not
  treat the name as proof of misbehavior.
- `*frost.SignatureShareError`: comes from `AggregateWithVerification`. Its
  `Culprits` method names the signer of a bad share.

The [API reference](../api/reference.md#service-layer) lists the errors of each
method.

## Concurrency

- Many goroutines can use one `FrostService`.
- Many goroutines can use one session manager and its sessions.
- Do not change key packages while a call uses them.

## Limits

- The service has no distributed key generation.
- Sessions are in memory. They end with the process and have no timeout. Delete
  the ones you no longer need.
- The session manager sends nothing over the network.

## Troubleshooting

| Error | Call | Cause and fix |
|---|---|---|
| `ErrInvalidThreshold` | `GenerateKeys` | `MinSigners` is below 2 or above `MaxSigners` |
| `ErrInvalidConfiguration` | `GenerateKeys` | `Group` is not set; use `suite.Group()` |
| `ErrInvalidParameters` | `GenerateKeys` | The number of identifiers is not `MaxSigners` |
| `ErrDuplicateParticipant` | `GenerateKeys`, `Sign` | A participant appears twice |
| `ErrInsufficientParticipants` | `Sign` | Too few packages; pass at least `MinSigners` |
| `ErrInvalidKeyShare` | `Sign` | The packages belong to different groups |
| `ErrInvalidKeyShare` | `VerifyKeyShare` | The package is incomplete or its share is wrong |
| `ErrInvalidSignature` | `Verify` | Wrong message, key or signature |
| `ErrInsufficientParticipants` | `GetCommitmentList` | A listed signer has not sent its commitment |
| `ErrInvalidParticipant` | `AddCommitment`, `AddSignatureShare` | The sender is not in this session |
| `ErrDuplicateParticipant` | `AddCommitment`, `AddSignatureShare` | This signer already sent that message |
| `ErrInvalidParameters` | `GetSession`, `DeleteSession` | No session has this ID |
| `ErrInvalidParameters` | `AddCommitment`, `AddSignatureShare`, `GetCommitmentList` | The session was cancelled |
