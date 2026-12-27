# Identifiable abort

> **Status: NORMATIVE** · Scope: identifiable abort in `pkg/frost/signing`, `pkg/frost/security` and `pkg/frost/service` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A signing session either yields a valid signature or aborts. The abort is identifiable when the caller learns which participant sent an invalid signature share ([RFC 9591](../reference/rfc9591.txt) §5.4).

- To get the culprit, aggregate through a path that verifies each share. Not every path does: see [Which paths verify shares](#which-paths-verify-shares).
- The caller supplies the participants' verification keys. See [Verification keys](#verification-keys).
- The library runs no timers, retries or notifications. Those belong to the application.

## Which paths verify shares

| Call | Verifies each share | Reports |
|---|---|---|
| `Aggregator.AggregateWithVerification` | Yes | The first participant whose share fails |
| `signing.AggregateWithStrategy`, `CheaterDetectionFirstCheater` | Yes | The first participant whose share fails |
| `signing.AggregateWithStrategy`, `CheaterDetectionAllCheaters` | Yes | Every participant whose share fails |
| `signing.AggregateWithStrategy`, `CheaterDetectionDisabled` | No | Nothing |
| `signing.Aggregate` (package function, takes maps) | Yes | One participant whose share fails; with several bad shares, which one is not fixed |
| `Aggregator.Aggregate` | No | Nothing |
| `Coordinator.Sign` | No | Nothing about invalid shares |
| `FrostService.Sign` | No | Nothing about invalid shares |

`Coordinator.Sign` and `FrostService.Sign` do not check the finished signature either. Call `Aggregator.Verify` or `FrostService.Verify` on the result before using it.

For identifiable abort with a `Coordinator`, call `RequestCommitments` and `RequestSignatureShares`, then aggregate the shares yourself with a verifying call. `Sign` returns no shares, so it cannot be examined afterwards.

`signing.Aggregate` takes no threshold. It uses the number of shares it is given, so the caller checks that at least the threshold number of participants signed.

## Verification keys

The key for participant *i* is its secret share times the group generator: `PK_i = s_i * G`. It is public. `AggregateWithVerification` and `AggregateWithStrategy` take the keys as `[]frost.VerificationShare`, one entry per signer, with `Identifier` set to the participant and `VerificationKey` set to `PK_i`.

| Key generation | Where the keys are |
|---|---|
| `keygen.TrustedDealerKeygen` | `VerificationShares` of the returned `*keygen.PublicKeyPackage`; pass it as is |
| `dkg.Part3` | `VerifyingShares` of the returned `*dkg.PublicKeyPackage`, a map from identifier to `PK_i` |
| `refresh.ComputeRefreshingShares` | `VerifyingShares` of the returned `*dkg.PublicKeyPackage`; a refresh changes every key, so replace the old ones |
| `Dealer.GenerateShares`, `FrostService.GenerateKeys` | Derive them as below |

To derive a key, compute `suite.Group().ScalarBaseMult(keyPackage.SecretShare)` where the secret share is held, and send only the result.

Get the keys from key generation over a channel you trust. Do not accept a key from a participant during signing: a participant that chooses its own key also chooses whether its share verifies.

## Errors

Verified aggregation returns:

| Condition | Error |
|---|---|
| A share fails its equation | `*frost.SignatureShareError`, wrapping `frost.ErrInvalidSignatureShare` |
| No key, binding factor or commitment for a share's identifier | `*frost.ParticipantError` from `AggregateWithVerification`; with `CheaterDetectionAllCheaters` the identifier is listed in the `*frost.SignatureShareError` |
| No verification keys at all | `*frost.ParameterError`, wrapping `frost.ErrInvalidParameters` |
| Fewer shares than the threshold | `frost.ErrInsufficientParticipants` |
| Commitment list empty, unsorted or with a repeated identifier | `frost.ErrEmptyCommitmentList`, `frost.ErrUnsortedCommitments` or `frost.ErrDuplicateParticipant` |
| A participant's commitment is the identity | `*frost.ParticipantError`, wrapping `frost.ErrIdentityElement` |
| Group commitment is the identity | `*frost.VerificationError`, wrapping `frost.ErrIdentityElement` |

Read the participants with `frost.GetCulprits(err)`, which returns the identifiers of any error implementing `frost.CulpritError` and nil for the rest. Do not match on `*frost.ParticipantError` alone: an invalid share is not one.

`*frost.ParticipantError` also implements `frost.CulpritError`. It names a participant when the caller left out that participant's key, and when that participant's commitment is the identity. Therefore:

- Blame a participant only when `errors.Is(err, frost.ErrInvalidSignatureShare)` is true.
- Pass a key for every signer. With `CheaterDetectionAllCheaters`, a signer without a key is listed among the culprits under that same error.
- Pass exactly one share for each entry of the commitment list.

## Example

A complete program: 2-of-3 signing in one process, where participant 2 sends a wrong share.

```go
package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

func main() {
	const threshold = 2
	suite := ristretto255_sha512.New()
	message := []byte("example message")

	keyPackages, publicKeys, err := keygen.TrustedDealerKeygen(
		3, threshold, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}

	first := signing.NewParticipant(*keyPackages[0], suite)
	second := signing.NewParticipant(*keyPackages[1], suite)

	// Round one.
	firstNonces, firstCommitments, err := first.RoundOne()
	if err != nil {
		log.Fatal(err)
	}
	secondNonces, secondCommitments, err := second.RoundOne()
	if err != nil {
		log.Fatal(err)
	}

	// The commitment list is sorted by identifier.
	commitments := frost.CommitmentList{firstCommitments, secondCommitments}

	// Round two.
	firstShare, err := first.RoundTwo(firstNonces, message, commitments)
	if err != nil {
		log.Fatal(err)
	}
	secondShare, err := second.RoundTwo(secondNonces, message, commitments)
	if err != nil {
		log.Fatal(err)
	}

	// Participant 2 sends a wrong share.
	secondShare.SignatureShare = secondShare.SignatureShare.Add(secondShare.SignatureShare)

	aggregator := signing.NewAggregator(suite, threshold)
	signature, err := aggregator.AggregateWithVerification(
		publicKeys.GroupPublicKey,
		commitments,
		message,
		[]frost.SignatureShare{firstShare, secondShare},
		publicKeys.VerificationShares,
	)
	if errors.Is(err, frost.ErrInvalidSignatureShare) {
		fmt.Println("abort, invalid share from:", frost.GetCulprits(err))
		return
	}
	if err != nil {
		log.Fatal(err)
	}

	if err := aggregator.Verify(message, signature, publicKeys.GroupPublicKey); err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature valid")
}
```

## Checking one share

`Participant.VerifySignatureShare(share, msg, commitmentList)` checks a single share. Use it with packages from `Dealer.GenerateShares` or `FrostService.GenerateKeys`. With other packages, use verified aggregation.

A failed check is a `*frost.VerificationError` wrapping `frost.ErrInvalidSignatureShare`. It carries no culprits, and `frost.GetCulprits` returns nil. The participant to blame is `share.Identifier`.

## Attribution needs authentication

A culprit is only as reliable as the link between a message and its sender. Authenticate every commitment and share before using it; see [participant authentication](../participant-authentication/user.md).

The `Coordinator` interface has no authentication methods, and `RequestCommitments`, `RequestSignatureShares` and `Sign` do not authenticate messages. Call the authenticator yourself. Fragment:

```go
// publicKeys is a map[frost.Identifier]ed25519.PublicKey.
authenticator := security.NewEd25519Authenticator(publicKeys)

if err := authenticator.AuthenticateCommitment(id, commitment, commitmentProof); err != nil {
	return err
}
if err := authenticator.AuthenticateSignatureShare(id, share, shareProof); err != nil {
	return err
}
```

The error of a failed check is a `*frost.ParticipantError` wrapping `security.ErrAuthenticationFailed`. It names the claimed sender, not a culprit: anyone can send a bad message under another participant's identifier.

## Recording culprits

A coordinator from `signing.NewCoordinatorWithSecurity` uses its `security.ReputationTracker` as follows:

- `RequestCommitments` refuses an excluded participant with a `*frost.ParticipantError` wrapping `security.ErrParticipantExcluded`.
- An error from a participant's `RoundOne` is recorded as `MisbehaviorInvalidCommitment`, and one from `RoundTwo` as `MisbehaviorInvalidShare`. That covers every error the `Participant` returns, transport errors of a remote implementation included.
- An invalid share found during aggregation is not recorded. The caller records it.

Fragment, with `coordinator`, `aggregator`, `verificationKeys` and `tracker` set up by the caller:

```go
commitments, err := coordinator.RequestCommitments(signers, message)
if err != nil {
	return frost.Signature{}, err
}
shares, err := coordinator.RequestSignatureShares(commitments, message)
if err != nil {
	return frost.Signature{}, err
}

signature, err := aggregator.AggregateWithVerification(
	groupPublicKey, commitments, message, shares, verificationKeys)
if errors.Is(err, frost.ErrInvalidSignatureShare) {
	for _, id := range frost.GetCulprits(err) {
		if recordErr := tracker.RecordMisbehavior(
			id, security.MisbehaviorInvalidShare, err.Error()); recordErr != nil {
			return frost.Signature{}, errors.Join(err, recordErr)
		}
	}
}
return signature, err
```

Thresholds, exclusion and reinstatement are in [misbehavior tracking](../misbehavior-tracking/user.md).

## Sessions

`service.SessionManager` tracks the commitments and shares of each session. It does not aggregate; use an `Aggregator` for the signature.

| Call | Behaviour |
|---|---|
| `SigningSession.AddCommitment`, `AddSignatureShare` | Reject an identifier outside the session (`frost.ErrInvalidParticipant`) and a second entry for the same one (`frost.ErrDuplicateParticipant`) |
| `SigningSession.GetCommitmentList` | Returns the sorted list once every participant of the session has a commitment |
| `SigningSession.Cancel` | Marks the session canceled; adding a commitment or share, or reading the commitment list, then fails |
| `SessionManager.DeleteSession` | Removes the session from the manager |

The session does not hand shares back. Keep the shares you add, and pass them with the list from `GetCommitmentList` to a verifying aggregation call. Sessions do not expire: on abort, call `Cancel` and then `DeleteSession`.

`security.FrostNonceTracker.ClearSession` clears the tracker's records of a session.

## When to abort

| Event | What the caller sees | What the caller does |
|---|---|---|
| Invalid share | `frost.ErrInvalidSignatureShare` with culprits | Record the culprits, and start again without them if enough participants remain |
| No answer from a participant | Nothing; the library has no timeouts | Bound the wait, and record `security.MisbehaviorTimeout` if you use a tracker |
| Too few participants or shares | `frost.ErrInsufficientParticipants` | Stop |
| Malformed commitment list | A commitment-list error | Correct the list or stop; no culprit is named |
| The finished signature does not verify | An error from `Verify` | Discard it, and run a verifying aggregation call over the same shares to find the culprit |

After any abort:

- Start a new session from round one, with new commitments from every signer.
- Use each nonce for one signature, keep it private, and discard it afterwards. Discard the nonces of an aborted session too.
- Tell the other participants that the session ended. The library sends no messages.

The signing rounds are described in [two-round signing](../two-round-signing/engineering.md).

## Tests

| Subject | Where |
|---|---|
| Verified aggregation and its errors | `pkg/frost/signing/aggregator_test.go`, `TestAggregatorWithVerification_*` |
| Cheater detection strategies and culprits | `pkg/frost/signing/strategy_test.go` |
| Checking one share | `test/rfc/section5_test.go`, `TestSection5_4_IdentifiableAbort` |
| Recording and exclusion | `test/rfc/section7_4_abort_test.go` |
| Sessions | `pkg/frost/service/session_manager_test.go` |

`make test` runs the `pkg` tests and `make test-rfc` runs those in `test/rfc`.
