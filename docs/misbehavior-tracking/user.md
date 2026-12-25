# Misbehavior tracking

> **Status: NORMATIVE** · Scope: go-frost misbehavior tracking · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A `security.ReputationTracker` counts failures per participant and excludes a participant that reaches a threshold. RFC 9591 leaves the response to misbehavior to the application; Section 5.4 suggests removing the participant from future runs. This feature is one way to do that.

## Authenticate first

The tracker counts a failure against the identifier it is given. If that identifier is only a claim in an unauthenticated message, an attacker can send bad messages in another participant's name until that participant is excluded.

- Authenticate the sender before you record anything. See [Participant authentication](../participant-authentication/user.md).
- When authentication itself fails, you do not know who sent the message. Record the failure against the identity of the connection, or only log it. Do not record it against the claimed identifier.

## Attach a tracker to a coordinator

Fragment; `suite`, `participants`, `aggregator` and `groupPublicKey` come from your signing setup:

```go
tracker := security.NewInMemoryReputationTracker(security.DefaultReputationConfig())

coordinator := signing.NewCoordinatorWithSecurity(
	suite,
	participants,
	aggregator,
	groupPublicKey,
	nil, // authenticator: the Coordinator methods do not call it
	tracker,
)
```

### What the coordinator does with it

| Event | Effect |
|---|---|
| A participant is excluded when `RequestCommitments` runs | The call returns an error that wraps `security.ErrParticipantExcluded` |
| A participant's `RoundOne` returns an error | `MisbehaviorInvalidCommitment` is recorded |
| A participant's `RoundTwo` returns an error | `MisbehaviorInvalidShare` is recorded |

### What you must record or check yourself

- **Exclusion before round two.** Only `RequestCommitments` checks it. Call `IsExcluded` before `RequestSignatureShares` if a participant can be excluded between rounds.
- **A commitment list that fails validation.** The coordinator returns the error and records nothing.
- **An invalid signature share.** `Coordinator.Sign` does not verify shares. Aggregate with `signing.Aggregate`, which does. When `errors.Is(err, frost.ErrInvalidSignatureShare)` is true, record the participants that `frost.GetCulprits` returns. Other errors can name a participant too, for example when you did not supply that participant's verification share.
- **Authentication failures and timeouts.** Your transport sees these; the coordinator does not.

```go
package tracking

import (
	"errors"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// RecordCulprits records every participant that err blames for an invalid
// signature share. It ignores every other error.
func RecordCulprits(tracker security.ReputationTracker, err error) error {
	if !errors.Is(err, frost.ErrInvalidSignatureShare) {
		return nil
	}
	for _, id := range frost.GetCulprits(err) {
		if recErr := tracker.RecordMisbehavior(id, security.MisbehaviorInvalidShare, "share verification failed"); recErr != nil {
			return recErr
		}
	}
	return nil
}
```

Verification stops at the first invalid share, so one error can name fewer participants than sent bad shares. Never put secret values in the `details` argument: it is stored as given.

## Thresholds

A participant is excluded when a counter reaches its threshold. A threshold of 0 turns off automatic exclusion for that type.

| `ReputationConfig` field | `DefaultReputationConfig` |
|---|---|
| `MaxAuthenticationFailures` | 3 |
| `MaxInvalidShares` | 2 |
| `MaxTimeouts` | 5 |
| `MaxInvalidCommitments` | 3 |
| `RecordRetention` | 30 days |

The package documentation lists the remaining field and every `MisbehaviorType`.

Excluding participants reduces the number of available signers. If fewer than the signing threshold remain, the group cannot sign.

## Inspect and change a participant's state

| Method | Behavior |
|---|---|
| `IsExcluded(id)` | `false` for a participant the tracker has not seen |
| `GetReputation(id)` | Counters and exclusion state; `security.ErrParticipantNotFound` if not seen |
| `GetMisbehaviorHistory(id, limit)` | The most recent `limit` records, or all when `limit` is 0; `security.ErrParticipantNotFound` if there are none |
| `ExcludeParticipant(id, reason)` | Excludes at once |
| `ReinstateParticipant(id)` | Lifts the exclusion and keeps the counters |

Because reinstating keeps the counters, the next violation of a type that is already at its threshold excludes the participant again.

## Delete old records

The tracker does not delete records by itself. Call `CleanupOldRecords` on a schedule and pass the retention period:

```go
package tracking

import (
	"context"
	"log"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// CleanupLoop deletes old records once a day until ctx is done.
func CleanupLoop(ctx context.Context, tracker security.ReputationTracker, retention time.Duration) {
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := tracker.CleanupOldRecords(retention); err != nil {
				log.Printf("reputation cleanup: %v", err)
			}
		}
	}
}
```

Cleanup removes history records only. Counters and exclusions stay.

## Persistence

`InMemoryReputationTracker` is safe for concurrent use and loses its state when the process ends. To keep the state, implement `security.ReputationTracker` on your own storage and pass it to `signing.NewCoordinatorWithSecurity`.

## Related

- [Participant authentication](../participant-authentication/user.md)
- [Identifiable abort](../identifiable-abort/engineering.md)
- [Error sanitization](../error-sanitization/user.md)
