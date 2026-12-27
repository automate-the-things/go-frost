# Trusted dealer key generation

> **Status: NORMATIVE** · Scope: key generation, share checks and recovery with `pkg/frost/keygen` · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

A trusted dealer creates the group secret, splits it into shares and gives one share to each participant. The method is described in [RFC 9591](../reference/rfc9591.txt), Appendix C.

**The dealer sees the whole key.** It knows the group secret and every share, so it can sign alone. All participants must trust it to use good randomness, to keep the secrets confidential and to delete them after it has handed them out. If you have no such party, use [distributed key generation](../api/reference.md#distributed-key-generation), which needs no dealer.

## Prerequisites

- A ciphersuite. See [Ciphersuite selection](../ciphersuite-selection/user.md).
- A machine that you trust with the whole key.
- A confidential and authenticated channel to each participant. go-frost sends nothing. See [Participant authentication](../participant-authentication/user.md).

## First run

The dealer creates a 2-of-3 group. Participant 2 then checks its share. One process plays both roles only to keep the example short.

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
)

// checkShare compares a participant's share with its entry in the public package.
func checkShare(own *frost.KeyPackage, public *keygen.PublicKeyPackage, suite ciphersuite.Ciphersuite) error {
	if !own.GroupPublicKey.Equal(public.GroupPublicKey) {
		return errors.New("group public keys differ")
	}
	for _, entry := range public.VerificationShares {
		if entry.Identifier != own.Identifier {
			continue
		}
		if !suite.Group().ScalarBaseMult(own.SecretShare).Equal(entry.VerificationKey) {
			return errors.New("share does not match the public package")
		}
		return nil
	}
	return errors.New("no entry for this participant")
}

func main() {
	suite := ristretto255_sha512.New()

	// Dealer: the arguments are maxSigners, then minSigners.
	keyPackages, public, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("packages:", len(keyPackages))

	// Participant 2: check the package you received.
	if err := checkShare(keyPackages[1], public, suite); err != nil {
		log.Fatal(err)
	}
	fmt.Println("share of participant 2: ok")
}
```

Expected output:

```text
packages: 3
share of participant 2: ok
```

To sign with the packages, see [Two-round signing](../two-round-signing/user.md).

## Choose an entry point

| Call | Order of the numbers | Returns | Use it when |
|---|---|---|---|
| `keygen.TrustedDealerKeygen` | **max**, then min | `[]*frost.KeyPackage`, `*keygen.PublicKeyPackage` | Signers run on separate machines |
| `Dealer.GenerateShares` | **min**, then max | `[]frost.KeyPackage`, group public key | You split a secret that you already have |
| `FrostService.GenerateKeys` | Named fields of `frost.Configuration` | `[]frost.KeyPackage`, group public key | One process holds all the packages |

The numbers have the same type, so the compiler does not notice when you swap them.

Packages come back in the order of the identifiers you passed. Each one holds that participant's identifier and secret share, the group public key, `MinSigners` and `MaxSigners`.

`PublicKeyPackage` holds public values: the group public key, and in `VerificationShares` the public key of each participant's share. Aggregation with share checks needs that list: see the [API reference](../api/reference.md#trusteddealerkeygen).

## Limits

| Value | Rule |
|---|---|
| `MinSigners` | At least 2, and not more than `MaxSigners` |
| `MaxSigners` | Equal to the number of identifiers. It is a `uint32`, and `keygen` sets no lower maximum |
| Identifiers | Use distinct, non-zero values. They need not be consecutive |

With `MinSigners` equal to `MaxSigners`, every participant must sign, and one lost share stops the group. To make identifiers from names, see [DeriveIdentifier](../api/reference.md#deriveidentifier).

## Common tasks

### Generate keys through the service

Fragment, with `service` from `pkg/frost/service`:

```go
frostService := service.NewFrostService(suite)
config := frost.Configuration{
	MinSigners: 2,
	MaxSigners: 3,
	Group:      suite.Group(), // the group of the same suite
}
keyPackages, groupPublicKey, err := frostService.GenerateKeys(config, []frost.Identifier{1, 2, 3})
if err != nil {
	return err
}
for _, keyPackage := range keyPackages {
	if err := frostService.VerifyKeyShare(keyPackage); err != nil {
		return err
	}
}
```

`VerifyKeyShare` checks a package that the service generated. The service always creates a new random secret.

### Hand out the shares

1. Send each participant only its own key package, over a confidential and authenticated channel.
2. Send every participant the same public values, over an authenticated channel.
3. Wait until each participant has checked and stored its package. The [keystore](../keystore/user.md) saves complete packages.
4. Delete the group secret and all shares on the dealer, including files, logs and backups.

Each participant checks its share before it uses it. Participants also compare the public values with each other, not only with the dealer. If a check fails or the values differ, stop and generate new keys.

With the `frost` command, follow the [CLI walkthrough](../../README.md#cli-distributed-threshold-signing). It shows how to split the key file.

### Verify a share with a VSS commitment

A VSS commitment lets each participant check that its share lies on the polynomial the dealer committed to. It has one group element for each coefficient, constant term first. So it has `MinSigners` entries, and the first one is the group public key.

Use this when you write your own dealer. The dealer makes the commitment from its polynomial with [`VSS.CreateCommitments`](../api/reference.md#vss) and publishes it. Each participant then runs this check:

```go
package dealing

import (
	"errors"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
)

// Check runs at the participant, with the values it received. minSigners is
// the agreed threshold, at least 2.
func Check(suite ciphersuite.Ciphersuite, own keygen.ShareInput, minSigners uint32, groupKey group.Element, commitment []frost.VerificationShare) error {
	if uint64(len(commitment)) != uint64(minSigners) {
		return errors.New("commitment does not fit the threshold")
	}
	if !commitment[0].VerificationKey.Equal(groupKey) {
		return errors.New("commitment does not fit the group public key")
	}
	return keygen.NewVSS(suite.Group()).VerifyShare(own.Identifier, own.Share, commitment)
}
```

`VerifyShare` returns an error that matches `frost.ErrInvalidKeyShare` when the share does not fit. All participants must have the same commitment: compare it, and stop if it differs.

### Import an existing secret

Pass the secret to `GenerateShares`. Its bytes must be a non-zero scalar in the encoding of the suite. Fragment:

```go
secret, err := suite.Group().DeserializeScalar(secretBytes)
if err != nil {
	return err // wrong length, or not below the group order
}
// minSigners, then maxSigners.
keyPackages, groupPublicKey, err := keygen.NewDealer(suite).GenerateShares(secret, 2, 3, []frost.Identifier{1, 2, 3})
if err != nil {
	return err
}
if !groupPublicKey.Equal(existingPublicKey) {
	return errors.New("imported secret does not match the public key")
}
```

- Byte order depends on the suite. See [Elements and scalars](../versioned-serialization/user.md#elements-and-scalars).
- An Ed25519 or Ed448 private key as in RFC 8032 is a seed, not a scalar. Passed as a scalar, it gives an error or a different key.
- If you pass a nil secret, `GenerateShares` creates a random one.
- Every remaining copy of the old key can still sign alone. Splitting a key does not undo an earlier leak.

### Reconstruct the secret for recovery

Signing never needs the group secret. Rebuild it only for recovery, for example to move to another system. Fragment:

```go
secret, err := keygen.Reconstruct([]keygen.ShareInput{
	{Identifier: 1, Share: share1},
	{Identifier: 3, Share: share3},
}, suite)
if err != nil {
	return err
}
if err := keygen.VerifyReconstruction(secret, groupPublicKey, suite.Group()); err != nil {
	return err // do not use the secret
}
```

Pass at least `MinSigners` shares from different participants, and always call `VerifyReconstruction` with a group public key that you trust. Whoever holds the result can sign alone, so do this on a machine that you trust with the whole key.

If one participant lost its share, [repair the share](../api/reference.md#repairing-a-share) instead. To replace all shares and keep the public key, [refresh them](../api/reference.md#refreshing-shares).

## Troubleshooting

Match errors with `errors.Is`. All are in `pkg/frost`.

| Error | Cause | What to do |
|---|---|---|
| `ErrInvalidThreshold` | `MinSigners` is below 2 or above `MaxSigners` | Check the order of the two numbers |
| `ErrInvalidParameters` from key generation | The number of identifiers is not `MaxSigners` | Pass one identifier for each participant |
| `ErrDuplicateParticipant` | An identifier appears twice | Use distinct identifiers |
| `ErrInvalidConfiguration` | `Configuration.Group` is nil | Set it to `suite.Group()` |
| `ErrInvalidKeyShare` from a share check | The share does not fit | Do not use it. Generate new keys |
| `ErrInvalidKeyShare` from `VerifyReconstruction` | Too few shares, a wrong share or identifier, or the key of another group | Check the shares against their owners and the group |
| `ErrInvalidParameters` from `Reconstruct` | No shares, or a nil share | Supply the missing shares |
| `ErrDeserializationFailed` | The bytes are not a scalar of this suite | Check the suite, length and byte order |
