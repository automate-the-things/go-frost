# Crypto signer

> **Status: NORMATIVE** · Scope: Ed25519 keys that authenticate FROST messages, package `pkg/signer` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

A participant signs its commitments and signature shares so that the receiver can tell who sent them. The `signer` package holds the key for that, either in software or behind Go's `crypto.Signer` interface, for example in a hardware module.

**These keys are not FROST key shares.** Each one belongs to a single participant and makes ordinary Ed25519 signatures. It cannot make a FROST signature or a part of one.

This page covers Ed25519 keys only. `security.Ed25519Authenticator` verifies Ed25519 proofs.

For what to authenticate, when to check it and what a proof covers, see [Participant authentication](../participant-authentication/user.md).

## Prerequisites

- One Ed25519 authentication key per participant, used for nothing else.
- A trusted way to give each participant's public key to the receivers.

## First run

Participant 1 signs a commitment, and the receiver checks it. The receiver then checks the same proof against a different commitment. One process plays both roles only to keep the example short.

```go
package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
	"github.com/jeremyhahn/go-frost/pkg/signer"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	suite := ristretto255_sha512.New()
	keyPackages, _, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		return err
	}
	kp := keyPackages[0] // the FROST key package of participant 1

	// Participant: create the authentication key. It is unrelated to kp.
	authKey, err := signer.GenerateEd25519Signer()
	if err != nil {
		return err
	}

	// Participant: run round one and sign the commitment.
	round, err := signing.GenerateNonces(kp.Identifier, kp.SecretShare, suite)
	if err != nil {
		return err
	}
	commitment := *round.Commitments
	proof, err := security.SignCommitmentWithSigner(kp.Identifier, commitment, authKey)
	if err != nil {
		return err
	}

	// Receiver: knows only the public key.
	auth := security.NewEd25519Authenticator(map[frost.Identifier]ed25519.PublicKey{
		kp.Identifier: authKey.PublicKeyBytes(),
	})
	if err := auth.AuthenticateCommitment(kp.Identifier, commitment, proof); err != nil {
		return err
	}
	fmt.Println("commitment accepted")

	// The proof does not fit another commitment.
	other, err := signing.GenerateNonces(kp.Identifier, kp.SecretShare, suite)
	if err != nil {
		return err
	}
	err = auth.AuthenticateCommitment(kp.Identifier, *other.Commitments, proof)
	fmt.Println("other commitment rejected:", errors.Is(err, security.ErrAuthenticationFailed))
	return nil
}
```

Expected output:

```text
commitment accepted
other commitment rejected: true
```

Use each signing nonce for one signature, keep it private, and discard it afterwards. See [Two-round signing](../two-round-signing/user.md).

## Common tasks

### Sign a signature share

Use `SignSignatureShareWithSigner` in round two. The receiver checks the proof with `AuthenticateSignatureShare`. Fragment, where `share` is the result of `signing.Sign`:

```go
proof, err := security.SignSignatureShareWithSigner(kp.Identifier, *share, authKey)
```

### Load an existing key

`GenerateEd25519Signer` makes a new key each time, and the package does not save keys. To keep a key across restarts, store it yourself and load it with `NewEd25519Signer`. This function reads an unencrypted PKCS #8 PEM file:

```go
package authkey

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"

	"github.com/jeremyhahn/go-frost/pkg/signer"
)

// Load reads an Ed25519 private key.
func Load(path string) (signer.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 private key")
	}
	return signer.NewEd25519Signer(key)
}
```

`NewEd25519Signer` takes the 64-byte `ed25519.PrivateKey`. If you have a 32-byte seed, call `ed25519.NewKeyFromSeed` first.

**The call overwrites the slice you pass with zeros.** Do not use that slice afterwards. Other copies, such as the file contents in this example, are not touched. Restrict access to the key file.

### Use a key held in hardware

`SignCommitmentWithSigner` and `SignSignatureShareWithSigner` accept any `crypto.Signer` that holds an Ed25519 key. You do not need to wrap it. Take its public key to register with the receivers (fragment):

```go
publicKey, ok := hardwareKey.Public().(ed25519.PublicKey)
if !ok {
	return errors.New("the authentication key must be an Ed25519 key")
}

proof, err := security.SignCommitmentWithSigner(id, commitment, hardwareKey)
```

Both functions call `Sign` with a nil random source, the whole message and `crypto.Hash(0)`. The device must therefore make plain Ed25519 signatures, not the pre-hashed variant Ed25519ph.

Wrap the key with `signer.FromCryptoSigner(hardwareKey)` when you need a `signer.Signer`, for example for `MultiSigner` or to call `SignBytes`. A value that is already a `signer.Signer` comes back unchanged.

### Sign and verify other bytes

`SignBytes` signs a message, and `VerifySignature` checks the result (fragment):

```go
signature, err := authKey.SignBytes(message)
if err != nil {
	return err
}
valid := signer.VerifySignature(publicKey, message, signature)
```

Pass the whole message, not a hash of it. The public key must be `ed25519.PublicKeySize` (32) bytes long. Use a different key for this than for FROST messages.

### Hold keys for several participants

`MultiSigner` maps participant numbers to signers. Use it when one process runs several participants, for example in a test. In a deployment, each participant keeps its own private key, and the coordinator needs only the public keys.

`MultiSigner` uses `uint32` for participant numbers, while the authenticator uses `frost.Identifier`. Go does not convert one map type to the other, so copy the entries:

```go
package authkey

import (
	"crypto/ed25519"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
	"github.com/jeremyhahn/go-frost/pkg/signer"
)

// NewSigners creates one new authentication key per participant.
func NewSigners(ids []frost.Identifier) (*signer.MultiSigner, error) {
	signers := signer.NewMultiSigner()
	for _, id := range ids {
		s, err := signer.GenerateEd25519Signer()
		if err != nil {
			return nil, err
		}
		signers.AddSigner(uint32(id), s)
	}
	return signers, nil
}

// NewAuthenticator registers the public key of every signer.
func NewAuthenticator(signers *signer.MultiSigner) *security.Ed25519Authenticator {
	keys := signers.Ed25519PublicKeys()
	byID := make(map[frost.Identifier]ed25519.PublicKey, len(keys))
	for id, key := range keys {
		byID[frost.Identifier(id)] = key
	}
	return security.NewEd25519Authenticator(byID)
}
```

The authenticator does not follow later changes to the `MultiSigner`. After you add, replace or remove a signer, build a new authenticator.

`GetSigner` returns nil for an unknown participant. Check for nil before you use the result. `AddSigner` replaces an existing entry for the same number.

### Destroy a software key

Call `Destroy` when you no longer need the key. It is a method of `*signer.Ed25519Signer`, not of the `Signer` interface, so use a type assertion (fragment):

```go
if s, ok := authKey.(*signer.Ed25519Signer); ok {
	s.Destroy()
}
```

After that, signing returns an error that matches `secmem.ErrDestroyed`. The public key stays available. `MultiSigner.RemoveSigner` only removes the entry; it does not destroy the key.

`Ed25519Signer` keeps its key in a `secmem.SecretBytes`. Follow the [rules for the caller](../secure-memory/engineering.md#rules-for-the-caller) on `secmem.Init` and `secmem.Purge`, and do not use a signer after `Purge`.

### Use several goroutines

| Type | Concurrent use |
|---|---|
| `Ed25519Signer` | Safe. Signing calls on the same key run one after another. |
| Result of `FromCryptoSigner` | Depends on the signer you wrapped |
| `MultiSigner` | **Not safe.** Guard every call with your own mutex, including the calls that only read, unless nothing changes it any more. |

## Limits

- The package does not store, rotate or distribute keys.
- It has no driver for any hardware module or key service. You supply the `crypto.Signer`.
- `Ed25519Signer.Sign` ignores its random source and its options. It always makes a plain Ed25519 signature over the bytes you pass.
- `PublicKeyBytes` returns the signer's own slice. Do not change it.
- `Ed25519Signer.PrivateKey` is deprecated. It returns a copy of the key in ordinary memory and writes a warning to the standard logger.

## Reference

For the signatures of `pkg/signer`, see [Signer](../api/reference.md#signer) in the API reference. For the functions of the `security` package, see [Participant authentication](../participant-authentication/user.md#api).

## Troubleshooting

Match errors with `errors.Is` where the table names one. The others have only a text.

| Error | From | Cause | What to do |
|---|---|---|---|
| `invalid private key size: expected 64, got ...` | `NewEd25519Signer` | The slice is not an `ed25519.PrivateKey`; 32 bytes usually means a seed | [Load an existing key](#load-an-existing-key) |
| `secmem.ErrDestroyed` | Any signing call | `Destroy` was called on this signer | Create a new signer |
| `failed to sign commitment: ...` or `failed to sign signature share: ...` | The two `...WithSigner` functions | The signer returned an error, which is wrapped | Read the wrapped error; for hardware, check the device |
| `security.ErrAuthenticationFailed` | The authenticator | No key is registered for the identifier, or the proof does not match the key, the identifier or the content | Compare the registered public key with `PublicKeyBytes` on the participant, then check that both sides use the same identifier |
| Compile error: `map[uint32]ed25519.PublicKey` used as `map[frost.Identifier]ed25519.PublicKey` | `NewEd25519Authenticator` | The map of a `MultiSigner` was passed directly | [Copy the entries](#hold-keys-for-several-participants) |
| Panic while a software signer is created or used | `memguard` | The process cannot allocate or lock memory | Raise the locked-memory limit; see [Host hardening](../secure-memory/engineering.md#host-hardening) |
