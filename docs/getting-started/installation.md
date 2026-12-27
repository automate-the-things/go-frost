# Getting Started with go-frost

> **Status: REFERENCE** · Last verified: 2026-12-27
> Installation and first-signature walkthrough for go-frost. The contract lives in [API Reference](../api/reference.md).

## Table of Contents

- [Installation](#installation)
- [Basic Concepts](#basic-concepts)
- [Your First FROST Signature](#your-first-frost-signature)
- [Common Patterns](#common-patterns)
- [Error Handling](#error-handling)
- [Next Steps](#next-steps)
- [Tips and Best Practices](#tips-and-best-practices)

## Installation

### Prerequisites

- Go 1.27.2 or later
- Git and `make`, only if you clone the repository

### Install the Package

In your own module, or in a new one:

```bash
mkdir frost-demo && cd frost-demo
go mod init example.com/frost-demo
go get github.com/jeremyhahn/go-frost
```

### Verify Installation

Create `main.go`:

```go
package main

import (
    "fmt"
    "github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
)

func main() {
    suite := ristretto255_sha512.New()
    fmt.Printf("Ciphersuite: %s\n", suite.Name())
}
```

Add the packages it imports to `go.mod` and `go.sum`, then run it:

```bash
go mod tidy
go run main.go
```

Output:

```text
Ciphersuite: FROST(ristretto255, SHA-512)
```

## Basic Concepts

### Threshold Signatures

FROST is a threshold signature scheme where:
- **t-of-n threshold**: `t` participants out of `n` total can create a valid signature
- **MinSigners (t)**: Minimum number of participants needed to sign
- **MaxSigners (n)**: Total number of participants in the group

### Key Components

1. **Ciphersuite**: Defines the cryptographic primitives (group + hash function)
2. **Service**: High-level API for FROST operations
3. **Key Packages**: Contains secret shares for each participant
4. **Configuration**: Threshold parameters and group settings

### Two-Round Signing Protocol

FROST uses a two-round protocol:
1. **Round One**: Participants generate and share nonce commitments
2. **Round Two**: Participants compute signature shares
3. **Aggregation**: Coordinator aggregates shares into final signature

## Your First FROST Signature

This program makes a 2-of-3 threshold signature. It holds every share in one
process, so it shows the API and gives no threshold protection. In real use each
participant holds only its own key package.

```go
package main

import (
    "fmt"
    "log"

    "github.com/jeremyhahn/go-frost/pkg/frost"
    "github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
    "github.com/jeremyhahn/go-frost/pkg/frost/service"
)

func main() {
    // Step 1: Create a ciphersuite
    suite := ristretto255_sha512.New()
    fmt.Printf("Using ciphersuite: %s\n", suite.Name())

    // Step 2: Create the FROST service
    frostService := service.NewFrostService(suite)

    // Step 3: Configure a 2-of-3 threshold scheme
    config := frost.Configuration{
        MinSigners: 2, // Need 2 participants to sign
        MaxSigners: 3, // Total of 3 participants
        Group:      suite.Group(),
    }

    // Step 4: Generate key shares for 3 participants
    participantIDs := []frost.Identifier{1, 2, 3}
    keyPackages, groupPublicKey, err := frostService.GenerateKeys(config, participantIDs)
    if err != nil {
        log.Fatalf("Key generation failed: %v", err)
    }
    fmt.Printf("Generated keys for %d participants\n", len(keyPackages))

    // Step 5: Sign a message with 2 participants (participants 1 and 2)
    message := []byte("Hello, FROST!")
    signingParticipants := []frost.KeyPackage{keyPackages[0], keyPackages[1]}

    signature, err := frostService.Sign(signingParticipants, message)
    if err != nil {
        log.Fatalf("Signing failed: %v", err)
    }
    fmt.Printf("Signature created successfully\n")

    // Step 6: Verify the signature
    err = frostService.Verify(message, signature, groupPublicKey)
    if err != nil {
        log.Fatalf("Signature verification failed: %v", err)
    }
    fmt.Println("Signature verified successfully!")

    // Step 7: Try with different participants (participants 2 and 3)
    signingParticipants2 := []frost.KeyPackage{keyPackages[1], keyPackages[2]}
    signature2, err := frostService.Sign(signingParticipants2, message)
    if err != nil {
        log.Fatalf("Signing with different participants failed: %v", err)
    }

    err = frostService.Verify(message, signature2, groupPublicKey)
    if err != nil {
        log.Fatalf("Verification failed: %v", err)
    }
    fmt.Println("Different participants created valid signature!")
}
```

Put it in `main.go` and run it as before. Output:

```text
Using ciphersuite: FROST(ristretto255, SHA-512)
Generated keys for 3 participants
Signature created successfully
Signature verified successfully!
Different participants created valid signature!
```

## Common Patterns

The code in this section and the next is in fragments, not complete programs. Each
import path that starts with `pkg/` is short for
`github.com/jeremyhahn/go-frost/pkg/`.

### Pattern 1: Key Package Storage

Each participant stores its own key package. The file store does not encrypt:
put the directory on an encrypted file system that only this participant can
read.

```go
// Fragment. Imports: pkg/frost, pkg/frost/keystore and
// pkg/frost/ciphersuite/ristretto255_sha512.

// openStore opens the key store. The caller closes it.
func openStore(dir string) (keystore.KeyStore, error) {
    backend, err := keystore.NewFileStorage(dir)
    if err != nil {
        return nil, err
    }
    return keystore.NewKeychainStore(&keystore.Config{
        Group:   ristretto255_sha512.New().Group(),
        Storage: backend,
    })
}

// saveKeyPackage stores one package of a 2-of-3 group. It fails if the key ID
// is already in the store.
func saveKeyPackage(store keystore.KeyStore, pkg frost.KeyPackage) error {
    return store.StoreKeyPackage("my-key", "my-group", &pkg, 2, 3)
}

func loadKeyPackage(store keystore.KeyStore) (*frost.KeyPackage, error) {
    pkg, _, err := store.GetKeyPackage("my-key")
    return pkg, err
}
```

### Pattern 2: Two-Round Signing with a Session

A session collects the round one commitments for one message and returns them in
the order that round two needs. Create it with exactly the participants
that will sign: `GetCommitmentList` returns an error until all of them have added a
commitment. Combine the signature shares with an
`Aggregator`.

This function shows all the steps in one place. In real use each participant
runs `RoundOne` and `RoundTwo` on its own machine and sends only its commitment
and its signature share. It uses each nonce for one signature, keeps it private,
and discards it afterwards.

```go
// Fragment. Imports: pkg/frost, pkg/frost/service and pkg/frost/signing.
// signers holds the key packages of the participants that sign.
func signWithSession(
    frostService service.FrostService,
    signers []frost.KeyPackage,
    minSigners uint32,
    message []byte,
) (frost.Signature, error) {
    var none frost.Signature
    suite := frostService.GetCiphersuite()

    ids := make([]frost.Identifier, len(signers))
    for i, pkg := range signers {
        ids[i] = pkg.Identifier
    }

    session, err := service.NewSessionManager(frostService).CreateSession(ids, message)
    if err != nil {
        return none, err
    }

    // Round one: each participant makes nonces and sends its commitment.
    participants := make([]signing.Participant, len(signers))
    nonces := make([]frost.SigningNonces, len(signers))
    for i, pkg := range signers {
        participants[i] = signing.NewParticipant(pkg, suite)

        nonce, commitment, err := participants[i].RoundOne()
        if err != nil {
            return none, err
        }
        nonces[i] = nonce

        if err := session.AddCommitment(commitment); err != nil {
            return none, err
        }
    }

    commitments, err := session.GetCommitmentList()
    if err != nil {
        return none, err
    }

    // Round two: each participant sends its signature share.
    shares := make([]frost.SignatureShare, len(signers))
    for i, participant := range participants {
        shares[i], err = participant.RoundTwo(nonces[i], message, commitments)
        if err != nil {
            return none, err
        }
    }

    // Combine the shares, then verify the result before using it.
    groupPublicKey := signers[0].GroupPublicKey
    signature, err := signing.NewAggregator(suite, minSigners).
        Aggregate(groupPublicKey, commitments, message, shares)
    if err != nil {
        return none, err
    }
    if err := frostService.Verify(message, signature, groupPublicKey); err != nil {
        return none, err
    }
    return signature, nil
}
```

### Pattern 3: Verifying Key Shares

Each participant should check the key package it gets from the trusted dealer:

```go
// Fragment. Import: log. keyPackages comes from frostService.GenerateKeys.
for i, pkg := range keyPackages {
    err := frostService.VerifyKeyShare(pkg)
    if err != nil {
        log.Printf("Participant %d key share verification failed: %v", i+1, err)
        continue
    }
    log.Printf("Participant %d key share verified", i+1)
}
```

### Pattern 4: Different Threshold Configurations

```go
// Fragment. Import: pkg/frost. suite is the ciphersuite, as in the program above.

// 2-of-2: both participants must sign
twoOfTwo := frost.Configuration{
    MinSigners: 2,
    MaxSigners: 2,
    Group:      suite.Group(),
}

// 3-of-5: two participants can be missing
threeOfFive := frost.Configuration{
    MinSigners: 3,
    MaxSigners: 5,
    Group:      suite.Group(),
}

// 5-of-9: four participants can be missing
fiveOfNine := frost.Configuration{
    MinSigners: 5,
    MaxSigners: 9,
    Group:      suite.Group(),
}
```

## Error Handling

go-frost returns typed errors. Check for a specific condition with `errors.Is`
first, because a typed error such as `ParameterError` can wrap it:

```go
// Fragment. Imports: errors, log and pkg/frost.
signature, err := frostService.Sign(keyPackages, message)
if err != nil {
    if errors.Is(err, frost.ErrInsufficientParticipants) {
        log.Println("Need more participants to sign")
        return
    }

    var paramErr *frost.ParameterError
    if errors.As(err, &paramErr) {
        log.Printf("Invalid parameter %s: %s", paramErr.Parameter, paramErr.Reason)
        return
    }

    var participantErr *frost.ParticipantError
    if errors.As(err, &participantErr) {
        log.Printf("Participant %d error: %s", participantErr.Identifier, participantErr.Reason)
        return
    }

    log.Printf("Error: %v", err)
    return
}

if err := frostService.Verify(message, signature, groupPublicKey); err != nil {
    if errors.Is(err, frost.ErrInvalidSignature) {
        log.Println("Signature verification failed")
        return
    }
    log.Printf("Error: %v", err)
    return
}
```

### Common Errors

- `ErrInvalidParameters`: Invalid function parameters
- `ErrInvalidThreshold`: Threshold configuration is invalid
- `ErrInsufficientParticipants`: Not enough participants to sign
- `ErrDuplicateParticipant`: Duplicate participant IDs
- `ErrInvalidSignature`: Signature verification failed
- `ErrInvalidKeyShare`: Key share verification failed

## Next Steps

Now that you understand the basics:

1. Read [Two-Round Signing](../two-round-signing/user.md) to use the protocol in your application
2. Explore the [API Reference](../api/reference.md) for detailed API documentation
3. Check out more [Examples](../examples/README.md) for advanced use cases
4. Review [RFC Compliance](../rfc-compliance/README.md) for specification details
5. Read the [Testing guide](../guides/testing.md) to see how go-frost is tested

## Tips and Best Practices

### Security

- **Protect nonces**: Use each nonce for one signature, keep it private, and discard it afterwards
- **Protect key packages**: Store them encrypted and with proper access controls
- **Verify group public key**: All participants should verify they have the same group public key
- **Choose how to generate keys**: A trusted dealer (`GenerateKeys`) sees the whole key. With distributed key generation (`Part1`, `Part2` and `Part3` in `pkg/frost/keygen/dkg`) no single party does

### Performance

- **Benchmark your use case**: `make bench` in a clone of the repository runs the benchmarks under `pkg/`

### Integration

- **Network transport**: FROST is network-agnostic; design your transport layer separately
- **State management**: Track signing rounds and participant commitments
- **Timeouts**: Implement timeouts for rounds to handle unresponsive participants
- **Retries**: Handle transient failures with appropriate retry logic
