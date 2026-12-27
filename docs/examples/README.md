# FROST Examples

> **Status: REFERENCE** · Last verified: 2026-12-27
> Where to find each sample program. The contract lives in [API Reference](../api/reference.md).

## Complete programs

| Task | Program |
|---|---|
| Generate keys, sign and verify in one process | [First signature](../getting-started/installation.md#your-first-frost-signature) |
| Generate keys, sign and handle too few signers with the service | [Service API](../service-api/user.md) |
| Create key shares with a trusted dealer and check one | [Trusted dealer key generation](../trusted-dealer-keygen/user.md) |
| Choose a ciphersuite by name at run time | [Ciphersuite selection](../ciphersuite-selection/user.md) |
| Run both rounds with separate signers and check each share | [Two-round signing](../two-round-signing/user.md) |
| Sign through a coordinator in one process | [Below](#sign-through-a-coordinator) |
| Run round one before the message is known | [Nonce preprocessing](../nonce-preprocessing/user.md) |
| Hash a large message before signing | [Pre-hashing](../pre-hashing/user.md) |
| Find the signer that sent a bad share | [Identifiable abort](../identifiable-abort/engineering.md) |
| Verify many signatures together | [Batch verification](../batch-verification/user.md) |
| Sign under a randomized public key | [Rerandomized signing](../rerandomized-signing/user.md) |
| Store and load key packages | [Keystore](../keystore/user.md) |
| Turn protocol values into bytes and back | [Versioned serialization](../versioned-serialization/user.md) |
| Sign a commitment with an Ed25519 key and check it | [Crypto signer](../crypto-signer/user.md) |
| Sanitize an error | [Error sanitization](../error-sanitization/user.md) |
| Sign on several machines from a shell | [`frost` CLI](../frost-cli/cli.md#example-a-2-of-3-signature) |

For fragments, see [Common patterns](../getting-started/installation.md#common-patterns) and [Error handling](../getting-started/installation.md#error-handling).

## Sign through a coordinator

`signing.Coordinator` runs both rounds over participants in the same process. It has no network transport. Use one coordinator per concurrent signing.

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

	// A 2-of-3 group: 3 participants, 2 of them sign.
	keyPackages, public, err := keygen.TrustedDealerKeygen(
		3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}

	participants := make(map[frost.Identifier]signing.Participant)
	for _, kp := range keyPackages {
		participants[kp.Identifier] = signing.NewParticipant(*kp, suite)
	}

	aggregator := signing.NewAggregator(suite, 2)
	coordinator := signing.NewCoordinatorWithPublicKey(
		suite, participants, aggregator, public.GroupPublicKey)

	msg := []byte("Hello, FROST!")
	signature, err := coordinator.Sign([]frost.Identifier{1, 3}, msg)
	if err != nil {
		log.Fatal(err)
	}

	// Sign does not verify its result.
	if err := aggregator.Verify(msg, signature, public.GroupPublicKey); err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature verified")
}
```

Output:

```text
signature verified
```

## Code in the repository

- `pkg/frost/service/example_test.go`: service layer examples
- `pkg/frost/security/errors_example_test.go`: error sanitization examples
- `pkg/frost/signing/*_test.go`: signing protocol tests
- `test/transport/`: signers as separate HTTP nodes
- `test/testvectors/`: the RFC 9591 test vectors

The [testing guide](../guides/testing.md) says how to run them.
