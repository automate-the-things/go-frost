# Ciphersuite selection

> **Status: NORMATIVE** · Scope: choosing a ciphersuite and resolving one with `pkg/frost/ciphersuite/suites` · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

A ciphersuite fixes the group and the hash function that FROST uses. go-frost has the five suites of [RFC 9591](../reference/rfc9591.txt).

You can choose one in two ways:

| | Import the suite package | Resolve it with `suites` |
|---|---|---|
| Use it when | The suite is fixed when you compile | The suite comes from a flag, a config file or session information |
| Call | `p256_sha256.New()` | `suites.ByName("p256")` |
| Can fail | No | Yes, with an error |
| FIPS selection policy | Not applied | Applied |

Both ways give the same implementation.

## Prerequisites

- All signers, the coordinator and every verifier use the same suite.
- You know who verifies the signatures. That often decides the suite: see [Choose among the five suites](#choose-among-the-five-suites).

## First run

This program takes a suite name as its argument.

```go
package main

import (
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/suites"
)

func main() {
	name := "" // no preference: use the default
	if len(os.Args) > 1 {
		name = os.Args[1]
	}

	suite, err := suites.ByName(name)
	switch {
	case errors.Is(err, ciphersuite.ErrUnknownCiphersuite):
		log.Fatalf("no such ciphersuite: %v", err)
	case errors.Is(err, ciphersuite.ErrNotFIPSSelectable):
		log.Fatalf("refused by the FIPS selection policy: %v", err)
	case err != nil:
		log.Fatal(err)
	}

	fmt.Println("name:", suite.Name())
	fmt.Println("id:  ", suite.ID())
}
```

Expected output of `go run . p256`:

```text
name: FROST(P-256, SHA-256)
id:   FROST-P256-SHA256-v1
```

To fix the suite at compile time, import its package instead. Fragment:

```go
import "github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/p256_sha256"

suite := p256_sha256.New()
```

## Accepted names

`ByName` and `Parse` accept three spellings of each suite. They ignore case and surrounding spaces.

| Short name | Long name | Identifier (RFC 9591 context string) |
|---|---|---|
| `ristretto255` | `ristretto255-sha512` | `FROST-RISTRETTO255-SHA512-v1` |
| `ed25519` | `ed25519-sha512` | `FROST-ED25519-SHA512-v1` |
| `ed448` | `ed448-shake256` | `FROST-ED448-SHAKE256-v1` |
| `p256` | `p256-sha256` | `FROST-P256-SHA256-v1` |
| `secp256k1` | `secp256k1-sha256` | `FROST-secp256k1-SHA256-v1` |

An empty name, or one with only spaces, means "no preference" and gives the default. An unknown name is an error. It never gives another suite.

## Functions

| Function | Result |
|---|---|
| `ByName(name)` | The suite for a name. Same as `Parse`, then `Get` |
| `Parse(name)` | The identifier for a name. Does not apply the FIPS policy |
| `Get(id)` | A new instance of the suite. Applies the FIPS policy |
| `Default()` | The identifier used when there is no preference. `Get(Default())` always succeeds |
| `List()` | All five identifiers in a fixed order, in every FIPS mode. The slice is yours to change |
| `ShortName(id)` | The short name, or `id` itself if it is unknown |
| `FIPSSelectable(id)` | Whether the policy allows the suite under enforcement, whatever the current mode |

`Get` needs the exact identifier. `suites.Get("p256")` returns `ErrUnknownCiphersuite`; use `ByName` for names. The constants are in `pkg/frost/ciphersuite`, for example `ciphersuite.P256SHA256`.

You cannot add a suite to this set. If you have your own `ciphersuite.Ciphersuite`, construct it and pass it on directly.

For the signatures, see the [API reference](../api/reference.md#selecting-a-suite-by-name).

## Common tasks

### Record the suite with the keys

Secret shares belong to the suite that made them and do not convert to another. The default depends on the FIPS mode, so it can differ between two processes. Store the identifier next to the keys and read it back, instead of relying on the default. Fragment:

```go
// When you create the keys:
record.Suite = suite.ID()

// When you load them:
if record.Suite == "" {
	return errors.New("no ciphersuite recorded for this key")
}
suite, err := suites.ByName(record.Suite)
```

The check for an empty value matters: `ByName("")` returns the default, not an error.

If a peer proposes the suite, compare it with the suites your application allows before you use it.

### Show the choices in a help text

Fragment, with `fips140` from `crypto/fips140`:

```go
for _, id := range suites.List() {
	if fips140.Enforced() && !suites.FIPSSelectable(id) {
		continue // Get would refuse it
	}
	fmt.Println(suites.ShortName(id))
}
```

### Get the rejected name from an error

Lookup errors have the type `*ciphersuite.LookupError`. `ID` holds the rejected value and `Err` the reason. Fragment:

```go
var lookupErr *ciphersuite.LookupError
if errors.As(err, &lookupErr) {
	log.Printf("rejected %q: %v", lookupErr.ID, lookupErr.Err)
}
```

## Choose among the five suites

Start with the verifier. If other software must check the signatures, it decides the suite. If go-frost is the only verifier, use ristretto255, which RFC 9591 recommends.

| Suite | Choose it when | Public key | Signature (`R` and `Z`) |
|---|---|---|---|
| ristretto255 | Nothing else decides. The usual default | 32 bytes | 64 bytes |
| Ed25519 | Verifiers expect Ed25519 signatures as in RFC 8032 | 32 bytes | 64 bytes |
| Ed448 | Verifiers expect Ed448 signatures as in RFC 8032, or you want the 224-bit security level | 57 bytes | 114 bytes |
| P-256 | You need the NIST curve, or the FIPS selection policy applies | 33 bytes | 65 bytes |
| secp256k1 | You need the secp256k1 curve | 33 bytes | 65 bytes |

Ed25519, P-256 and secp256k1 have a 128-bit security level.

- **Ed25519 and Ed448** signatures can be checked by a verifier that follows RFC 8032. For Ed448, that verifier must use an empty context string. Give it the bytes of `R` followed by the bytes of `Z`. The [versioned serialization](../versioned-serialization/user.md) format adds a header that such a verifier does not know.
- **P-256 and secp256k1** signatures are Schnorr signatures as RFC 9591 defines them. An ECDSA verifier does not accept them. secp256k1 signatures are not BIP-340 signatures either.
- **ristretto255** signatures are not Ed25519 signatures, although the sizes are the same.

Timing also differs by suite. See [Timing](../architecture/components.md#timing).

## FIPS 140-3 selection policy

**Nothing go-frost produces is FIPS-compliant, and go-frost is not a validated module.** FROST is not a FIPS-approved signature scheme, and choosing P-256 does not change that. The [README](../../README.md#fips-140-3) gives the reasons.

`suites` has a policy that only decides which suite it hands out. It follows the mode in which the Go program runs:

| Runtime | `Default()` | `Get` and `ByName` for P-256 | `Get` and `ByName` for the other four |
|---|---|---|---|
| No FIPS mode | ristretto255 | Resolves | Resolves |
| `GODEBUG=fips140=on` | P-256 | Resolves | Resolves |
| `GODEBUG=fips140=only` | P-256 | Resolves | `ErrNotFIPSSelectable` |

- Under `on`, only the default changes. A suite you name is the suite you get.
- Under `only`, `Parse` still accepts all names. The refusal comes from `Get`.
- The policy does not cover suite packages that you import directly.
- "Resolves" means that you get a suite. It does not mean that key generation or signing is supported in that mode. Whether go-frost should run under `fips140=only` at all is open: see issue [#27](https://github.com/automate-the-things/go-frost/issues/27).

For builds that turn a FIPS mode on by default, see [FIPS-mode builds](../fips-builds/user.md).

## Troubleshooting

Match the errors with `errors.Is`. Both are in `pkg/frost/ciphersuite`.

| Symptom | Cause | What to do |
|---|---|---|
| `ErrUnknownCiphersuite` from `ByName` or `Parse` | The name is not in the table above | Correct the name. `suites.List()` gives the valid identifiers |
| `ErrUnknownCiphersuite` from `Get` | You passed a short or long name | Call `ByName`, or pass a constant |
| `ErrNotFIPSSelectable` | `GODEBUG=fips140=only`, and the suite is not P-256 | Use P-256 for new keys. Existing shares of another suite cannot be converted |
| Two machines use different suites | One uses the default in a FIPS mode, the other without | Name the suite on both |
| An external verifier rejects the signature | It expects another scheme, or it received the go-frost header | See [Choose among the five suites](#choose-among-the-five-suites) |
