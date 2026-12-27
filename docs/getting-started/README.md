# Getting Started

> **Status: REFERENCE** · Last verified: 2026-12-27
> Choose an entry point and a ciphersuite. The contract lives in [API Reference](../api/reference.md).

Install the library and run a complete program with [Installation and first signature](installation.md).

## Choose an entry point

| Your situation | Use |
|---|---|
| Each signer runs on its own machine | `signing.Participant` and `signing.Aggregator`: see [Two-round signing](../two-round-signing/user.md) |
| One process holds every signer's key package, as in a test | `service.FrostService`: see [Your first FROST signature](installation.md#your-first-frost-signature) |
| You sign from a shell | The [`frost` command](../frost-cli/cli.md) |

One process that holds enough shares to sign has no threshold protection.

## Choose a ciphersuite

go-frost implements the five ciphersuites of RFC 9591. Each is a package under `pkg/frost/ciphersuite/` with a `New` function.

| Ciphersuite | RFC 9591 | Package | Name for `suites.ByName` |
|---|---|---|---|
| FROST(Ed25519, SHA-512) | 6.1 | `ed25519_sha512` | `ed25519` |
| FROST(ristretto255, SHA-512) | 6.2 | `ristretto255_sha512` | `ristretto255` |
| FROST(Ed448, SHAKE256) | 6.3 | `ed448_shake256` | `ed448` |
| FROST(P-256, SHA-256) | 6.4 | `p256_sha256` | `p256` |
| FROST(secp256k1, SHA-256) | 6.5 | `secp256k1_sha256` | `secp256k1` |

All of them implement the same `ciphersuite.Ciphersuite` interface, so the rest of your code does not change. The signers, the coordinator and every verifier must use the same one.

To choose by name, for example from a configuration file:

```go
// Fragment. Import: github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/suites.
suite, err := suites.ByName("p256")
if err != nil {
    return err
}
```

An empty name selects the default: ristretto255, or P-256 when the Go FIPS 140-3 module is active. While that module enforces approved-only operation, `ByName` returns only P-256. FROST itself is not a FIPS-approved signature scheme.

Timing behavior differs between ciphersuites. See [Timing](../architecture/components.md#timing).

## Next

- [Examples](../examples/README.md)
- [Security](../security/README.md)
- [All documentation](../README.md)
