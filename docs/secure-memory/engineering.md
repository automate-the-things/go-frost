# Secure memory and side channels

> **Status: NORMATIVE** · Scope: `pkg/secmem` and constant-time arithmetic in go-frost · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This page describes how go-frost protects secret bytes in memory, which arithmetic is constant-time, and what the caller and the host must add. RFC 9591 [Section 7.1](../reference/rfc9591.txt) covers side channels.

## Secure memory: `pkg/secmem`

`secmem.SecretBytes` keeps a byte slice encrypted in memory with [memguard](https://github.com/awnumar/memguard) and decrypts it into locked pages only while it is in use. The keystore (`pkg/frost/keystore`) and `pkg/signer` use it for keys and shares.

### Exported surface

| Symbol | Behavior |
|---|---|
| `Init()` | Installs the interrupt handler. Runs once; later calls do nothing |
| `Purge()` | Destroys all protected memory. Call it at shutdown |
| `NewSecretBytes(data)` | Seals `data` and zeroes the slice. Returns nil for empty input |
| `NewSecret(size, fill)` | Lets `fill` write the secret straight into protected memory, so that it is never on the heap |
| `WithSecret(secret, fn)` | Opens the secret, calls `fn` with its bytes, seals it again |
| `Clone(secret)` | Makes an independent copy |
| `(*SecretBytes).Open()`, `Reseal(buf)` | Manual form of `WithSecret`. Prefer `WithSecret` |
| `(*SecretBytes).Destroy()`, `Size()` | Destroys the secret; returns its length |
| `ZeroBytes(b)` | Overwrites a slice with zeros |

### Errors

| Error | Returned when |
|---|---|
| `ErrNilSecret` | The secret is nil |
| `ErrDestroyed` | The secret was destroyed |
| `ErrEmptySecret` | `NewSecret` gets a size that is not positive, or `fill` reports a length outside the buffer |

An error from `fn` or `fill` is returned unwrapped. memguard panics if it cannot allocate or lock memory.

### Rules for the caller

- **Call `secmem.Init()` in `main`.** Without it, an interrupt ends the process with no clean-up. The library never calls it; the `frost` command does. It handles the interrupt signal only and replaces signal handlers registered earlier with `os/signal`, so call it first. For `SIGTERM`, install your own handler and call `secmem.Purge()`.
- **Call `secmem.Purge()` on normal exit.** Deferred calls do not run on `os.Exit`.
- **Do not keep the slice passed to `fn`, do not write to it, and do not call a method of the same secret inside `fn`.** The slice is read-only and valid only during the call.
- **Destroy what you create.**

### Scalars are not covered

`secmem` stores bytes. It cannot hold a `group.Scalar`, so `KeyPackage.SecretShare` and every scalar computed from it are in ordinary process memory. Keep a share sealed while it is idle and convert it to a scalar only to sign:

```go
package shares

import (
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/secmem"
)

// Seal moves the encoded share into protected memory.
func Seal(share group.Scalar) *secmem.SecretBytes {
	return secmem.NewSecretBytes(share.Bytes())
}

// Use decodes the share, passes it to fn and calls Zeroize on it afterwards.
func Use(suite ciphersuite.Ciphersuite, sealed *secmem.SecretBytes, fn func(group.Scalar) error) error {
	return secmem.WithSecret(sealed, func(b []byte) error {
		share, err := suite.Group().DeserializeScalar(b)
		if err != nil {
			return err
		}
		defer share.Zeroize()
		return fn(share)
	})
}
```

Go gives no guarantee that no other copy of a scalar exists: the runtime can copy stacks, and the arithmetic makes temporary values. Protect the host as described below.

Secret nonces are the caller's responsibility: use each nonce for one signature, keep it private, and discard it afterwards.

## Constant-time arithmetic

RFC 9591 Section 7.1 asks for constant-time `G.ScalarMult`, `G.ScalarBaseMult`, `G.SerializeScalar` and `G.DeserializeScalar`. go-frost delegates scalar multiplication to a library that documents it as constant-time:

| Group package | Scalar multiplication |
|---|---|
| `ristretto255` | `github.com/gtank/ristretto255`, on `filippo.io/edwards25519` |
| `ed25519` | `filippo.io/edwards25519` |
| `ed448` | `github.com/cloudflare/circl/ecc/goldilocks` |
| `p256` | `crypto/elliptic` |
| `secp256k1` | `gitlab.com/yawning/secp256k1-voi` |

`filippo.io/edwards25519` writes the scalar as 64 signed radix-16 digits. It performs the same doublings and additions for every scalar and reads each table entry with a constant-time selection.

These operations are not constant-time. Use them on public values only:

- `Scalar.Compare`, in every group. To test secret scalars for equality, use `Scalar.Equal`.
- `Scalar.Inv` in `p256` and `ed448`. Signing inverts only Lagrange coefficients, which come from public identifiers.
- `Element.Equal` in `p256` and `ed448`.

The range check in `DeserializeScalar` of `ed448` uses `math/big`, which is not constant-time. It runs whenever a secret share is decoded with that group.

### Hash functions

| Ciphersuite | Hash |
|---|---|
| `ristretto255_sha512`, `ed25519_sha512` | SHA-512 |
| `ed448_shake256` | SHAKE256 |
| `p256_sha256`, `secp256k1_sha256` | SHA-256 |

| Function | Input | Secret input |
|---|---|---|
| `H1` | Binding factor | No |
| `H2` | Signature challenge | No |
| `H3` | Nonce derivation: random bytes and the secret share | Yes |
| `H4` | Message | Depends on the message |
| `H5` | Encoded commitment list | No |

The outputs of `H4` and `H5` are part of the input to `H1`.

## Where verification happens

`Coordinator.Sign` does not verify signature shares, and it does not check the signature it returns. The caller must verify the signature before using it. To find a participant that sent an invalid share, aggregate with `signing.Aggregate` or `Aggregator.AggregateWithVerification`. See [Identifiable abort](../identifiable-abort/engineering.md).

## Host hardening

go-frost does not defend against power analysis, electromagnetic analysis or fault injection. Use a certified hardware module if an attacker can reach the machine. The arithmetic also depends on a trusted compiler, kernel and processor.

Remote and local timing attacks are in scope. These steps reduce what another process on the same host can learn:

- **Do not share the host** with untrusted workloads.
- **Allow enough locked memory.** Set `RLIMIT_MEMLOCK` (`LimitMEMLOCK=` in a systemd unit) high enough for the secrets you hold.
- **Turn swap off, or encrypt it.** Scalars in ordinary memory can be swapped out.
- **Turn off simultaneous multithreading and keep the processor mitigations on.** Both are kernel parameters:

| Parameter | Effect |
|---|---|
| `mitigations=auto,nosmt` | Enables the processor mitigations and turns off multithreading where a mitigation needs it |
| `nosmt` | Turns off multithreading always |

The kernel reads its parameters from one line. On a host that boots with GRUB, add them inside the quotes of `GRUB_CMDLINE_LINUX` in `/etc/default/grub` and regenerate the GRUB configuration. On a host with a `cmdline.txt`, append them to the existing line. The parameters must stay on one line:

```bash
sudo sed -i '1 s/$/ mitigations=auto,nosmt/' /boot/cmdline.txt
```

The location of `cmdline.txt` differs between distributions. After a reboot, check the result:

```bash
cat /proc/cmdline
grep . /sys/devices/system/cpu/vulnerabilities/*
cat /sys/devices/system/cpu/smt/active
```

`smt/active` prints 0 when multithreading is off. These settings cost performance; measure your own workload.

## Tests

`pkg/secmem/secmem_test.go` covers sealing, destruction, error propagation and concurrent use. [Timing tests](testing.md) describes the side-channel tests and their limits.

## Related

- [Keystore](../keystore/user.md)
- [Error sanitization](../error-sanitization/user.md)
