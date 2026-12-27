# Two-Round Signing Architecture

> **Status: NORMATIVE** · Scope: shape, cost and size limits of go-frost signing · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This page explains how signing is divided between signers and coordinator, what
each step costs, and how large a group can sensibly be. To run the protocol, see
the [user page](user.md).

## The Problem

A key held in one place can be stolen from one place. Several parties must be
able to sign together so that fewer than a threshold of them can neither sign nor
learn the key, and so that the result is an ordinary Schnorr signature. They talk
over a network, so round trips must be few, and whoever relays the messages must
not need any secret.

## The Shape

go-frost implements the two-round protocol of
[RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html). A coordinator relays
public values. Each signer checks its input and computes its share alone.

```
        round one                    round two
signer ───────────▶ coordinator ───────────────▶ signer ─────▶ coordinator ───▶ signature
        commitments              message and the          share
                                 whole commitment list
```

| Component | Responsibility |
|-----------|----------------|
| `signing.Participant` | One signer: `RoundOne`, `RoundTwo` |
| `signing.Aggregator` | Combines shares, optionally checks each one, verifies signatures |
| `signing.Coordinator` | Runs both rounds over participants in the same process |
| `service.FrostService` | Dealer key generation and signing in one call, in one process |
| Your application | Network, authentication, choice of signers, timeouts, retries, message approval |

`Participant` and `Aggregator` are the pieces to build a distributed deployment
from.

## Trust Boundaries

- **Secret shares and nonces stay with the signer.** Only commitments and
  signature shares leave it.
- **The signer does not trust the coordinator's arithmetic.** `RoundTwo` takes
  the message and the commitment list, and computes the binding factors, the
  group commitment and the challenge itself.
- **The coordinator holds no secrets**, but it can stop a session, and it learns
  the message and who signs.
- **The network is the application's.** Channels must be authenticated and
  reliable. See [participant authentication](../participant-authentication/user.md).

## Alternatives Not Taken

| Alternative | Why not |
|-------------|---------|
| Coordinator sends `R` and the binding factors | Saves each signer work, but the signer could no longer tell what it signs |
| All signers broadcast to each other | Works without a coordinator (RFC 9591 §7.5), but every signer must reach every other, and more messages are sent |
| Retry built into the protocol | FROST is not robust. Wrappers such as ROAST add this (RFC 9591 §7); go-frost leaves retries to the application |

## Computational Cost

`k` is the number of signers in the session, with `t ≤ k ≤ n`. Signing cost
depends on `k`, not on the group size `n`. Figures describe the code, not
measurements.

| Operation | Who | Group scalar multiplications | Other work |
|-----------|-----|------------------------------|------------|
| `RoundOne` | Each signer | 2 | Constant |
| `RoundTwo` | Each signer | `k` | `k` + 3 hashes, one Lagrange coefficient |
| `Aggregate` | Coordinator | `k` | `k` + 2 hashes, `k` scalar additions |
| `AggregateWithVerification` | Coordinator | `5k` | `k` + 3 hashes, `k` Lagrange coefficients |
| `Verify` | Anyone | 2 | One hash |

How the parts add up:

- **Binding factors:** one hash of the message, one of the encoded commitment
  list, and one per list entry. The message and the list are each hashed once,
  so this is linear in both.
- **Group commitment:** one group scalar multiplication per list entry.
- **One Lagrange coefficient:** a number of scalar multiplications linear in `k`
  and one inversion, plus a check for duplicates that compares every pair of
  identifiers: `O(k²)` comparisons.
- **Signature share:** the constant-size formula comes last. The steps before it
  make `RoundTwo` grow with `k`; it is not constant.
- **Checking shares:** four group scalar multiplications and one Lagrange
  coefficient per share. Over all shares that is `O(k)` group operations,
  `O(k²)` scalar multiplications and `O(k³)` scalar comparisons.

Group scalar multiplications dominate in small sessions. The quadratic and cubic
terms are made of cheap operations, but grow faster than the rest: measure before
you run hundreds of signers.

go-frost publishes no timings. `make bench` runs the benchmarks on your hardware.

## Communication Cost

Sizes are for ristretto255, where an element and a scalar are 32 bytes each.
Other ciphersuites differ: a compressed P-256 element is 33 bytes. Identifiers,
framing and authentication are not included.

| Message | Per signer | All `k` signers |
|---------|------------|-----------------|
| Round one, signer to coordinator: two commitments | 64 | `64k` |
| Round two, coordinator to signer: commitment list | `64k` | `64k²` |
| Round two, coordinator to signer: message `m` | size of `m` | `k` × size of `m` |
| Round two, signer to coordinator: share | 32 | `32k` |

The list that goes to every signer makes total traffic quadratic in `k`. The
signature is always 64 bytes.

Totals in bytes, without the message:

| Signers `k` | Commitments in | Lists out | Shares in | Total |
|-------------|----------------|-----------|-----------|-------|
| 3 | 192 | 576 | 96 | 864 |
| 10 | 640 | 6,400 | 320 | 7,360 |
| 50 | 3,200 | 160,000 | 1,600 | 164,800 |
| 100 | 6,400 | 640,000 | 3,200 | 649,600 |
| 500 | 32,000 | 16,000,000 | 16,000 | 16,048,000 |
| 1,000 | 64,000 | 64,000,000 | 32,000 | 64,096,000 |

## Memory

Lower bounds on the ristretto255 values one session needs, not measurements of
the Go heap. The message is not included.

| Coordinator holds | Bytes |
|-------------------|-------|
| Identifiers (`frost.Identifier`, a `uint32`) | `4k` |
| Commitments | `64k` |
| Signature shares | `32k` |
| Binding factors, while aggregating | `32k` |
| Public key shares, when it checks shares | `32k` |
| **Total** | **`164k`** |

That is 1,640 bytes for 10 signers and 164,000 bytes for 1,000.

A signer holds two nonces and its own commitments (128 bytes) between the
rounds. In round two it also holds the commitment list (`64k`), the binding
factors (`32k`) and its share (32).

## Choosing a Group Size

These are design recommendations, not measured limits.

| Signers in a session | Guidance |
|----------------------|----------|
| Up to 20 | The usual case. Network latency dominates |
| 20 to 100 | Workable. Plan for signers that are slow or offline |
| 100 to 500 | Load test first. Lists reach megabytes per signature |
| More than 500 | Not recommended |

- **Size the session, not only the group.** Cost follows the number of signers
  chosen. Choosing exactly `t` is cheapest; a few more do not add tolerance,
  because every chosen signer must answer.
- **Each extra signer is another way to stall.** A session fails when one chosen
  signer does. Set timeouts and be ready to start again with other signers.
- **Many stakeholders, few signers.** If thousands of parties need a say, let a
  small group hold the shares and collect approvals outside FROST.

### Limit the Session Size

`security.SecurityConfig.MaxSignersPerSession` records a limit for your
application. `DefaultProductionConfig` and `DefaultDevelopmentConfig` set it to
1000, `InsecureConfig` to 0 (no limit), and `Validate` rejects values above
10000.

The signing code does not read this field. Your application must compare the
number of signers with it before it starts a session, and should set a value close
to its real group size.

## What It Does Not Do

- **Guarantee completion.** One failing signer stops the session. The caller
  retries with others.
- **Move messages.** There is no transport, discovery or session scheduling
  between machines.
- **Decide what to sign.** Each signer's application approves the message.
- **Hide participants.** The coordinator sees who signs.

## See Also

- [Two-round signing user page](user.md)
- [Engineering page](engineering.md)
- [Identifiable abort](../identifiable-abort/engineering.md)
