# FROST Architecture Overview

> **Status: REFERENCE** · Last verified: 2026-12-23
> As-built layering of go-frost. Package paths are relative to the repository root.

go-frost is a library in six layers. [Components](components.md) describes each layer, the errors, the build targets and the file tree. [Two-round signing: architecture](../two-round-signing/architecture.md) covers the protocol's trust model, cost and size limits.

## Layers

From the top down. A layer imports only from the layers below it and from supporting packages.

| Layer | Package | Responsibility |
|---|---|---|
| 6. Service | `pkg/frost/service` | Key generation, signing and verification in one process; signing sessions in memory |
| 5. Signing | `pkg/frost/signing` | The two rounds, aggregation, share checks, batch verification, rerandomized signing |
| 4. Key generation | `pkg/frost/keygen` | Trusted dealer, distributed key generation (`dkg`), share refresh (`refresh`) and share repair (`repairable`) |
| 3. Helpers | `pkg/frost/helpers` | Nonces, polynomials, binding factors, group commitment, challenge |
| 2. Ciphersuite | `pkg/frost/ciphersuite` | A group with its hash functions; choice of a suite by name (`suites`) |
| 1. Group | `pkg/frost/group` | Elements, scalars and their encoding |

`pkg/frost` holds the shared types and errors.

The service layer is optional. An application whose signers run on separate machines calls the signing layer directly.

Supporting packages:

| Package | Purpose |
|---|---|
| `pkg/frost/security` | [Participant authentication](../participant-authentication/user.md), [message validation and error sanitization](../error-sanitization/user.md), [misbehavior tracking](../misbehavior-tracking/user.md) |
| `pkg/frost/keystore`, `pkg/storage` | [Storage of key packages](../keystore/user.md) |
| `pkg/frost/serialization` | Binary encoding of protocol messages |
| `pkg/secmem` | [Protected memory for secret bytes](../secure-memory/engineering.md) |
| `pkg/signer` | Signers for protocol messages |

## Data flow of a signature

```
signer                          coordinator
RoundOne   ── commitments ───▶  sort by identifier
RoundTwo   ◀─ message, list ──
           ── share ─────────▶  AggregateWithVerification
                                Verify ───▶ signature
```

The library computes these messages and does not send them. The application supplies the transport and establishes who sent each message.

## Concurrency

- `SessionManager` and its sessions are guarded by a `sync.RWMutex`.
- For the signing types, see [Two-round signing: engineering](../two-round-signing/engineering.md).
- `security.Ed25519Authenticator` and `security.SetGlobalSanitizer` take no lock. Set them up before other goroutines run.
