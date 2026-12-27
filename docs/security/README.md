# Security

> **Status: NORMATIVE** · Scope: applications that use go-frost · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This page lists what an application must do to use go-frost safely, and links to the page that explains each point. go-frost is an alpha version, and no security audit of it is recorded in this repository.

## What you must do

### Every signer

- **Nonces.** Use each nonce for one signature, keep it private, and discard it afterwards. See [Handle nonces](../two-round-signing/user.md#handle-nonces).
- **Message.** Decide whether to sign the message before round two. The library signs the bytes it is given. See [Validate a message before signing](../error-sanitization/user.md#validate-a-message-before-signing).
- **Commitment list.** Before round two, check that the list holds your own identifier with the commitments you sent, and only participants you know. See [Run a signer](../two-round-signing/user.md#run-a-signer).
- **Key share.** Keep it encrypted at rest. The keystore's file backend does not encrypt. See [Keystore](../keystore/user.md).

### The coordinator

- **Senders.** Authenticate every commitment and share before you use it. The signing calls do not. See [Participant authentication](../participant-authentication/user.md).
- **Result.** Verify the signature before you release it. See [Verify the result](../two-round-signing/user.md#verify-the-result).
- **Bad shares.** Aggregate with verification to learn which signer sent an invalid share. See [Identifiable abort](../identifiable-abort/engineering.md).

### Key generation

- **Trusted dealer.** The dealer sees the whole key. Send each share over a confidential, mutually authenticated channel, and keep no copy.
- **Distributed key generation.** With `pkg/frost/keygen/dkg` no single party sees the whole key. Make sure that every participant receives the same round one packages, and send each round two package over a confidential, authenticated channel.

### The process and the host

- **Errors.** Sanitize an error before it leaves the process. The library does not do it for you. See [Error sanitization](../error-sanitization/user.md).
- **Memory.** `pkg/secmem` protects byte slices, not scalars. Your application calls `secmem.Init` and `secmem.Purge`. See [Secure memory](../secure-memory/engineering.md).
- **Timing.** Not every operation is constant-time, and it differs by ciphersuite. See [Timing](../architecture/components.md#timing) and [Host hardening](../secure-memory/engineering.md#host-hardening).

## Optional tools

The package `pkg/frost/security` supplies authenticators, message validators, an error sanitizer and a [reputation tracker](../misbehavior-tracking/user.md). Creating one does not connect it to signing: your application calls it. The one exception is a reputation tracker passed to `signing.NewCoordinatorWithSecurity`, which that coordinator consults.

`security.SecurityConfig` holds settings for your application to apply.

## Threats

| Threat | Who handles it |
|---|---|
| A signer is made to sign an unwanted message | Application: message validation |
| A participant is impersonated | Application: authenticated channel |
| A participant sends an invalid share | Library names the signer when you aggregate with verification; the application decides what follows |
| A participant does not answer | Application: deadlines and another set of signers |
| Remote or local timing attack | Library in part, with the limits linked above; host hardening |
| Theft of stored shares | Application: encryption, access control, protected backups |
| Power analysis, electromagnetic analysis, fault injection | Not addressed |
| Flooding with requests | Application: rate limits |

FROST does not hide who signed from the coordinator.

## Checklist before deployment

- [ ] Each participant holds only its own share
- [ ] Shares and their backups are encrypted
- [ ] Commitments and shares travel over an authenticated channel that rejects replays
- [ ] Every signer validates the message and its own entry in the commitment list
- [ ] Each nonce is used for one signature, kept private and discarded afterwards
- [ ] The coordinator verifies the signature before releasing it
- [ ] Errors are sanitized before they leave the process
- [ ] Every round has a deadline
- [ ] A lost share can be replaced or tolerated without falling below the threshold

## Related

- [RFC 9591 compliance](../rfc-compliance/README.md): what the RFC leaves to the application
- [Timing tests](../secure-memory/testing.md)
