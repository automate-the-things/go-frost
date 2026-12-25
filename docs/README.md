# go-frost Documentation

> **Status: REFERENCE** · Last verified: 2026-12-24
> Index of the go-frost documentation. Each page carries its own status.

go-frost is a Go library for FROST threshold signatures ([RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html)). It is an alpha version (see [VERSION](../VERSION)), and no security audit of it is recorded in this repository.

## Start here

1. [Getting started](getting-started/README.md): choose a ciphersuite and an entry point.
2. [Installation and first signature](getting-started/installation.md): a complete program, common patterns and error handling.
3. [Two-round signing](two-round-signing/user.md): the protocol, and signers on separate machines.
4. [Security](security/README.md): what your application must do. Read it before you protect anything of value.

## Features

| Feature | Pages |
|---|---|
| Ciphersuite selection: import a suite, or resolve one by name at run time | [User guide](ciphersuite-selection/user.md) |
| Trusted dealer key generation: create, check, hand out and recover key shares | [User guide](trusted-dealer-keygen/user.md) |
| Service API: generate keys, sign and verify in one process | [User guide](service-api/user.md) |
| Two-round signing | [User guide](two-round-signing/user.md) · [Architecture](two-round-signing/architecture.md) · [Engineering](two-round-signing/engineering.md) |
| Nonce preprocessing: run round one before the message is known | [User guide](nonce-preprocessing/user.md) |
| Identifiable abort: find the signer that sent a bad share | [Engineering](identifiable-abort/engineering.md) |
| Batch verification: check many signatures together | [User guide](batch-verification/user.md) |
| Rerandomized signing: sign under a randomized public key | [User guide](rerandomized-signing/user.md) |
| Pre-hashing: hash a large message in your application before signing | [User guide](pre-hashing/user.md) |
| Keystore: save and load key packages | [User guide](keystore/user.md) |
| Versioned serialization: turn protocol values into bytes and back | [User guide](versioned-serialization/user.md) |
| Participant authentication: establish who sent a message | [User guide](participant-authentication/user.md) |
| Crypto signer: hold the Ed25519 keys that authenticate messages | [User guide](crypto-signer/user.md) |
| Misbehavior tracking: count failures and exclude participants | [User guide](misbehavior-tracking/user.md) |
| Error sanitization and message validation | [User guide](error-sanitization/user.md) |
| Secure memory and constant-time arithmetic | [Engineering](secure-memory/engineering.md) · [Timing tests](secure-memory/testing.md) |
| The `frost` command | [CLI reference](frost-cli/cli.md) |
| FIPS-mode builds of the command and the C library | [User guide](fips-builds/user.md) |

## Across features

| Subject | Page |
|---|---|
| Public Go API | [API reference](api/reference.md) |
| Where to find each sample program | [Examples](examples/README.md) |
| Layers and data flow | [Architecture](architecture/README.md) |
| Packages, errors, build targets and file tree | [Components](architecture/components.md) |
| Duties of the application, threats and a deployment checklist | [Security](security/README.md) |
| Which code implements which part of the RFC | [RFC 9591 compliance](rfc-compliance/README.md) |
| How to run and write tests | [Testing guide](guides/testing.md) |
| The RFC and the FROST paper | [Reference documents](reference/README.md) |
