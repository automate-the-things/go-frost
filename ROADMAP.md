# go-frost roadmap

> **Status: REFERENCE** · Last verified: 2026-12-23
> Order and state of the work. The contract lives in the [specification](docs/SPEC.md).

## Mission

Provide FROST threshold Schnorr signatures per RFC 9591 as a standalone Go library.
It supplies the threshold signing primitive to the applications above it.

## Milestones

- [Dev complete](../../milestone/1) — release — no projected date set.

## Complete

- **rfc9591-ciphersuites** — all five RFC 9591 ciphersuites with their test vectors — [v0.1.1-alpha](../../releases/tag/v0.1.1-alpha) — done
- **ciphersuite-selection** — suites resolve by identifier or name, never silently — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **fips-selection-policy** — P-256 is the only selectable suite under FIPS enforcement — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **trusted-dealer-keygen** — dealer key generation with verifiable shares — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **distributed-keygen** — dealerless key generation that names a cheating sender — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **key-refresh** — new shares under the same key, participants and threshold — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **share-repair** — helpers restore a lost share — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **two-round-signing** — participant, coordinator and aggregator roles — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **identifiable-abort** — aggregation that names invalid signature shares — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **nonce-preprocessing** — nonce batches generated ahead of signing — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **rerandomized-signing** — unlinkable signatures under a randomized key — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **batch-verification** — many signatures verified together — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **pre-hashing** — guidance for hashing large messages before signing — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **service-api** — one service per ciphersuite with session tracking — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **versioned-serialization** — typed, versioned encoding of protocol data — [v0.1.4-alpha](../../releases/tag/v0.1.4-alpha) — done
- **keystore** — key packages in memory, on file or in a caller's backend — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **crypto-signer** — software keys and any `crypto.Signer` in one interface — [v0.1.2-alpha](../../releases/tag/v0.1.2-alpha) — done
- **nonce-reuse-prevention** — commitment trackers for the application to call — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **participant-authentication** — signed commitments and signature shares — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **misbehavior-tracking** — reputation tracker with exclusion thresholds — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **error-sanitization** — errors stripped of signing-oracle detail — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **secure-memory** — secrets in locked, guarded memory — [v0.1.6-alpha](../../releases/tag/v0.1.6-alpha) — done
- **frost-cli** — file-based distributed signing from the command line — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **c-library** — shared and static C library — [v0.1.3-alpha](../../releases/tag/v0.1.3-alpha) — done
- **fips-builds** — CLI and libraries built with `GOFIPS140=latest` — [v0.1.3-alpha](../../releases/tag/v0.1.3-alpha) — done
- **distributed-transport-tests** — signing exercised between nodes over HTTP — [v0.1.0-alpha](../../releases/tag/v0.1.0-alpha) — done
- **release-alpha** — signed alpha tags cut from an explicit version — [e909e47](../../commit/e909e47), not yet in a release — done

## Now

- **docs-match-main** — the documentation describes what main does — [#90](../../issues/90) — in progress

## Next

None.

## Later

- **sbom** — signed SBOM per released artifact and a licence check on every pull request — [#88](../../issues/88) — open
- **dkg** — distributed key generation round functions with identifiable abort — [#84](../../issues/84) — open
- **resharing** — a group key moves to a new participant set and threshold — [#85](../../issues/85) — open

## Future

- **fips140-only-operation** — compliance position for P-256 scalar arithmetic outside the module boundary — [#27](../../issues/27) — blocked: owner decision

## Dependencies

- Upstream, pinned: Go 1.27.2, `filippo.io/edwards25519` v1.2.0, `filippo.io/bigmod` v0.1.0, `github.com/cloudflare/circl` v1.6.3, `github.com/gtank/ristretto255` v0.2.0, `github.com/awnumar/memguard` v0.23.0, `golang.org/x/crypto` v0.55.0.
- Upstream, pinned to a commit: `gitlab.com/yawning/secp256k1-voi`.
- Within go-frost: `resharing` waits on `dkg`.
