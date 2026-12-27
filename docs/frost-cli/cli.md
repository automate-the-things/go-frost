# frost CLI

> **Status: NORMATIVE** · Scope: the `frost` command (`cmd/frost`) · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`frost` generates FROST key shares with a trusted dealer, signs with them and
verifies the result. Every verb reads and writes local files. None of them opens
a network connection: moving files between participants is the operator's job.

`make build` in the repository root writes the binary to `./frost`. The examples
assume it is on your `PATH`.

| Verb | Run by | Purpose |
|---|---|---|
| [`keygen`](#keygen) | dealer | Generate the key shares |
| [`sign`](#sign) | one machine holding the shares | Sign with several shares in one step, for local testing |
| [`commit`](#commit) | each signer | Round 1: create nonces and a commitment |
| [`collect-commitments`](#collect-commitments) | coordinator | Combine the commitment files |
| [`sign-share`](#sign-share) | each signer | Round 2: create a signature share |
| [`collect-shares`](#collect-shares) | coordinator | Combine the signature share files |
| [`aggregate`](#aggregate) | coordinator | Combine the shares into the signature |
| [`verify`](#verify) | anyone | Check a signature file |
| [`version`](#version) | anyone | Print the version |
| [`help`](#help) | anyone | List the verbs |

## Common behavior

### Arguments

The form is `frost <verb> [flags]`. Flags are written `--flag value` or
`--flag=value`. No verb takes positional arguments, and flag parsing stops at the
first one, so quote any value that contains spaces. `frost <verb> --help` prints
the verb's flags.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, or `--help` |
| 1 | No verb, an unknown verb, a missing required flag, an `--id` or `--signers` value that is not valid, or a failed operation, including a signature that does not verify |
| 2 | An unknown flag, or a value that does not parse as the flag's type |

Results go to standard output as text and errors to standard error. Usage text goes to standard output, except the list of flags, which goes to standard error.

### Output files

Every output file is JSON, created with mode `0600`. The mode applies only when
the file is created: a file that already exists keeps the mode it has, so write to
new paths. The nonces and commitment files are always new files: `commit` refuses
a path that already exists.

| File | Written by | Secret |
|---|---|---|
| Keys file | `keygen` | Yes: every participant's secret share |
| Nonces file | `commit` | Yes: one participant's signing nonces |
| Commitment file, combined commitments | `commit`, `collect-commitments` | No |
| Signature share file, combined shares | `sign-share`, `collect-shares` | Send only to the coordinator |
| Signature file | `sign`, `aggregate` | No |

### `--ciphersuite`

`keygen`, `sign`, `commit`, `sign-share`, `aggregate` and `verify` take
`--ciphersuite`. The files do not record the ciphersuite, so pass the same value
to every verb that handles the same key.

| Short name | Long name | Identifier |
|---|---|---|
| `ristretto255` | `ristretto255-sha512` | `FROST-RISTRETTO255-SHA512-v1` |
| `ed25519` | `ed25519-sha512` | `FROST-ED25519-SHA512-v1` |
| `ed448` | `ed448-shake256` | `FROST-ED448-SHAKE256-v1` |
| `p256` | `p256-sha256` | `FROST-P256-SHA256-v1` |
| `secp256k1` | `secp256k1-sha256` | `FROST-secp256k1-SHA256-v1` |

All three spellings are accepted, in any case. The default is `ristretto255`, or
`p256` when Go's FIPS 140-3 mode is on (`GODEBUG=fips140=on` or
`GODEBUG=fips140=only`). Under `fips140=only` every other ciphersuite is refused.
FROST is not a FIPS-approved signature scheme, whichever ciphersuite is used.

## keygen

Generates a group key and splits it into one key package per participant.
Participants are numbered from 1 to `--max`.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--min` | unsigned integer | `2` | No | Signers needed for a signature; at least 2 and at most `--max` |
| `--max` | unsigned integer | `3` | No | Total participants; at most 65535 |
| `--output` | string | `frost-keys.json` | No | Keys file to write |
| `--ciphersuite` | string | see [above](#--ciphersuite) | No | Ciphersuite |

```bash
frost keygen --min 2 --max 3 --output keys.json
```

**The keys file holds every participant's secret share.** Whoever reads it can
sign alone as the whole group. Never give it to a participant or to the
coordinator. Run `keygen` on a machine you trust with the whole key, and into a
path that does not hold another key: an existing file is overwritten.

| Field | Content |
|---|---|
| `min_signers`, `max_signers` | The threshold and the number of participants |
| `group_public_key` | The group public key, in hex |
| `key_packages` | One entry per participant: `identifier`, `secret_share` and `public_key` (the group public key again) |

### Split the keys file

`commit` and `sign-share` use only the key package that matches `--id`, so a file
with that one package is enough. `aggregate` uses only `min_signers` and
`group_public_key`, so the coordinator's file needs no key package at all. With
[jq](https://jqlang.org/), the dealer makes one file for each:

```bash
umask 077
for id in 1 2 3; do
  jq --argjson id "$id" '.key_packages |= map(select(.identifier == $id))' \
    keys.json > "participant-$id.json"
done
jq 'del(.key_packages)' keys.json > group.json
```

Send each `participant-<id>.json` to that participant only, over a confidential
and authenticated channel, and `group.json` to the coordinator. Then delete
`keys.json` and the dealer's copies of the participant files, or keep them where
you would keep the whole private key.

## sign

Runs both rounds and the aggregation in one process. It reads the secret shares of
every signer, so it is for local testing. To keep the shares apart, use `commit`,
`sign-share` and `aggregate`.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--keys` | string | `frost-keys.json` | No | Keys file with every signer's key package |
| `--message` | string | none | Yes | Message to sign |
| `--signers` | string | `1,2` | No | Comma-separated participant identifiers, all different, in any order |
| `--output` | string | `frost-signature.json` | No | Signature file to write |
| `--ciphersuite` | string | see [above](#--ciphersuite) | No | Ciphersuite |

`sign` uses every signer in the list. List at least as many as the `--min` the
keys were generated with.

```bash
frost sign --keys keys.json --message "Hello FROST" --signers 1,3 --output sig.json
```

The output is a [signature file](#signature-file).

## commit

Round 1. Creates one participant's nonces and the commitment to them.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--keys` | string | `frost-keys.json` | No | File with this participant's key package |
| `--id` | unsigned integer | none | Yes | Participant identifier, 1 to 65535 |
| `--output` | string | `commitment-<id>.json` | No | Commitment file to create; the path must not exist, unless it is a pipe or a device such as `/dev/stdout` |
| `--nonces` | string | `nonces-<id>.json` | No | Nonces file to create; the path must not exist |
| `--ciphersuite` | string | see [above](#--ciphersuite) | No | Ciphersuite |

```bash
frost commit --keys participant-1.json --id 1
```

Send the commitment file to the coordinator. It holds `identifier`,
`hiding_commitment` and `binding_commitment`.

`commit` creates both files and never replaces, changes or deletes one that exists.
If either path exists, even as a symbolic link, it exits 1 and creates nothing.
`--output` and `--nonces` must be different files, however the two paths are
written. Before you run `commit` for another signature in the same directory, delete
both files of the earlier one once it is finished or abandoned, or choose other
paths.

`--output` may also name a pipe, a terminal or a device such as `/dev/stdout`. When
the shell redirects standard output to a file, `/dev/stdout` is an existing file and
is refused.

`commit` works in this order:

1. It checks both paths, reads the keys file and creates the nonces in memory.
2. It creates both files empty, the commitment file first. A pipe or a device is
   opened here, so `commit` waits here for a reader of a named pipe.
3. It writes the nonces file and waits until the system has stored it.
4. It writes the commitment.

If `commit` exits 1, do not share a commitment from that run, and run `commit`
again. It removes the files it created, and the error names a file that it could not
remove. A file that something else put at one of the paths during the run stays, and
the error names it too. A run that is killed can leave either file, or both: delete
them before the next run.

**The nonces file is secret.** The participant must:

- keep it private, and never send it to the coordinator or another participant;
- use it for one signature only;
- delete it afterwards. If the signing session is abandoned or `sign-share` fails,
  delete it and the commitment file, and run `commit` again for the next attempt.

## collect-commitments

Combines commitment files into the JSON array that `sign-share` and `aggregate`
read.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--output` | string | `commitments.json` | No | Combined file to write |
| `--pattern` | string | `commitment-*.json` | No | File name pattern of the commitment files |

```bash
frost collect-commitments --pattern "commitment-*.json" --output commitments.json
```

- Quote the pattern, so that the shell does not expand it.
- Use an empty directory for each signature. Every matching file is included, so a
  commitment left from an earlier session would be too.
- Collect commitments from at least `min_signers` participants.
- The array must be in ascending identifier order, and files are read in file name
  order. When any identifier has more than one digit, pad the names to equal
  length, for example `commitment-02.json` and `commitment-10.json`.

Send the combined file to every signer.

## sign-share

Round 2. Creates one participant's signature share.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--keys` | string | `frost-keys.json` | No | File with this participant's key package |
| `--id` | unsigned integer | none | Yes | Participant identifier, 1 to 65535 |
| `--nonces` | string | `nonces-<id>.json` | No | This participant's nonces file from `commit` |
| `--commitments` | string | `commitments.json` | No | Combined commitments from the coordinator |
| `--message` | string | none | Yes | Message to sign |
| `--output` | string | `share-<id>.json` | No | Signature share file to write |
| `--ciphersuite` | string | see [above](#--ciphersuite) | No | Ciphersuite |

Before running it, check that the message is one you agree to sign and that your
entry in the combined commitments is the commitment you sent.

```bash
frost sign-share --keys participant-1.json --id 1 \
  --commitments commitments.json --message "Hello FROST"
```

Send the share file, which holds `identifier` and `share`, to the coordinator.
Then delete the nonces file and your commitment file.

## collect-shares

Combines signature share files into the JSON array that `aggregate` reads.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--output` | string | `shares.json` | No | Combined file to write |
| `--pattern` | string | `share-*.json` | No | File name pattern of the signature share files |

```bash
frost collect-shares --pattern "share-*.json" --output shares.json
```

Quote the pattern and use an empty directory for each signature, as for
`collect-commitments`. The files must be exactly one share from every participant
in the combined commitments.

## aggregate

Combines the signature shares into the final signature. It uses no secret share.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--keys` | string | `frost-keys.json` | No | File with `min_signers` and `group_public_key` |
| `--commitments` | string | `commitments.json` | No | The combined commitments the signers used |
| `--shares` | string | `shares.json` | No | Combined signature shares |
| `--message` | string | none | Yes | The message the signers signed |
| `--output` | string | `frost-signature.json` | No | Signature file to write |
| `--ciphersuite` | string | see [above](#--ciphersuite) | No | Ciphersuite |

```bash
frost aggregate --keys group.json --commitments commitments.json \
  --shares shares.json --message "Hello FROST" --output sig.json
```

Exit code 0 means that the signature file was written, not that the signature is
valid. Run [`verify`](#verify) on it before you use it.

### Signature file

`sign` and `aggregate` write the same format.

| Field | Content |
|---|---|
| `message` | The message, as text. Pass valid UTF-8, because JSON cannot hold other bytes. |
| `signature` | The signature, in hex: the group commitment `R` followed by the scalar `z` |
| `public_key` | The group public key, in hex |

## verify

Checks the signature in a signature file.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--signature` | string | `frost-signature.json` | No | Signature file to check |
| `--ciphersuite` | string | see [above](#--ciphersuite) | No | Ciphersuite |

```bash
frost verify --signature sig.json
```

It exits 0 when the signature is valid and 1 when it is not.

The message and the public key come from the signature file; there is no flag for
either. Success shows that the three values in the file belong together. It does
not show that the key is your group's key or that the message is the one you
expected: anyone can make a file with a key of their own that verifies. Compare
both fields with values you already trust, such as the `group_public_key` you
received from the dealer:

```bash
frost verify --signature sig.json &&
  jq -e --arg key "$(jq -r .group_public_key group.json)" --arg msg "Hello FROST" \
    '.public_key == $key and .message == $msg' sig.json
```

## version

Prints the version and nothing else. `--version` and `-v` do the same. It has no
flags.

```bash
frost version
```

`make build` and `make build-release` set the version from the `VERSION` file. A
binary built without those linker flags, for example with
`go build ./cmd/frost`, prints `dev`.

## help

Prints the list of verbs. `--help` and `-h` do the same. It has no flags.

```bash
frost help
```

## Example: a 2-of-3 signature

Participants 1 and 3 sign. Each block runs in that party's own directory, and the
operator moves the files between them. The dealer has already run
[`keygen`](#keygen) and [split the keys file](#split-the-keys-file).

```bash
# Participant 1: send commitment-1.json to the coordinator
frost commit --keys participant-1.json --id 1

# Participant 3: send commitment-3.json to the coordinator
frost commit --keys participant-3.json --id 3

# Coordinator: send commitments.json to participants 1 and 3
frost collect-commitments

# Participant 1: send share-1.json to the coordinator, then delete the round 1 files
frost sign-share --keys participant-1.json --id 1 --message "Hello FROST"
rm nonces-1.json commitment-1.json

# Participant 3: send share-3.json to the coordinator, then delete the round 1 files
frost sign-share --keys participant-3.json --id 3 --message "Hello FROST"
rm nonces-3.json commitment-3.json

# Coordinator: create and check the signature, then delete the collected files
frost collect-shares
frost aggregate --keys group.json --message "Hello FROST" --output sig.json
frost verify --signature sig.json
rm commitment-*.json share-*.json
```

Use an authenticated channel for the commitments and the shares, so that nobody
can replace them on the way.
