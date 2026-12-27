# Keystore

> **Status: NORMATIVE** · Scope: `pkg/frost/keystore` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The keystore saves FROST key packages and group public keys, and loads them
again for signing. It writes through a storage backend: files, memory, or one you
supply. go-frost does not depend on go-xkms.

**The file backend does not encrypt.** A key package file holds the secret share
in readable form, protected only by its file permissions. Put the directory on an
encrypted volume, and encrypt every backup of it.

## Prerequisites

- A ciphersuite. The keystore must use the same group as the keys.
- For files: a directory only the signing process can access.
- One keystore per participant in production. Shares kept together lose the
  protection of splitting the key.

## First Run

This program creates a 2-of-3 group with a trusted dealer, stores it, and loads
one key package. It keeps all three shares in one directory only to stay short.
Run it as a user that can create `/var/lib/frost/keys`, or change the path to a
directory you can write.

```go
package main

import (
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/keystore"
)

func main() {
	suite := ristretto255_sha512.New()

	storage, err := keystore.NewFileStorage("/var/lib/frost/keys")
	if err != nil {
		log.Fatal(err)
	}

	ks, err := keystore.NewKeychainStore(&keystore.Config{
		Group:   suite.Group(),
		Storage: storage,
		Tags:    map[string]string{"environment": "production"},
	})
	if err != nil {
		log.Fatal(err)
	}

	// nil: the dealer picks a random group secret.
	keyPackages, groupPublicKey, err := keygen.NewDealer(suite).GenerateShares(
		nil, 2, 3, []frost.Identifier{1, 2, 3})
	if err != nil {
		log.Fatal(err)
	}

	const groupID = "signing-group-1"
	for i := range keyPackages {
		kp := &keyPackages[i]
		keyID := fmt.Sprintf("participant-%d", kp.Identifier)
		if err := ks.StoreKeyPackage(keyID, groupID, kp, 2, 3); err != nil {
			log.Fatal(err)
		}
	}
	if err := ks.StoreGroupPublicKey(groupID, groupPublicKey, 2, 3); err != nil {
		log.Fatal(err)
	}

	_, meta, err := ks.GetKeyPackage("participant-1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d of %d\n", meta.KeyID, meta.MinSigners, meta.MaxSigners)

	if err := ks.Close(); err != nil {
		log.Fatal(err)
	}
}
```

A second run fails with `ErrAlreadyExists`: the keystore never replaces a stored
key package or group public key.

The file backend creates this layout:

```
/var/lib/frost/keys/
└── frost/
    ├── keypackages/
    │   ├── participant-1.json
    │   ├── participant-2.json
    │   └── participant-3.json
    └── groups/
        └── signing-group-1.json
```

## Common Tasks

All Go blocks in this section are fragments. `ks` is a `keystore.KeyStore`.

### Load a Key Package for Signing

`GetKeyPackage` returns the threshold and the group size in the metadata, not in
the key package. Copy both over before you sign; `RoundTwo` uses `MinSigners` to
check the size of the commitment list:

```go
func loadForSigning(ks keystore.KeyStore, keyID string) (*frost.KeyPackage, error) {
	kp, meta, err := ks.GetKeyPackage(keyID)
	if err != nil {
		return nil, err
	}
	kp.MinSigners = meta.MinSigners
	kp.MaxSigners = meta.MaxSigners
	return kp, nil
}
```

The returned package holds the secret share. Keep it only as long as you need it,
and call `kp.Zeroize()` when you are done. To sign with it, see
[two-round signing](../two-round-signing/user.md).

### List Keys and Groups

```go
keys, err := ks.ListKeyPackages("signing-group-1") // "" lists every group
if err != nil {
	return err
}
for _, meta := range keys {
	fmt.Println(meta.KeyID, meta.GroupID, meta.MinSigners, meta.MaxSigners,
		time.Unix(meta.CreatedAt, 0), meta.Tags)
}

groups, err := ks.ListGroups()
if err != nil {
	return err
}
for _, g := range groups {
	fmt.Println(g.GroupID, g.MinSigners, g.MaxSigners, time.Unix(g.CreatedAt, 0))
}
```

Both lists skip entries that cannot be read or decoded, without an error. To
check one key, call `GetKeyPackage`.

### Change Tags

`UpdateMetadata` replaces the whole metadata record, including the IDs and the
threshold. Load it, change it, and write it back:

```go
kp, meta, err := ks.GetKeyPackage("participant-1")
if err != nil {
	return err
}
kp.Zeroize() // only the metadata is needed

if meta.Tags == nil {
	meta.Tags = map[string]string{}
}
meta.Tags["status"] = "retired"
return ks.UpdateMetadata("participant-1", meta)
```

This does not change the key. It sets `UpdatedAt` for you.

### Delete a Key

```go
if err := ks.DeleteKeyPackage("participant-1"); err != nil {
	return err
}
return ks.DeleteGroupPublicKey("signing-group-1")
```

The file backend removes the file. It does not overwrite the disk blocks, and
backups keep their copies.

### Choose a Backend

| Backend | Use | Notes |
|---------|-----|-------|
| `keystore.NewFileStorage(path)` | Production on one host | One file per entry, replaced by rename. Ignores the `Metadata` and `TTL` options |
| `keystore.NewMemoryStorage()` | Tests, short-lived processes | Everything is lost on exit. Supports `TTL` |
| Your own | Database, cloud, hardware | Implement `keystore.StorageBackend` |

`pkg/storage` has its own `Backend` interface. It has no `PutSecret` or
`GetSecret`, so it is not a `keystore.StorageBackend` and cannot be used as
`Config.Storage`.

### Write Your Own Backend

Implement every method of `keystore.StorageBackend`: `Put`, `Get`, `Delete`,
`Exists`, `List`, `Close`, `PutSecret` and `GetSecret`. Rules:

- Be safe for concurrent use. The keystore has no lock of its own.
- Return the value `keystore.ErrNotFound` itself for a missing key, not a wrapped
  error. The keystore compares it directly.
- `PutSecret` receives the key package in protected memory. Do not keep it as a
  plain `[]byte`. To keep it in memory, copy it with `secmem.Clone`; to read it,
  use `secmem.WithSecret`.
- `GetSecret` returns a `*secmem.SecretBytes` that the caller owns and destroys.
- If secret and plain values live in separate stores, move a key between them
  atomically.
- Encrypt before writing to a medium others can read. The payload contains the
  share.

## Reference

### KeyStore

| Method | Does | Notable errors |
|--------|------|----------------|
| `StoreKeyPackage(keyID, groupID, kp, minSigners, maxSigners)` | Saves a new key package | `ErrAlreadyExists`, `ErrInvalidKeyID`, `ErrInvalidGroupID`, `ErrInvalidKeyPackage` |
| `GetKeyPackage(keyID)` | Returns the package and its `KeyMetadata` | `ErrNotFound`, `ErrMissingSecretShare` |
| `DeleteKeyPackage(keyID)` | Removes a key package | `ErrNotFound` |
| `ListKeyPackages(groupID)` | Returns metadata; an empty `groupID` means all | |
| `KeyPackageExists(keyID)` | Reports whether it exists | `ErrInvalidKeyID` |
| `UpdateMetadata(keyID, metadata)` | Replaces the metadata | `ErrNotFound`, `ErrInvalidMetadata` |
| `StoreGroupPublicKey(groupID, publicKey, minSigners, maxSigners)` | Saves a new group public key | `ErrAlreadyExists`, `ErrInvalidGroupID` |
| `GetGroupPublicKey(groupID)` | Returns the group public key | `ErrNotFound` |
| `DeleteGroupPublicKey(groupID)` | Removes a group public key | `ErrNotFound` |
| `ListGroups()` | Returns every `GroupPublicKeyEntry` | |
| `GroupExists(groupID)` | Reports whether it exists | `ErrInvalidGroupID` |
| `Close()` | Closes the backend | |

### Metadata

`KeyMetadata` holds `KeyID`, `GroupID`, `MinSigners`, `MaxSigners`, `CreatedAt`,
`UpdatedAt` (Unix seconds) and `Tags`. The tags in `Config.Tags` are added to
each key package when it is stored.

`GroupPublicKeyEntry` holds `GroupID`, `PublicKey` (encoded), `MinSigners`,
`MaxSigners` and `CreatedAt`.

### StoredKeyPackage

`StoredKeyPackage` is the stored form of a key package. You need it only to
handle that form yourself. Its secret share is a `*secmem.SecretBytes`.

It cannot be used with `encoding/json`: `MarshalJSON` and `UnmarshalJSON` return
`ErrPlaintextSerialization`. Use `Seal` and `OpenStoredKeyPackage` instead. Fragment (`stored` is a `*keystore.StoredKeyPackage`):

```go
payload, err := stored.Seal() // *secmem.SecretBytes
if err != nil {
	return err
}
defer payload.Destroy()

restored, err := keystore.OpenStoredKeyPackage(payload)
if err != nil {
	return err
}
defer restored.Zeroize()
```

The sealed payload is a JSON document with the share in base64: treat it as a
secret. `OpenStoredKeyPackage` returns:

- `ErrMissingSecretShare` when the share is absent, `null` or empty.
- `ErrUnmarshalJSON` when the document is malformed, repeats the `SecretShare`
  member, or uses an escape in a member name or in the share.

## Security

**Files.** Key packages are written with mode 0600, group public keys with 0644,
and new directories with 0700; the process umask can only narrow these. The
modes of a directory that already exists are not changed, so check them.

**Key packages in your process.** The `frost.KeyPackage` you store and the one
you get back both hold the secret share. Treat them as secret, never log them,
and call `Zeroize` on each when you are done. See
[secure memory](../secure-memory/engineering.md).

**IDs.** `/` and `..` in key and group IDs become `_`, so an ID cannot leave the
storage directory. IDs that differ only there refer to the same entry. Use plain
names.

**Concurrent use.** Both built-in backends are safe for concurrent use. Storing
checks for an existing entry and then writes, as two steps. Do not let two
writers store the same ID at the same time: both can succeed, and one key package
is lost. The same applies to two calls of `UpdateMetadata` for one key.

**Access.** Restrict the directory to the signing process, and test that you can
restore a backup.

## Troubleshooting

Most errors are a `*keystore.KeystoreError`. Its `Op` field names the kind, and
`Err` holds the cause. Two helpers cover the common cases:

```go
// Fragment.
switch {
case keystore.IsNotFoundError(err):
	// no such key package or group
case keystore.IsAlreadyExistsError(err):
	// the ID is taken
}
```

For the other kinds, extract the error with `errors.As` and compare `Op` with
that of the error you look for, for example `keystore.ErrStorageBackend.Op`.
`errors.Is` does not match when the keystore has added a cause.

| Error | Cause | Action |
|-------|-------|--------|
| `config is required`, `group is required`, `storage backend is required` | `Config` is nil or incomplete (plain error) | Set `Group` and `Storage` |
| `public key is required` | `nil` group public key (plain error) | Pass the key |
| `ErrAlreadyExists` | The ID is taken | Choose another ID, or delete the old entry on purpose |
| `ErrInvalidKeyPackage` | `nil` package, or no secret share in it | Pass a complete key package |
| `ErrMissingSecretShare`, `ErrUnmarshalJSON` | The stored document is damaged | Restore from backup |
| `ErrDeserializeScalar`, `ErrDeserializeElement` | Stored bytes do not fit the group | Open the keystore with the group that wrote it |
| `ErrStorageBackend` | The backend failed | Read `Err`: permissions, disk space, connection |
| `ErrProtectedMemory` | Protected memory failed | Read `Err` |

## See Also

- [Two-round signing](../two-round-signing/user.md)
- [Secure memory](../secure-memory/engineering.md)
- [go-frost README](../../README.md)
- [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html)
