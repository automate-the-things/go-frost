# Versioned serialization

> **Status: NORMATIVE** · Scope: the byte format of `pkg/frost/serialization` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

`serialization.Serializer` turns protocol values into bytes, so that you can send them to another machine or store them. It also turns the bytes back into values.

Each result starts with a header that names the format version, the ciphersuite and the type of value. A reader that expects something else returns an error instead of a wrong value.

The format is specific to go-frost. [RFC 9591](../reference/rfc9591.txt) does not define this header.

## Prerequisites

- Both sides use the same ciphersuite. Agree on it before you exchange data.
- Your application moves the bytes. go-frost sends nothing.
- An authenticated channel. The header catches mix-ups, not tampering, and an identifier in the data does not prove who sent it. See [Participant authentication](../participant-authentication/user.md).

## First run

A signer encodes its round-one commitments and the coordinator decodes them. The program then reads the same bytes as the wrong type. One process plays both roles only to keep the example short.

```go
package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/serialization"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

func main() {
	suite := ristretto255_sha512.New()
	keyPackages, _, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		log.Fatal(err)
	}

	// Signer: run round one. Send the commitments, never the nonces.
	signer := keyPackages[0]
	noncePackage, err := signing.GenerateNonces(signer.Identifier, signer.SecretShare, suite)
	if err != nil {
		log.Fatal(err)
	}
	sent := *noncePackage.Commitments
	data, err := serialization.NewSerializer(suite).SerializeSigningCommitments(sent)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("bytes:", len(data))

	// Coordinator: decode with a serializer for the same ciphersuite.
	reader := serialization.NewSerializer(suite)
	received, err := reader.DeserializeSigningCommitments(data)
	if err != nil {
		log.Fatal(err)
	}
	same := received.Identifier == sent.Identifier &&
		received.HidingNonceCommitment.Equal(sent.HidingNonceCommitment) &&
		received.BindingNonceCommitment.Equal(sent.BindingNonceCommitment)
	fmt.Println("same value:", same)

	// The header says "commitments", so this call fails.
	_, err = reader.DeserializeSignatureShare(data)
	fmt.Println("wrong type:", errors.Is(err, serialization.ErrDataTypeMismatch))
}
```

Expected output:

```text
bytes: 76
same value: true
wrong type: true
```

## Byte layout

Every result is the 8-byte header followed by the payload. There is no length field, no checksum and no padding between fields.

### Header

| Offset | Size | Field | Encoding |
|---|---|---|---|
| 0 | 1 | Version | `CurrentVersion`, which is 1 |
| 1 | 4 | Ciphersuite number | Unsigned, big-endian |
| 5 | 1 | Data type | See the payload table |
| 6 | 2 | Reserved | Unsigned, big-endian, written as 0 |

### Payload

`E` is the size of a group element and `S` the size of a scalar. Both depend on the ciphersuite. Fields appear in the order shown.

| Value | Data type | Payload | Total size |
|---|---|---|---|
| `frost.SigningCommitments` | 2 | Identifier (4), hiding commitment (`E`), binding commitment (`E`) | 12 + 2`E` |
| `frost.Signature` | 4 | `R` (`E`), `Z` (`S`) | 8 + `E` + `S` |
| Public key | 5 | Element (`E`) | 8 + `E` |
| Secret share | 6 | Scalar (`S`) | 8 + `S` |
| `frost.SignatureShare` | 7 | Identifier (4), share (`S`) | 12 + `S` |

Identifiers are unsigned and big-endian. A public key or secret share carries no identifier: send or store its owner separately.

The code also defines numbers 0 (unknown), 1 (signing nonces) and 3 (key package). `Serializer` has no methods for them.

### Elements and scalars

The header and identifiers are always big-endian. Scalars use the byte order of their ciphersuite.

| Ciphersuite | `E` | `S` | Element encoding | Scalar byte order |
|---|---|---|---|---|
| ristretto255 | 32 | 32 | ristretto255 | Little-endian |
| Ed25519 | 32 | 32 | Edwards point, as in RFC 8032 | Little-endian |
| Ed448 | 57 | 57 | Edwards point, as in RFC 8032 | Little-endian |
| P-256 | 33 | 32 | SEC1 compressed point | Big-endian |
| secp256k1 | 33 | 32 | SEC1 compressed point | Big-endian |

Total sizes in bytes:

| Value | ristretto255, Ed25519 | Ed448 | P-256, secp256k1 |
|---|---|---|---|
| Signing commitments | 76 | 126 | 78 |
| Signature | 72 | 122 | 73 |
| Public key | 40 | 65 | 41 |
| Secret share | 40 | 65 | 40 |
| Signature share | 44 | 69 | 44 |

### Ciphersuite number

`CiphersuiteIDFromString` computes the number from the name that `suite.ID()` returns, for example `FROST-RISTRETTO255-SHA512-v1`. Start with 0. For each character, multiply by 31 and add the character's code, modulo 2^32. Upper and lower case count as different.

The five built-in ciphersuites have different numbers. The number is a short label: you cannot turn it back into a name, and two names of your own could share one.

## Common tasks

### Encode other values

Each value has a `Serialize` and a `Deserialize` method, listed in the [API reference](../api/reference.md#serialization). Fragment for a finished signature:

```go
serializer := serialization.NewSerializer(suite)

data, err := serializer.SerializeSignature(signature)
if err != nil {
	return err
}

decoded, err := serializer.DeserializeSignature(data)
```

Decoding does not verify a signature. Call `signing.VerifySignature` on the result.

Pass a serializer only values that belong to its own ciphersuite.

### Look at the header first

`DeserializeHeader` reads the header without checking what it says. Use it to log what arrived. Fragment:

```go
header, err := serialization.DeserializeHeader(data)
if err != nil {
	return err // shorter than 8 bytes
}
log.Printf("version %d, type %s, suite matches: %t",
	header.Version,
	header.DataType,
	header.CiphersuiteID == serialization.CiphersuiteIDFromString(suite.ID()))
```

Take the ciphersuite from your own configuration, not from a header you received.

### Send several values on one stream

Each `Deserialize` method needs exactly one value, with no bytes after it. On a stream, add your own framing, such as a length before each value.

### Protect a secret share

`SerializeSecretShare` returns the share in the clear. Send it only over a confidential, authenticated channel, and keep the bytes out of logs. To save a complete key package, use the [keystore](../keystore/user.md), which has its own format.

## Version compatibility

| Question | Answer |
|---|---|
| Which version is written? | Always 1. You cannot choose another. |
| Which versions are read? | Only 1. Any other value gives `ErrVersionMismatch`. |
| Is there negotiation or conversion between versions? | No. |
| Will a later release read data written today? | This page makes no promise. |

The version number covers this format only. It is not the go-frost release number.

If you store data in this format, record which go-frost release wrote it, and test reading it before you upgrade. Upgrade all parties to a session together if the format version changes.

## Troubleshooting

Match errors with `errors.Is`. A reader checks in the order of the first five rows and returns the first error it finds. So data with both a wrong version and a wrong type gives `ErrVersionMismatch`.

| Error | Cause | What to do |
|---|---|---|
| `serialization.ErrInvalidHeader` | Fewer than 8 bytes | Check that the whole value arrived |
| `serialization.ErrVersionMismatch` | The version is not 1 | Check that the data is in this format, and which release wrote it |
| `serialization.ErrCiphersuiteMismatch` | The data was written for another ciphersuite | Use the same ciphersuite on both sides |
| `serialization.ErrDataTypeMismatch` | The data holds another type of value | Call the matching `Deserialize` method |
| `serialization.ErrInvalidData` | From a `Deserialize` method: the total size is wrong. From a `Serialize` method: a value is nil | Check your framing, or supply the missing value |
| `frost.ErrDeserializationFailed` | The header and size are right, but an element or scalar does not decode | Reject the data |
| `frost.ErrIdentityElement` | An element is the identity element, when encoding or decoding | Reject the value |

The `serialization` errors do not say which version, ciphersuite or type arrived. [Look at the header](#look-at-the-header-first) to find out.
