# Pre-Hashing Guidance for FROST

> **Status: NORMATIVE** · Scope: pre-hashing messages before signing with go-frost · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Pre-hashing is the process of applying a cryptographic hash function to a message before it is signed:

```text
Without pre-hashing: Sign(message) → signature
With pre-hashing:    Sign(Hash(message)) → signature
```

By default, **FROST signatures do not pre-hash message inputs**. The entire message must be known in advance and passed directly to the signing protocol. RFC 9591 Section 7.6 allows applications to pre-hash where storing the full message is too expensive.

> **Important**: Pre-hashing changes the security properties of the signature scheme. When you sign `Hash(message)` instead of `message`, you're relying on the collision resistance of the hash function for security.

**go-frost has no pre-hashing API.** `service.FrostService.Sign` and `Verify` take the bytes you give them and sign or verify exactly those bytes. The same holds for `Participant.RoundTwo` and the other signing calls. Pre-hashing is a step in your application, before you call them.

The `prehash` package on this page is example code for your application, not part of go-frost. Blocks marked `text` are pseudocode. Blocks marked `go` without a `package` clause are fragments.

## Decide Whether to Pre-Hash

| Your case | Pre-hash? |
|-----------|-----------|
| Message of about 1 MB or more | Yes |
| Data that arrives as a stream and cannot be buffered | Yes |
| Signers with little storage or a slow network | Yes |
| The same message also goes to signature schemes that limit the message size | Yes |
| Message under 1 KB | No, sign it directly |
| Signers must check the content, and would see only the hash | No |
| You need the strongest security properties | No |
| You have no hash function with strong collision resistance | No |

The sizes are guidelines, not library limits. In every other case, sign the message directly: FROST does not require pre-hashing.

### When It Helps

- **Large messages**, such as videos, disk images and database dumps. The hash has a fixed size, for example 32 bytes for SHA-256. You can compute it while you read the file, and send only the hash to the signers.
- **Streaming data**, such as network streams, sensor data, log files and blockchain blocks. You hash each piece as it arrives. Memory use stays constant, whatever the total size.
- **Limited storage**, as in IoT devices, embedded systems, mobile applications and hardware security modules (HSMs). A signer stores a fixed-size hash instead of the message.
- **Slow or costly networks**, such as satellite links, low-bandwidth radio and traffic between cloud regions. Each signer receives 32 to 114 bytes instead of the message.
- **Several signature schemes.** One hash gives every scheme the same short input, also those with a size limit.

### When Not to Use It

**Short messages.** The hash is about as long as the message, so it saves nothing. It adds a computation and complexity, and reduces security to collision resistance. Sign the message itself. Fragment:

```go
message := []byte("Transfer $100 to Alice")
signature, err := frostService.Sign(keyPackages, message)
```

**Message validation is required.** Participants need to verify message structure and semantics, for example of a transaction. Pre-hash hides message content from validation. Could enable signing of invalid or malicious content.

```text
transaction := ParseTransaction(message)
if !ValidateTransaction(transaction) {
    return ErrInvalidTransaction
}
signature := Sign(message)   // the full message, not just a hash
```

**High-security applications.** Direct message signing provides stronger security guarantees. No dependency on hash function collision resistance. Eliminates hash function as potential attack vector. Reduces cryptographic assumptions.

**Collision resistance is questionable.** Security depends entirely on collision resistance. Broken hash function = broken signature scheme. Direct signing provides stronger security properties.

**The same message is signed several times** by different participant sets:

- Pre-hashing doesn't prevent replay attacks
- Coordinator can reuse hash across signing sessions
- Each signing session should ideally have unique context

Better: include session-specific context in the message.

```text
sessionMessage := append(message, sessionID...)
signature := Sign(sessionMessage)
```

## Pre-Hash a Message

Compute `H(contextString || "pre-hash" || message)`:

- `H` is the ciphersuite's own hash, `Ciphersuite.Hash()`.
- `contextString` is `Ciphersuite.ContextString()`, for example `FROST-RISTRETTO255-SHA512-v1`.
- `"pre-hash"` is the prefix this guide uses. The RFC leaves the prefix to you.

Save this as `prehash/prehash.go` in your module:

```go
// Package prehash is example application code: not part of go-frost.
package prehash

import (
	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/service"
)

const prefix = "pre-hash"

// PreHashMessage computes H(contextString || "pre-hash" || message)
// using the ciphersuite's own hash.
func PreHashMessage(suite ciphersuite.Ciphersuite, message []byte) []byte {
	ctx := suite.ContextString()
	data := make([]byte, 0, len(ctx)+len(prefix)+len(message))
	data = append(data, ctx...)
	data = append(data, prefix...)
	data = append(data, message...)
	return suite.Hash(data)
}

// SignWithPreHash signs the pre-hash of message.
func SignWithPreHash(
	frostService service.FrostService,
	keyPackages []frost.KeyPackage,
	message []byte,
) (frost.Signature, error) {
	return frostService.Sign(keyPackages, PreHashMessage(frostService.GetCiphersuite(), message))
}

// VerifyWithPreHash verifies a signature made over the pre-hash of message.
func VerifyWithPreHash(
	frostService service.FrostService,
	message []byte,
	signature frost.Signature,
	publicKey group.Element,
) error {
	return frostService.Verify(PreHashMessage(frostService.GetCiphersuite(), message), signature, publicKey)
}
```

`PreHashMessage` needs the whole message in memory, and copies it. To save memory, use the streaming version.

With signers on separate machines, pass the pre-hash as the message to `Participant.RoundTwo`, `Aggregator.AggregateWithVerification` and `Aggregator.Verify`. See [Two-round signing](../two-round-signing/user.md).

## Pre-Hash a Stream

`Ciphersuite.Hash` takes the whole input at once, so it cannot stream. Use the standard-library hash that matches the ciphersuite, and write the same prefix bytes to it first. The result then equals that of `PreHashMessage` for the same message.

Save this as `prehash/stream.go`:

```go
package prehash

import (
	"hash"
	"io"

	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
)

// PreHashStream computes the same digest as PreHashMessage without holding
// the message in memory. h must be new and match the ciphersuite hash, for
// example sha512.New() for the ristretto255 and Ed25519 suites.
func PreHashStream(suite ciphersuite.Ciphersuite, r io.Reader, h hash.Hash) ([]byte, error) {
	h.Write([]byte(suite.ContextString() + prefix))
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
```

`PreHashStream` does not fit the Ed448 suite. That suite's `Hash` reads 114 bytes of SHAKE256 output. Write the same input to a `sha3.NewSHAKE256()` from `crypto/sha3` and read 114 bytes from it.

## Complete Example

This program signs a file by its pre-hash, then verifies the signature as a separate reader of the file would. Replace `example.com/app` with the path of your module, and pass a file name as the argument.

```go
package main

import (
	"crypto/sha512"
	"fmt"
	"log"
	"os"

	"example.com/app/prehash"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/service"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: app FILE")
	}
	suite := ristretto255_sha512.New()
	frostService := service.NewFrostService(suite)

	config := frost.Configuration{MinSigners: 2, MaxSigners: 3, Group: suite.Group()}
	keyPackages, groupPublicKey, err := frostService.GenerateKeys(config, []frost.Identifier{1, 2, 3})
	if err != nil {
		log.Fatal(err)
	}

	// Signing side: hash the file, sign the digest.
	digest, err := hashFile(suite, os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	signature, err := frostService.Sign(keyPackages[:2], digest)
	if err != nil {
		log.Fatal(err)
	}

	// Verifying side: compute the digest again from the file.
	digest, err = hashFile(suite, os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if err := frostService.Verify(digest, signature, groupPublicKey); err != nil {
		log.Fatal(err)
	}
	fmt.Println("file signature verified")
}

// hashFile pre-hashes a file without loading it into memory.
func hashFile(suite ciphersuite.Ciphersuite, name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return prehash.PreHashStream(suite, file, sha512.New()) // SHA-512 is this suite's hash
}
```

## Verify a Pre-Hashed Signature

Both signing and verification must use identical pre-hashing.

**Critical**: Verifier must know that pre-hashing was used and apply the same function. Nothing in the signature says so. Document the hash, the context string and the prefix for your verifiers.

If one side hashes and the other does not, or the prefix differs, verification fails with `frost.ErrInvalidSignature`.

## Choose a Hash Function

Use the hash of your ciphersuite. It is what the RFC recommends, and what `Ciphersuite.Hash` computes:

| Ciphersuite | Hash | Output of `Hash` | For `PreHashStream` |
|-------------|------|------------------|---------------------|
| FROST(Ed25519, SHA-512) | SHA-512 | 64 bytes | `sha512.New()` |
| FROST(ristretto255, SHA-512) | SHA-512 | 64 bytes | `sha512.New()` |
| FROST(Ed448, SHAKE256) | SHAKE256 | 114 bytes | See [above](#pre-hash-a-stream) |
| FROST(P-256, SHA-256) | SHA-256 | 32 bytes | `sha256.New()` |
| FROST(secp256k1, SHA-256) | SHA-256 | 32 bytes | `sha256.New()` |

How the candidates compare:

| Hash | Collision resistance | Length extension | Notes |
|------|----------------------|------------------|-------|
| SHA-512 | 256-bit | Vulnerable | Well studied and standardized. In the standard library |
| SHA-256 | 128-bit (sufficient for most use cases) | Vulnerable | Lower security margin than SHA-512, smaller output. In the standard library |
| SHA3-256 | 128-bit | Not vulnerable | Different construction (Keccak, not Merkle-Damgård). NIST standard. Not the hash of any go-frost ciphersuite. In the standard library as `crypto/sha3` |
| BLAKE3 | 128-bit | Not vulnerable | Newer, less widely adopted. Hashes in parallel, with a tree mode for very large files. Not the hash of any go-frost ciphersuite, and not a go-frost dependency: you add it yourself |

Use a hash that is not the ciphersuite's own only if you have a reason to and control both signer and verifier. Examples are an application that already standardizes on BLAKE3, and SHA3-256 for defense in depth (different from ciphersuite hash).

Hash functions to avoid:

| Hash function | Status | Reason |
|---------------|--------|--------|
| MD5 | Never use | Broken - practical collision attacks |
| SHA-1 | Never use | Broken - collision attacks demonstrated |
| SHA-224 | Avoid | Truncated SHA-256, no advantages |
| RIPEMD-160 | Avoid | Insufficient collision resistance (80 bits) |

## Security Considerations

### Collision Resistance is Critical

When you pre-hash, signature security depends on collision resistance of the hash function.

**Attack Scenario**: If attacker finds `Hash(m1) = Hash(m2)`:

- Valid signature on `m1` is also valid signature on `m2`
- This breaks signature scheme's security

**Mitigation**:

- **REQUIRED**: Use collision-resistant hash with security level ≥ signature scheme
- **Rule**: the pre-hash's collision resistance must not be weaker than the ciphersuite's own hash.
- Recommended: the ciphersuite's own hash (SHA-512 for Ed25519 and ristretto255, SHA-256 for P-256 and secp256k1, SHAKE256 for Ed448)
- Avoid: MD5, SHA-1, or any deprecated hash functions

The simplest way to meet these is to use the hash the ciphersuite itself uses. go-frost does not compute or publish per-suite security levels, so this guide does not either.

### Domain Separation

Pre-hashing should use domain separation to prevent cross-protocol attacks. RFC 9591 makes this a SHOULD, and this guide treats it as required practice.

```text
// Wrong: no domain separation
preHash := H(message)

// Correct
preHash := H(contextString || "pre-hash" || message)
```

**Why it matters**:

- Prevents hash collisions with protocol's internal hashing (H1, H2, H3, H4)
- Prevents cross-protocol attacks if hash is reused elsewhere
- Provides cryptographic separation between application and protocol

### Length Extension Attacks

Be aware of length extension attacks when using Merkle-Damgård hash functions.

**Vulnerable**: SHA-256, SHA-512
**Safe**: SHA-3, BLAKE2, BLAKE3

**Mitigation**:

- Use HMAC for additional protection if needed
- Or use SHA-3 family which is not vulnerable

```text
key := DeriveKey(contextString)
preHash := HMAC-SHA256(key, message)
```

### Nonces

Pre-hashing changes nothing about your duties for nonces: use each nonce for one signature, keep it private, and discard it afterwards. That holds when you sign the same digest again.

### Message Commitment

Consider committing to the original message in the signature context.

```text
messageDigest := H(message)
signingContext := contextString || messageDigest
preHash := H(signingContext || message)
```

**Benefits**:

- Cryptographically binds signature to original message
- Enables verification that correct message was hashed
- Provides audit trail

This is a different function from `PreHashMessage`, and it reads the message twice. Every verifier must use the same one.

## Cost

Pre-hashing adds one hash computation to signing and one to verification. go-frost does not benchmark pre-hashing, so this guide gives no timings. Measure the hash on your own hardware with `go test -bench` in your application.

For a 1 GB message, 5 signers and a 64-byte hash:

| | Direct signing | Pre-hash, streamed |
|---|----------------|--------------------|
| Message data each signer holds | 1 GB | 64 bytes |
| Message data sent to the signers | 5 GB | 320 bytes |

Whoever computes the hash must still read the whole message once.

## What RFC 9591 Says

Section 7.6 (Input Message Hashing), also in [`docs/reference/rfc9591.txt`](../reference/rfc9591.txt):

> FROST signatures do not pre-hash message inputs. This means that the entire message must be known in advance of invoking the signing protocol. Applications can apply pre-hashing in settings where storing the full message is prohibitively expensive. In such cases, pre-hashing MUST use a collision-resistant hash function with a security level commensurate with the security inherent to the ciphersuite chosen. For applications that choose to apply pre-hashing, it is RECOMMENDED that they use the hash function (H) associated with the chosen ciphersuite in a manner similar to how H4 is defined. In particular, a different prefix SHOULD be used to differentiate this pre-hash from H4. For example, if a fictional protocol Quux decided to pre-hash its input messages, one possible way to do so is via H(contextString || "Quux-pre-hash" || m).

`TestSection7_6_PreHashDomainSeparation` in `test/rfc/section7_6_input_message_hashing_test.go` checks that a SHA-512 with the prefix `FROST-PREHASH-V1` differs from one without a prefix and from one with another prefix. It tests no go-frost pre-hashing API, because there is none.

## Checklist

- [ ] The message is large or streamed, or storage or bandwidth is limited
- [ ] Using collision-resistant hash (SHA-256 minimum)
- [ ] Hash security level ≥ ciphersuite security level
- [ ] Domain separation implemented (context string + prefix)
- [ ] Signing and verification use same pre-hash
- [ ] Each nonce used for one signature, kept private and discarded afterwards
- [ ] Pre-hash function documented for verifiers

## See Also

- [Two-round signing](../two-round-signing/user.md)
- [Service API](../service-api/user.md)
- [API reference](../api/reference.md)
- [Examples](../examples/README.md)
- [RFC 9591 compliance](../rfc-compliance/README.md)
- [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html)
- [NIST SP 800-107](https://csrc.nist.gov/publications/detail/sp/800-107/rev-1/final): Recommendation for Applications Using Approved Hash Algorithms
- [NIST FIPS 180-4](https://csrc.nist.gov/publications/detail/fips/180/4/final): Secure Hash Standard
