# API Reference

> **Status: NORMATIVE** · Scope: go-frost public API · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The exported API of go-frost, grouped by package. Import paths start with
`github.com/jeremyhahn/go-frost/`. The version is an alpha, so the API can
change between releases.

Go blocks that declare types or functions show signatures. Blocks marked as
fragments leave out imports, setup or error handling.

## Table of Contents

- [Core Types](#core-types): `pkg/frost`
- [Errors](#errors): `pkg/frost`
- [Service Layer](#service-layer): `pkg/frost/service`
- [Ciphersuite](#ciphersuite): `pkg/frost/ciphersuite`
- [Group](#group): `pkg/frost/group`
- [Key Generation](#key-generation): `pkg/frost/keygen`
- [Signing](#signing): `pkg/frost/signing`
- [Helpers](#helpers): `pkg/frost/helpers`
- [Serialization](#serialization): `pkg/frost/serialization`
- [Keystore](#keystore): `pkg/frost/keystore`
- [Security](#security): `pkg/frost/security`
- [Secure Memory](#secure-memory): `pkg/secmem`
- [Signer](#signer): `pkg/signer`
- [Storage](#storage): `pkg/storage`
- [C Library](#c-library): `cmd/libfrost`
- [Concurrency](#concurrency)
- [Constant Time](#constant-time)

## Core Types

Package `pkg/frost`.

### Identifier

```go
type Identifier uint32

func (id Identifier) Serialize() []byte
func (id Identifier) IsValid() bool
func DeserializeIdentifier(data []byte) (Identifier, error)
```

Names one participant. Valid values are `1` to `2^32 - 1`; zero is invalid.
`Serialize` returns 4 bytes, big-endian.

### DeriveIdentifier

```go
func DeriveIdentifier(data []byte, suite ciphersuite.Ciphersuite) (Identifier, error)
func DeriveIdentifierFromString(s string, suite ciphersuite.Ciphersuite) (Identifier, error)
func MustDeriveIdentifier(data []byte, suite ciphersuite.Ciphersuite) Identifier
```

Derive an identifier from bytes, such as a name or an email address, with the
suite's `HID` hash. Empty input returns `ErrInvalidParameters`;
`MustDeriveIdentifier` panics instead of returning an error.

The result has 32 bits, so two inputs can give the same identifier. Check a group
for duplicates before you generate keys.

### Configuration

```go
type Configuration struct {
    MinSigners uint32      // Participants required to sign (threshold)
    MaxSigners uint32      // Participants in the group
    Group      group.Group // Prime-order group
}
```

`MinSigners` is at least 2 and at most `MaxSigners`. `Group` must not be nil; use
the group of the same ciphersuite.

### KeyPackage

```go
type KeyPackage struct {
    Identifier         Identifier
    SecretShare        group.Scalar        // Secret
    GroupPublicKey     group.Element
    VerificationShares []VerificationShare
    MinSigners         uint32              // Threshold
    MaxSigners         uint32              // Participants in the group
}
```

The key material of one participant. Keep it private. To save it, see
[Keystore](#keystore).

### Signing Types

```go
type SigningCommitments struct {
    Identifier             Identifier
    HidingNonceCommitment  group.Element
    BindingNonceCommitment group.Element
}

type SigningNonces struct {
    HidingNonce  group.Scalar       // Secret
    BindingNonce group.Scalar       // Secret
    Commitments  SigningCommitments // Matching public commitments
}

type SignatureShare struct {
    Identifier     Identifier
    SignatureShare group.Scalar
}

type Signature struct {
    R group.Element // Group commitment
    Z group.Scalar  // Aggregated scalar
}

type CommitmentList []SigningCommitments // Sorted by ascending identifier
```

Use each `SigningNonces` value for one signature, keep it private, and discard it
afterwards.

### Other Types

| Type | Fields |
|---|---|
| `PublicKeyShare` | `Identifier`, `PublicKey group.Element` |
| `SecretKeyShare` | `Identifier`, `SecretShare group.Scalar` (secret) |
| `VerificationShare` | `Identifier`, `VerificationKey group.Element` |
| `BindingFactor` | `Identifier`, `BindingFactor group.Scalar` |
| `BindingFactorList` | A slice of `BindingFactor` |
| `Polynomial` | `Coefficients []group.Scalar`, constant term first (secret) |

### Zeroize Methods

```go
func (n *SigningNonces) Zeroize()
func (s *SecretKeyShare) Zeroize()
func (kp *KeyPackage) Zeroize()
func (p *Polynomial) Zeroize()
```

Call `Zeroize` when you discard the value; do not use the value afterwards.

## Errors

Package `pkg/frost`. Test for a sentinel with `errors.Is` and for a type with
`errors.As`.

### Sentinel Errors

| Error | Meaning |
|---|---|
| `ErrInvalidParameters` | Invalid function parameters |
| `ErrInvalidParticipant` | Invalid participant identifier |
| `ErrInvalidCommitment` | Invalid commitment |
| `ErrInvalidSignatureShare` | Invalid signature share |
| `ErrInvalidSignature` | Signature verification failed |
| `ErrInvalidThreshold` | Invalid threshold parameters |
| `ErrInsufficientParticipants` | Not enough participants |
| `ErrDuplicateParticipant` | Duplicate participant identifier |
| `ErrInvalidKeyShare` | Invalid key share |
| `ErrInvalidPolynomial` | Invalid polynomial |
| `ErrDeserializationFailed` | Deserialization failed |
| `ErrSerializationFailed` | Serialization failed |
| `ErrIdentityElement` | Identity element not allowed |
| `ErrZeroScalar` | Zero scalar not allowed |
| `ErrInvalidNonce` | Invalid nonce |
| `ErrInvalidBindingFactor` | Binding factor computation failed |
| `ErrInvalidGroupCommitment` | Group commitment computation failed |
| `ErrInvalidChallenge` | Challenge computation failed |
| `ErrUnsortedCommitments` | Commitment list not sorted |
| `ErrEmptyCommitmentList` | Commitment list is empty |
| `ErrInvalidConfiguration` | Invalid FROST configuration |

### Error Types

Each type has an `Err` field with the underlying error, an `Unwrap` method and a
constructor.

| Type | Other fields | Constructor |
|---|---|---|
| `ParameterError` | `Parameter`, `Reason` | `NewParameterError(parameter, reason string, err error)` |
| `ParticipantError` | `Identifier`, `Reason` | `NewParticipantError(identifier Identifier, reason string, err error)` |
| `VerificationError` | `Operation`, `Reason` | `NewVerificationError(operation, reason string, err error)` |
| `SignatureShareError` | `Reason` | `NewSignatureShareError(culprits []Identifier, reason string, err error)` |
| `ProofOfKnowledgeError` | `Identifier`, `Reason` | `NewProofOfKnowledgeError(identifier Identifier, reason string, err error)` |
| `SecretShareError` | `Identifier`, `Reason` | `NewSecretShareError(identifier Identifier, reason string, err error)` |

`SignatureShareError` can name several participants. `AddCulprit(id Identifier)`
adds one and returns the error.

### CulpritError and GetCulprits

```go
type CulpritError interface {
    error
    Culprits() []Identifier
}

func GetCulprits(err error) []Identifier
```

`GetCulprits` returns the participants that the first `CulpritError` in the chain
names, and nil when the chain has none. `ParticipantError`, `SignatureShareError`,
`ProofOfKnowledgeError` and `SecretShareError` implement `CulpritError`;
`ParameterError` and `VerificationError` do not. See
[Identifiable abort](../identifiable-abort/engineering.md).

Fragment:

```go
var paramErr *frost.ParameterError
if errors.As(err, &paramErr) {
    log.Printf("invalid parameter %s: %s", paramErr.Parameter, paramErr.Reason)
}
if errors.Is(err, frost.ErrInsufficientParticipants) {
    log.Println("need more participants")
}
for _, id := range frost.GetCulprits(err) {
    log.Printf("participant %d is named in the error", id)
}
```

## Service Layer

Package `pkg/frost/service`.

### FrostService

```go
type FrostService interface {
    GenerateKeys(config frost.Configuration, participantIDs []frost.Identifier) ([]frost.KeyPackage, group.Element, error)
    Sign(keyPackages []frost.KeyPackage, msg []byte) (frost.Signature, error)
    Verify(msg []byte, signature frost.Signature, publicKey group.Element) error
    VerifyKeyShare(keyPackage frost.KeyPackage) error
    GetCiphersuite() ciphersuite.Ciphersuite
}

func NewFrostService(suite ciphersuite.Ciphersuite) FrostService
```

Runs a trusted dealer and all signers in one process. The process that calls it
holds every secret share passed to it. To keep each share on its own machine, use
the packages under [Signing](#signing); see
[Two-round signing](../two-round-signing/user.md).

Fragment:

```go
suite := ristretto255_sha512.New()
svc := service.NewFrostService(suite)

config := frost.Configuration{MinSigners: 2, MaxSigners: 3, Group: suite.Group()}
keyPackages, groupPublicKey, err := svc.GenerateKeys(config, []frost.Identifier{1, 2, 3})
if err != nil {
    return err
}
signature, err := svc.Sign(keyPackages[:2], message)
if err != nil {
    return err
}
return svc.Verify(message, signature, groupPublicKey)
```

#### GenerateKeys

Generates a random secret, splits it among `participantIDs`, and returns one key
package per participant and the group public key.

| Error | Cause |
|---|---|
| `ErrInvalidThreshold` | `MinSigners` is below 2 or above `MaxSigners` |
| `ErrInvalidConfiguration` | `Group` is nil |
| `ErrInvalidParameters` | `participantIDs` is nil, or its length is not `MaxSigners` |
| `ErrInvalidParticipant` | An identifier is zero |
| `ErrDuplicateParticipant` | An identifier appears twice |

#### Sign

Runs both rounds and the aggregation for the given key packages. Pass packages
that `GenerateKeys` returned, from at least the threshold of participants. `Sign`
does not verify the finished signature; call `Verify`.

| Error | Cause |
|---|---|
| `ErrInvalidParameters` | `keyPackages` is nil |
| `ErrInsufficientParticipants` | Too few key packages |
| `ErrInvalidKeyShare` | The packages have different group public keys |
| `ErrDuplicateParticipant` | A participant appears twice |

A failure in a round arrives wrapped in a `*frost.ParticipantError`.

#### Verify

Returns nil when the signature is valid for the message and the group public key.

| Error | Cause |
|---|---|
| `ErrInvalidSignature` | `R` or `Z` is nil, or the signature does not verify |
| `ErrInvalidParameters` | `publicKey` is nil |
| `ErrIdentityElement` | `R` or `publicKey` is the identity element |

#### VerifyKeyShare

Checks a key package that `GenerateKeys` returned. Returns `ErrInvalidKeyShare`
when the check fails and `ErrInvalidParticipant` when the identifier is zero.

### SessionManager

```go
type SessionManager interface {
    CreateSession(participantIDs []frost.Identifier, msg []byte) (SigningSession, error)
    GetSession(sessionID string) (SigningSession, error)
    DeleteSession(sessionID string) error
    ListSessions() []string
}

func NewSessionManager(service FrostService) SessionManager
```

Keeps signing sessions in memory. `CreateSession` needs at least one participant
and gives the session a random identifier.

### SigningSession

```go
type SigningSession interface {
    ID() string
    AddCommitment(commitment frost.SigningCommitments) error
    GetCommitmentList() (frost.CommitmentList, error)
    AddSignatureShare(share frost.SignatureShare) error
    GetSignature() (frost.Signature, error)
    IsComplete() bool
    Cancel() error
}
```

Collects the commitments and signature shares of one session.
`GetCommitmentList` needs a commitment from every participant of the session and
returns the list sorted by identifier. The session manager does not aggregate: to
turn the shares into a signature, use an [Aggregator](#aggregator).

## Ciphersuite

Package `pkg/frost/ciphersuite`.

### Ciphersuite Interface

```go
type Ciphersuite interface {
    ID() string
    Name() string
    Group() group.Group
    H1(data []byte) group.Scalar
    H2(data []byte) group.Scalar
    H3(data []byte) group.Scalar
    H4(msg []byte) []byte
    H5(data []byte) []byte
    HDKG(data []byte) group.Scalar
    HID(data []byte) group.Scalar
    HashToCurve(data []byte) (group.Element, error)
    Hash(data []byte) []byte
    VerifySignature(message []byte, signature []byte, publicKey group.Element) error
    ContextString() string
}
```

| Method | Used for | Returns |
|---|---|---|
| `H1` | Binding factors | Scalar |
| `H2` | Signature challenge | Scalar |
| `H3` | Nonce generation | Scalar |
| `H4` | Message hash | Bytes |
| `H5` | Commitment list hash | Bytes |
| `HDKG` | Challenge of the DKG proof of knowledge | Scalar |
| `HID` | Identifiers derived from bytes | Scalar |
| `Hash` | The hash function without domain separation | Bytes |
| `HashToCurve` | Mapping bytes to a group element | Element |

`H4`, `H5` and `Hash` return 64 bytes for Ed25519 and ristretto255, 114 bytes for
Ed448, and 32 bytes for P-256 and secp256k1.

`VerifySignature` takes the signature as `R` followed by `z`, each in the fixed
length of the group. It returns nil when the signature is valid.

### Suite Packages

Each package below `pkg/frost/ciphersuite` has a `New()` constructor.

| Package | `ID()` and `ContextString()` | `CiphersuiteID` constant | RFC 9591 |
|---|---|---|---|
| `ed25519_sha512` | `FROST-ED25519-SHA512-v1` | `Ed25519SHA512` | Section 6.1 |
| `ristretto255_sha512` | `FROST-RISTRETTO255-SHA512-v1` | `Ristretto255SHA512` | Section 6.2 |
| `ed448_shake256` | `FROST-ED448-SHAKE256-v1` | `Ed448SHAKE256` | Section 6.3 |
| `p256_sha256` | `FROST-P256-SHA256-v1` | `P256SHA256` | Section 6.4 |
| `secp256k1_sha256` | `FROST-secp256k1-SHA256-v1` | `Secp256k1SHA256` | Section 6.5 |

The constants have type `CiphersuiteID`, a string. See
[RFC compliance](../rfc-compliance/README.md).

### Selecting a Suite by Name

Package `pkg/frost/ciphersuite/suites`.

| Function | Description |
|---|---|
| `Parse(name string) (ciphersuite.CiphersuiteID, error)` | Accepts the identifier, the short name or `<group>-<hash>`, in any case. Ignores spaces around the name. An empty name gives `Default()` |
| `Get(id ciphersuite.CiphersuiteID) (ciphersuite.Ciphersuite, error)` | Returns a new instance of the suite. Takes the exact identifier; for other names use `ByName` |
| `ByName(name string) (ciphersuite.Ciphersuite, error)` | `Parse`, then `Get` |
| `List() []ciphersuite.CiphersuiteID` | All suites |
| `ShortName(id ciphersuite.CiphersuiteID) string` | For example `ristretto255`. Returns an unknown identifier unchanged |
| `Default() ciphersuite.CiphersuiteID` | ristretto255, or P-256 when the Go FIPS 140-3 module is active |
| `FIPSSelectable(id ciphersuite.CiphersuiteID) bool` | True for P-256 only |

With `GODEBUG=fips140=only`, `Get` returns `ErrNotFIPSSelectable` for every suite
except P-256. This is a selection rule of go-frost. FROST itself is not a
FIPS-approved scheme.

Fragment:

```go
suite, err := suites.ByName("ed25519")
if errors.Is(err, ciphersuite.ErrUnknownCiphersuite) {
    return fmt.Errorf("choose one of %v", suites.List())
}
```

`ErrUnknownCiphersuite` and `ErrNotFIPSSelectable` arrive in a
`*ciphersuite.LookupError` with the fields `ID` and `Err`, built by
`NewLookupError(id string, err error)`.

### Registry

```go
type Registry interface {
    Get(id CiphersuiteID) (Ciphersuite, error)
    Register(suite Ciphersuite) error
    List() []CiphersuiteID
}
```

An interface for an application that keeps its own set of suites. go-frost ships
no implementation, and the `suites` package has a fixed set.

### Hooks

```go
type Hooks interface {
    PreSign(msg []byte) ([]byte, error)
    PreAggregate(msg []byte, groupCommitment group.Element) ([]byte, group.Element, error)
    PreVerify(msg []byte, r group.Element, z group.Scalar, publicKey group.Element) ([]byte, group.Element, group.Scalar, group.Element, error)
    PostDKG(secretShare group.Scalar, groupPublicKey group.Element) (group.Scalar, group.Element, error)
    PostGenerate(secretShare group.Scalar, groupPublicKey group.Element) (group.Scalar, group.Element, error)
}

type DefaultHooks struct{}

func GetHooks(suite Ciphersuite) Hooks
```

Extension points for a custom ciphersuite. `DefaultHooks` returns its inputs
unchanged. `GetHooks` returns the suite itself when it implements `Hooks`, and
`DefaultHooks` otherwise. The signing and key generation functions do not call
hooks; an application that uses them calls them itself.

## Group

Package `pkg/frost/group`.

```go
type Group interface {
    Name() string
    Order() []byte
    Cofactor() Scalar
    Generator() Element
    Identity() Element
    RandomScalar() (Scalar, error)
    ScalarLength() int
    ElementLength() int
    NewScalar() Scalar
    NewElement() Element
    ScalarMult(element Element, scalar Scalar) Element
    ScalarBaseMult(scalar Scalar) Element
    SerializeElement(element Element) ([]byte, error)
    DeserializeElement(data []byte) (Element, error)
    SerializeScalar(scalar Scalar) []byte
    DeserializeScalar(data []byte) (Scalar, error)
    ByteOrder() ByteOrder
}

type Scalar interface {
    Add(other Scalar) Scalar
    Sub(other Scalar) Scalar
    Mul(other Scalar) Scalar
    Inv() (Scalar, error)
    Negate() Scalar
    Equal(other Scalar) bool
    IsZero() bool
    Bytes() []byte
    Copy() Scalar
    Compare(other Scalar) int
    Zeroize()
}

type Element interface {
    Add(other Element) Element
    Negate() Element
    Equal(other Element) bool
    IsIdentity() bool
    Bytes() []byte
    Copy() Element
}
```

Scalar multiplication is `Group.ScalarMult`. Compare secret scalars with `Equal`,
not with `Compare`.

Operations return a new value and leave their operands unchanged. Only `Zeroize`
changes its scalar. Every argument must be non-nil and come from the same group;
other values cause a panic.

`NewScalar` returns zero and `NewElement` returns the identity. `Inv` of zero
returns `frost.ErrZeroScalar`. `Order` and `Scalar.Bytes` use the byte order that
`ByteOrder` returns. `Cofactor` is 8 for Ed25519, 4 for Ed448 and 1 for the other
groups.

Each implementation package has a `NewGroup()` constructor and the constants
`ScalarSize` and `ElementSize`, in bytes.

| Package | `ScalarSize` | `ElementSize` | `ByteOrder()` |
|---|---|---|---|
| `pkg/frost/group/ed25519` | 32 | 32 | `LittleEndian` |
| `pkg/frost/group/ristretto255` | 32 | 32 | `LittleEndian` |
| `pkg/frost/group/ed448` | 57 | 57 | `LittleEndian` |
| `pkg/frost/group/p256` | 32 | 33 | `BigEndian` |
| `pkg/frost/group/secp256k1` | 32 | 33 | `BigEndian` |

Each package also has functions that build its own `*Element` and `*Scalar`
types from values of the underlying library:

```go
// ed25519
func NewElement(point *edwards25519.Point) *Element
func NewScalar(scalar *edwards25519.Scalar) *Scalar

// ristretto255
func NewElement(elem *ristretto255.Element) *Element
func NewScalar(scalar *ristretto255.Scalar) *Scalar

// ed448
func NewElement(point *goldilocks.Point) *Element
func NewScalar(value *big.Int) *Scalar
func NewScalarFromBytes(data []byte) *Scalar

// p256
func NewElement(x, y *big.Int) *Element
func NewScalarFromBigInt(value *big.Int) *Scalar
func NewScalarFromNat(nat *bigmod.Nat) *Scalar

// secp256k1
func NewElement(point *secp.Point) *Element
func NewScalar(value *secp.Scalar) *Scalar
```

The pointer you pass is kept, not copied, so do not change the value afterwards.
`NewScalar` and `NewScalarFromBytes` of `ed448` and `NewScalarFromBigInt` of `p256`
do copy it.

Pass a valid point of the group to `NewElement`. For bytes from another party,
use `Group.DeserializeElement` and `Group.DeserializeScalar` instead.

In `ed448`, `NewScalar` reduces the value modulo the group order, and
`NewScalarFromBytes` does the same with little-endian bytes. In `p256`,
`NewScalarFromBigInt` reduces a non-negative value of at most 256 bits; do not
pass any other value. `NewScalarFromNat` uses the `Nat` as it is, so it must
already be reduced modulo the group order. `secp` is
`gitlab.com/yawning/secp256k1-voi`.

## Key Generation

Package `pkg/frost/keygen`. The threshold and the group size change places
between functions: check the parameter names.

### Dealer

```go
type Dealer interface {
    GenerateShares(secret group.Scalar, minSigners, maxSigners uint32, participantIDs []frost.Identifier) ([]frost.KeyPackage, group.Element, error)
    VerifyShare(identifier frost.Identifier, secretShare group.Scalar, verificationShares []frost.VerificationShare) error
    RecoverSecret(shares map[frost.Identifier]group.Scalar) (group.Scalar, error)
}

func NewDealer(suite ciphersuite.Ciphersuite) Dealer
```

Splits a secret into shares. A nil `secret` makes `GenerateShares` generate a
random one. `RecoverSecret` rebuilds the secret; pass at least the threshold of
shares. `FrostService.GenerateKeys` uses this dealer.

### TrustedDealerKeygen

```go
type PublicKeyPackage struct {
    GroupPublicKey     group.Element
    VerificationShares []frost.VerificationShare
}

func TrustedDealerKeygen(maxSigners, minSigners uint32, identifiers []frost.Identifier, suite ciphersuite.Ciphersuite) ([]*frost.KeyPackage, *PublicKeyPackage, error)
```

Generates key packages with a trusted dealer and returns the verification key
`sᵢ·G` of each participant, which
[`AggregateWithVerification`](#aggregator) needs. The dealer knows every secret
share: send each package over a confidential, authenticated channel.

### Reconstruction

```go
type ShareInput struct {
    Identifier frost.Identifier
    Share      group.Scalar
}

func Reconstruct(shares []ShareInput, suite ciphersuite.Ciphersuite) (group.Scalar, error)
func VerifyReconstruction(secret group.Scalar, groupPublicKey group.Element, grp group.Group) error
```

`Reconstruct` rebuilds the group secret. Pass at least the threshold of shares,
then check the result with `VerifyReconstruction`. Whoever holds the secret can
sign alone.

### VSS

```go
type VSS interface {
    CreateCommitments(polynomial frost.Polynomial) ([]frost.VerificationShare, error)
    VerifyShare(identifier frost.Identifier, share group.Scalar, commitments []frost.VerificationShare) error
    CombineShares(shares []group.Scalar) (group.Scalar, error)
}

func NewVSS(grp group.Group) VSS
```

Feldman verifiable secret sharing, for code that builds its own key generation.
`CreateCommitments` returns one commitment per coefficient, and its `Identifier` is
the position of the coefficient, starting at 0. `CombineShares` returns the sum of
the shares; to rebuild a secret, use [`Reconstruct`](#reconstruction).

### Distributed Key Generation

Package `pkg/frost/keygen/dkg`. Participants generate a group key without a
dealer, so no one learns the group secret.

```go
func Part1(identifier frost.Identifier, maxSigners, minSigners uint32, suite ciphersuite.Ciphersuite) (*Round1SecretPackage, *Round1Package, error)
func Part2(secretPackage *Round1SecretPackage, round1Packages map[frost.Identifier]*Round1Package, suite ciphersuite.Ciphersuite) (*Round2SecretPackage, map[frost.Identifier]*Round2Package, error)
func Part3(round2SecretPackage *Round2SecretPackage, round1Packages map[frost.Identifier]*Round1Package, round2Packages map[frost.Identifier]*Round2Package, suite ciphersuite.Ciphersuite) (*frost.KeyPackage, *PublicKeyPackage, error)
```

1. Each participant calls `Part1`, keeps the `Round1SecretPackage`, and
   broadcasts the `Round1Package`.
2. Each participant calls `Part2` with the round 1 packages of all the others. It
   returns one `Round2Package` for each of them.
3. Each participant sends every `Round2Package` to its recipient only, then calls
   `Part3` with the packages it received.

| Type | Fields | Handling |
|---|---|---|
| `Round1Package` | `Commitment`, `ProofOfKnowledge` | Broadcast |
| `Round1SecretPackage` | `Identifier`, `Coefficients`, `Commitment`, `MinSigners`, `MaxSigners` | Secret, never sent |
| `Round2Package` | `SigningShare` | Secret, for one recipient |
| `Round2SecretPackage` | `Identifier`, `Commitment`, `SecretShare`, `MinSigners`, `MaxSigners` | Secret, never sent |
| `PublicKeyPackage` | `VerifyingShares map[frost.Identifier]group.Element`, `VerifyingKey` | Public |
| `Signature` | `R`, `Z` | The proof of knowledge |

```go
func (sp *Round1SecretPackage) Zeroize()
func (p *Round2Package) Zeroize()
func (sp *Round2SecretPackage) Zeroize()
```

Call `Zeroize` when you discard the value; do not use the value afterwards.

The caller must:

- use a broadcast channel that gives every participant the same round 1 packages;
- take the key of each map from the authenticated sender, not from the message;
- use a confidential, authenticated channel for round 2.

| Error | Cause |
|---|---|
| `ErrInvalidThreshold`, `ErrInvalidParticipant` | Bad input to `Part1` |
| `ErrInvalidParameters` | The secret package is nil, or the two maps passed to `Part3` have different keys |
| `ErrInsufficientParticipants` | A map passed to `Part2` or `Part3` does not have `MaxSigners - 1` packages |
| `ErrInvalidCommitment` | A commitment has the wrong length |
| `*frost.ProofOfKnowledgeError` | A proof of knowledge failed; names the sender |
| `*frost.SecretShareError` | A round 2 share failed; names the sender |

`VerifyProofOfKnowledge(identifier, pkg, suite)` and
`VerifyShare(identifier, share, commitment, suite)` run the two checks separately.
`VerifyShare` takes the identifier of the recipient, and its error names the
recipient, not the sender.

### Refreshing Shares

Package `pkg/frost/keygen/refresh`. A trusted dealer replaces all secret shares
and keeps the group public key.

```go
type RefreshShare struct {
    Identifier frost.Identifier
    Share      group.Scalar // Secret
    Commitment []group.Element
}

func ComputeRefreshingShares(currentPublicKeyPackage *dkg.PublicKeyPackage, maxSigners, minSigners uint32, identifiers []frost.Identifier, suite ciphersuite.Ciphersuite) ([]RefreshShare, *dkg.PublicKeyPackage, error)
func ApplyRefreshShare(refreshShare RefreshShare, currentKeyPackage *frost.KeyPackage, suite ciphersuite.Ciphersuite) (*frost.KeyPackage, error)

func (rs *RefreshShare) Zeroize()
```

Call `Zeroize` when you discard the value; do not use the value afterwards.

The dealer calls `ComputeRefreshingShares` with distinct identifiers, exactly
`maxSigners` of them, and the group's own threshold. It sends each `RefreshShare`
to its participant over a confidential, authenticated channel, and each
participant calls `ApplyRefreshShare`.

Take the new verification keys of all participants from the returned
`dkg.PublicKeyPackage`. Old and new shares do not work together: switch every
participant, then delete the old shares.

### Repairing a Share

Package `pkg/frost/keygen/repairable`. Helpers rebuild the lost share of one
participant without learning it.

```go
type Step1Result struct {
    Deltas map[frost.Identifier]group.Scalar // Secret
}

func RepairShareStep1(helperIdentifiers []frost.Identifier, myKeyPackage *frost.KeyPackage, participantToRecover frost.Identifier, suite ciphersuite.Ciphersuite) (*Step1Result, error)
func RepairShareStep2(deltas []group.Scalar) group.Scalar
func RepairShareStep3(sigmas []group.Scalar, identifier frost.Identifier, groupPublicKey group.Element, commitment []group.Element, suite ciphersuite.Ciphersuite) (*frost.KeyPackage, error)

func (r *Step1Result) Zeroize()
```

Call `Zeroize` when you discard the value; do not use the value afterwards.

1. Each helper calls `RepairShareStep1` and sends each delta to the helper it is
   keyed by.
2. Each helper sums the deltas it holds with `RepairShareStep2` and sends the
   result, sigma, to the recovering participant.
3. The recovering participant calls `RepairShareStep3` with all sigmas.

The caller must:

- use at least the group's threshold of helpers, without the recovering participant;
- send deltas and sigmas over confidential, authenticated channels;
- pass the group's `commitment` to step 3, which checks the share against it;
- set `VerificationShares`, `MinSigners` and `MaxSigners` on the returned package.

## Signing

Package `pkg/frost/signing`. See the two-round signing
[user guide](../two-round-signing/user.md),
[engineering page](../two-round-signing/engineering.md) and
[architecture](../two-round-signing/architecture.md). To sign a hash instead of a
long message, see [Pre-hashing](../pre-hashing/user.md).

### Participant

```go
type Participant interface {
    Identifier() frost.Identifier
    MinSigners() uint32
    RoundOne() (frost.SigningNonces, frost.SigningCommitments, error)
    RoundTwo(nonces frost.SigningNonces, msg []byte, commitmentList frost.CommitmentList) (frost.SignatureShare, error)
    VerifySignatureShare(share frost.SignatureShare, msg []byte, commitmentList frost.CommitmentList) error
}

func NewParticipant(keyPackage frost.KeyPackage, suite ciphersuite.Ciphersuite) Participant
```

One signer. Before `RoundTwo`, the signer must check that its own entry in the
commitment list equals the commitments it sent, and that it agrees to sign the
message.

`VerifySignatureShare` needs a key package from `FrostService.GenerateKeys` or
`Dealer.GenerateShares`. With packages from `TrustedDealerKeygen` or distributed
key generation, use [`AggregateWithVerification`](#aggregator).

### Aggregator

```go
type Aggregator interface {
    Aggregate(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte, signatureShares []frost.SignatureShare) (frost.Signature, error)
    AggregateWithVerification(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte, signatureShares []frost.SignatureShare, verificationShares []frost.VerificationShare) (frost.Signature, error)
    Verify(msg []byte, signature frost.Signature, publicKey group.Element) error
}

func NewAggregator(suite ciphersuite.Ciphersuite, minSigners uint32) Aggregator
```

Combines signature shares. Pass one share from each participant in the commitment
list. `Aggregate` does not check the shares, so call `Verify` on its result.

`AggregateWithVerification` checks each share first, and its error names the
participant of an invalid one. It needs the verification key `sᵢ·G` of each
signer; `TrustedDealerKeygen` and distributed key generation return them.

### AggregateWithStrategy

```go
func AggregateWithStrategy(
    groupPublicKey group.Element,
    commitmentList frost.CommitmentList,
    msg []byte,
    signatureShares []frost.SignatureShare,
    verificationShares []frost.VerificationShare,
    strategy CheaterDetectionStrategy,
    suite ciphersuite.Ciphersuite,
    minSigners uint32,
) (frost.Signature, error)
```

| `CheaterDetectionStrategy` | Behavior |
|---|---|
| `CheaterDetectionDisabled` | Does not check shares; call `Verify` on the result |
| `CheaterDetectionFirstCheater` | Stops at the first invalid share |
| `CheaterDetectionAllCheaters` | Checks every share and names all that fail |

`func (s CheaterDetectionStrategy) String() string` returns `Disabled`,
`FirstCheater` or `AllCheaters`, and `Unknown` for any other value.

An invalid share gives a `*frost.SignatureShareError`. The verification keys are
the same as for `AggregateWithVerification`; `CheaterDetectionDisabled` does not use
them. An unknown strategy gives `ErrInvalidParameters`. See
[Identifiable abort](../identifiable-abort/engineering.md).

### Coordinator

```go
type Coordinator interface {
    RequestCommitments(participantIDs []frost.Identifier, msg []byte) (frost.CommitmentList, error)
    RequestSignatureShares(commitmentList frost.CommitmentList, msg []byte) ([]frost.SignatureShare, error)
    Sign(participantIDs []frost.Identifier, msg []byte) (frost.Signature, error)
}

func NewCoordinator(suite ciphersuite.Ciphersuite, participants map[frost.Identifier]Participant, aggregator Aggregator) Coordinator
func NewCoordinatorWithPublicKey(suite ciphersuite.Ciphersuite, participants map[frost.Identifier]Participant, aggregator Aggregator, groupPublicKey group.Element) Coordinator
func NewCoordinatorWithAuthenticator(suite ciphersuite.Ciphersuite, participants map[frost.Identifier]Participant, aggregator Aggregator, groupPublicKey group.Element, authenticator security.ParticipantAuthenticator) Coordinator
func NewCoordinatorWithSecurity(suite ciphersuite.Ciphersuite, participants map[frost.Identifier]Participant, aggregator Aggregator, groupPublicKey group.Element, authenticator security.ParticipantAuthenticator, reputationTracker security.ReputationTracker) Coordinator
```

Drives both rounds over `Participant` values in one process. Call
`RequestCommitments` before `RequestSignatureShares`; `Sign` calls both. Run one
signing session at a time per coordinator. `Sign` needs a group public key, so a
coordinator from `NewCoordinator` returns `ErrInvalidParameters`. `Sign` uses
`Aggregator.Aggregate`: verify its result.

With a reputation tracker, a request that includes an excluded participant returns
`security.ErrParticipantExcluded`. `Sign` does not authenticate messages; the
application does that when it receives them. See
[Participant authentication](../participant-authentication/user.md) and
[Misbehavior tracking](../misbehavior-tracking/user.md).

### Signing Functions

The same protocol as functions, with maps keyed by identifier.

```go
type NoncePackage struct {
    Nonces      frost.SigningNonces // Secret
    Commitments *frost.SigningCommitments
}

type SignatureShare = frost.SignatureShare

func GenerateNonces(identifier frost.Identifier, secretShare group.Scalar, suite ciphersuite.Ciphersuite) (*NoncePackage, error)

func Sign(
    message []byte,
    keyPackage *frost.KeyPackage,
    noncePackage *NoncePackage,
    allCommitments map[frost.Identifier]*frost.SigningCommitments,
    suite ciphersuite.Ciphersuite,
) (*SignatureShare, error)

func Aggregate(
    message []byte,
    commitments map[frost.Identifier]*frost.SigningCommitments,
    signatureShares map[frost.Identifier]*SignatureShare,
    verificationShares map[frost.Identifier]frost.VerificationShare,
    groupPublicKey group.Element,
    suite ciphersuite.Ciphersuite,
) (frost.Signature, error)

func VerifySignature(message []byte, signature frost.Signature, groupPublicKey group.Element, suite ciphersuite.Ciphersuite) error
```

This `Aggregate` checks each share and needs the verification key `sᵢ·G` of each
signer. Make sure that at least the threshold of participants signed before you
call it. The duties listed for `Participant` apply to `Sign` too.

### SigningPackage

```go
type SigningPackage struct {
    Message        []byte
    CommitmentList frost.CommitmentList
    GroupPublicKey group.Element
}

func NewSigningPackage(message []byte, commitmentList frost.CommitmentList, groupPublicKey group.Element) (*SigningPackage, error)
func NewSigningPackageBuilder() *SigningPackageBuilder
```

What a coordinator sends to each signer before round two. `NewSigningPackage`
needs a non-empty list sorted by identifier. The builder sorts for you and rejects
duplicates: chain `WithMessage`, `WithGroupPublicKey`, `AddCommitment` or
`AddCommitments`, then call `Build`.

Methods: `GetCommitment`, `GetParticipants`, `ContainsParticipant` and `Len`.

### Preprocessing

```go
type PreprocessedNonces struct {
    Nonces      []frost.SigningNonces      // Secret
    Commitments []frost.SigningCommitments // Matching public commitments
}

func Preprocess(count int, identifier frost.Identifier, secretShare group.Scalar, suite ciphersuite.Ciphersuite) (*PreprocessedNonces, error)
func PreprocessDeterministic(count int, identifier frost.Identifier, seed []byte, suite ciphersuite.Ciphersuite) (*PreprocessedNonces, error)

func (p *PreprocessedNonces) Next() (frost.SigningNonces, frost.SigningCommitments, bool)
func (p *PreprocessedNonces) Len() int
func (p *PreprocessedNonces) Zeroize()
```

Call `Zeroize` when you discard the value; do not use the value afterwards.

Generate nonces and commitments for several signatures ahead of time, so that
signing needs one round trip. `Next` returns one pair, and false when none is left.

The caller must use each nonce for one signature, keep it private, and discard it
afterwards. For `PreprocessDeterministic`, the seed must be secret and random, used
by one participant, and used for one call.

### Batch Verification

```go
func NewBatchVerifier(suite ciphersuite.Ciphersuite) *BatchVerifier

func (bv *BatchVerifier) Add(verifyingKey group.Element, signature frost.Signature, message []byte) error
func (bv *BatchVerifier) Verify() error
func (bv *BatchVerifier) Size() int
func (bv *BatchVerifier) Clear()

func VerifyAll(verifyingKeys []group.Element, signatures []frost.Signature, messages [][]byte, suite ciphersuite.Ciphersuite) error
```

Verifies many signatures of one ciphersuite in one check. An error does not say
which signature is invalid: verify them one at a time to find it. Verifying an
empty batch is an error. `BatchItem` holds one entry: `VerifyingKey`, `Signature`
and `Challenge`.

### Rerandomized Signing

Signs under a randomized form of the group key, so that a signature does not show
which group key made it.

```go
type RandomizedParams struct {
    Randomizer             group.Scalar
    RandomizerElement      group.Element
    RandomizedVerifyingKey group.Element
}

func NewRandomizedParams(randomizer group.Scalar, groupPublicKey group.Element, suite ciphersuite.Ciphersuite) (*RandomizedParams, error)
func ComputeRandomizer(msg []byte, commitmentList frost.CommitmentList, randomness group.Scalar, groupPublicKey group.Element, suite ciphersuite.Ciphersuite) (*RandomizedParams, error)

func RerandomizedSign(
    msg []byte,
    keyPackage *frost.KeyPackage,
    noncePkg *NoncePackage,
    commitments map[frost.Identifier]*frost.SigningCommitments,
    params *RandomizedParams,
    suite ciphersuite.Ciphersuite,
) (*SignatureShare, error)

func RerandomizedAggregate(
    msg []byte,
    commitments map[frost.Identifier]*frost.SigningCommitments,
    signatureShares map[frost.Identifier]*SignatureShare,
    verificationShares map[frost.Identifier]frost.VerificationShare,
    params *RandomizedParams,
    suite ciphersuite.Ciphersuite,
) (frost.Signature, error)
```

| Function | Counterpart |
|---|---|
| `NewRerandomizedParticipant(keyPackage, params, suite)` | `NewParticipant`; returns a `*RerandomizedParticipant` with `RoundOne` and `RoundTwo` |
| `NewRerandomizedAggregator(suite, minSigners, params)` | `NewAggregator`; returns a `*RerandomizedAggregator` with `Aggregate`, `Verify` and `GetRandomizedPublicKey`. Its `Aggregate(commitmentList, msg, signatureShares, verificationShares)` works like `AggregateWithVerification` |
| `RerandomizedSign` | `Sign` |
| `RerandomizedAggregate` | `Aggregate` |
| `RerandomizedVerify(msg, signature, params, suite)` | `VerifySignature` |
| `RandomizeKeyPackage(keyPackage, params, suite)` | None; returns a randomized copy of the key package |

`NewRandomizedParams` uses the scalar you pass as the randomizer.
`ComputeRandomizer` derives the randomizer from `randomness`, the commitment list
and the message. The same inputs, with the list in the same order, give the same
parameters. `randomness` and `params` must not be nil.

All signers need the same `RandomizedParams`. Pass the original key packages and
verification keys to the functions that take `params`; they apply the randomizer.
The signature verifies against `RandomizedVerifyingKey`, not against the group
public key. Generate a fresh random scalar for each signature, and send it to the
signers over a confidential channel.

## Helpers

Package `pkg/frost/helpers`. The building blocks of the protocol. Most
applications do not need them.

```go
type NonceGenerator interface {
    Generate(secret group.Scalar) (group.Scalar, error)
}

type PolynomialHelper interface {
    Evaluate(poly frost.Polynomial, x group.Scalar) group.Scalar
    DeriveInterpolatingValue(xCoords []group.Scalar, xi group.Scalar) (group.Scalar, error)
    Generate(constantTerm group.Scalar, degree uint32) (frost.Polynomial, error)
}

type GroupCommitmentComputer interface {
    Compute(commitmentList frost.CommitmentList, bindingFactors frost.BindingFactorList) (group.Element, error)
}

type BindingFactorComputer interface {
    Compute(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte) (frost.BindingFactorList, error)
    GetBindingFactor(bindingFactors frost.BindingFactorList, identifier frost.Identifier) (group.Scalar, error)
}

type ChallengeComputer interface {
    Compute(groupCommitment group.Element, groupPublicKey group.Element, msg []byte) (group.Scalar, error)
}

type CommitmentListEncoder interface {
    Encode(commitmentList frost.CommitmentList) ([]byte, error)
    GetParticipants(commitmentList frost.CommitmentList) []frost.Identifier
    ValidateCommitmentList(commitmentList frost.CommitmentList) error
}
```

| Constructor or function | Returns |
|---|---|
| `NewNonceGenerator(suite ciphersuite.Ciphersuite)` | `NonceGenerator` |
| `NewPolynomialHelper(grp group.Group)` | `PolynomialHelper` |
| `NewGroupCommitmentComputer(grp group.Group)` | `GroupCommitmentComputer` |
| `NewBindingFactorComputer(suite ciphersuite.Ciphersuite)` | `BindingFactorComputer` |
| `NewChallengeComputer(suite ciphersuite.Ciphersuite)` | `ChallengeComputer` |
| `NewCommitmentListEncoder(grp group.Group)` | `CommitmentListEncoder` |
| `IdentifierToScalar(grp group.Group, id frost.Identifier)` | `(group.Scalar, error)` |

`RandomBytesSize` is 32, the number of random bytes that go into a nonce.

`PolynomialHelper.Generate` returns `degree + 1` coefficients, so a threshold of `t`
needs degree `t - 1`. `Evaluate` returns zero for a polynomial without
coefficients. In `DeriveInterpolatingValue`, `xi` must be one of `xCoords`, and
`xCoords` must not contain duplicates; otherwise it returns
`ErrInvalidParameters`.

Pass commitment lists sorted by identifier, with both commitments set in each
entry. `Encode` returns an empty slice for an empty list; the two `Compute` methods
that take a list return `ErrEmptyCommitmentList`. `GetBindingFactor` returns the
scalar in the list, not a copy.

## Serialization

Package `pkg/frost/serialization`. A versioned byte format for values that travel
between machines.

```go
func NewSerializer(suite ciphersuite.Ciphersuite) *Serializer
```

| Value | Methods |
|---|---|
| `frost.Signature` | `SerializeSignature`, `DeserializeSignature` |
| `frost.SigningCommitments` | `SerializeSigningCommitments`, `DeserializeSigningCommitments` |
| `frost.SignatureShare` | `SerializeSignatureShare`, `DeserializeSignatureShare` |
| Public key (`group.Element`) | `SerializePublicKey`, `DeserializePublicKey` |
| Secret share (`group.Scalar`) | `SerializeSecretShare`, `DeserializeSecretShare` |

`SerializeSecretShare` returns the share in the clear. The caller must protect the
bytes. To save a key package, use the [keystore](#keystore).

Every value starts with a header of `HeaderSize` (8) bytes:

| Bytes | Field |
|---|---|
| 0 | Version, `CurrentVersion` (1) |
| 1 to 4 | Ciphersuite number, big-endian, from `CiphersuiteIDFromString` |
| 5 | `DataType` |
| 6 to 7 | Reserved |

```go
type Header struct {
    Version       uint8
    CiphersuiteID uint32
    DataType      DataType
    Reserved      uint16
}

type DataType uint8

func (dt DataType) String() string
```

`String` returns the constant's name without the `DataType` prefix, and `Unknown`
for `DataTypeUnknown` and any other value.

`NewHeader`, `Header.Serialize`, `Header.Validate` and `DeserializeHeader` work on
the header alone. The `DataType` constants are `DataTypeUnknown`,
`DataTypeSigningNonces`, `DataTypeSigningCommitments`, `DataTypeKeyPackage`,
`DataTypeSignature`, `DataTypePublicKey`, `DataTypeSecretShare` and
`DataTypeSignatureShare`.

Errors: `ErrInvalidHeader`, `ErrVersionMismatch`, `ErrCiphersuiteMismatch`,
`ErrDataTypeMismatch` and `ErrInvalidData`. An error from the group's own encoding
or decoding is returned unchanged and matches none of these.

## Keystore

Package `pkg/frost/keystore`. Saves key packages and group public keys. The
[keystore guide](../keystore/user.md) covers setup, backends and errors.

```go
type KeyStore interface {
    StoreKeyPackage(keyID, groupID string, kp *frost.KeyPackage, minSigners, maxSigners uint32) error
    GetKeyPackage(keyID string) (*frost.KeyPackage, *KeyMetadata, error)
    DeleteKeyPackage(keyID string) error
    ListKeyPackages(groupID string) ([]*KeyMetadata, error)
    KeyPackageExists(keyID string) (bool, error)
    StoreGroupPublicKey(groupID string, publicKey group.Element, minSigners, maxSigners uint32) error
    GetGroupPublicKey(groupID string) (group.Element, error)
    DeleteGroupPublicKey(groupID string) error
    ListGroups() ([]*GroupPublicKeyEntry, error)
    GroupExists(groupID string) (bool, error)
    UpdateMetadata(keyID string, metadata *KeyMetadata) error
    Close() error
}

func NewKeychainStore(config *Config) (KeyStore, error)
func NewFileStorage(storagePath string) (StorageBackend, error)
func NewMemoryStorage() StorageBackend
```

The file backend does not encrypt. Put its directory on an encrypted volume. After
`GetKeyPackage`, read the threshold and the group size from the returned
`KeyMetadata`.

| Type | Description |
|---|---|
| `KeychainStore` | The `KeyStore` that `NewKeychainStore` returns |
| `FileStorage` | The file `StorageBackend` that `NewFileStorage` returns |
| `MemoryStorage` | The in-memory `StorageBackend` that `NewMemoryStorage` returns; its data is lost when the process ends |
| `Config` | `Group`, `Storage` and `Tags` for `NewKeychainStore` |
| `StorageBackend` | `Put`, `Get`, `Delete`, `Exists`, `List`, `Close`, and `PutSecret` and `GetSecret` for `*secmem.SecretBytes` |
| `PutOptions` | `Permissions`, `Metadata`, and `TTL` in seconds; `DefaultPutOptions()` uses mode `0600` and no expiry. The file backend ignores `Metadata` and `TTL` |
| `KeyMetadata` | `KeyID`, `GroupID`, `MinSigners`, `MaxSigners`, `CreatedAt`, `UpdatedAt`, `Tags` |
| `GroupPublicKeyEntry` | `GroupID`, `PublicKey`, `MinSigners`, `MaxSigners`, `CreatedAt` |
| `StoredKeyPackage` | The stored form of a key package, from `FromKeyPackage`; `Seal`, `OpenStoredKeyPackage` and `ToKeyPackage` convert it |
| `StoredVerificationShare` | `Identifier`, `VerificationKey` as bytes |

`StoredKeyPackage` cannot be marshalled with `encoding/json`: that returns
`ErrPlaintextSerialization`. Use `Seal`.

```go
func (s *StoredKeyPackage) Zeroize()
func (e *KeystoreError) Wrap(err error) error
```

Call `Zeroize` when you discard the value; do not use the value afterwards.
`Wrap` returns a new `*KeystoreError` with the same `Op` and `err` as its `Err`.

Test for a missing or existing entry with `IsNotFoundError` and
`IsAlreadyExistsError`. A `*KeystoreError` has the fields `Op` and `Err`. The
sentinels are `ErrNotFound`, `ErrAlreadyExists`, `ErrInvalidIdentifier`,
`ErrInvalidGroupID`, `ErrInvalidKeyID`, `ErrSerializeScalar`,
`ErrDeserializeScalar`, `ErrSerializeElement`, `ErrDeserializeElement`,
`ErrMarshalJSON`, `ErrUnmarshalJSON`, `ErrStorageBackend`, `ErrInvalidKeyPackage`,
`ErrInvalidMetadata`, `ErrMissingSecretShare`, `ErrProtectedMemory` and
`ErrPlaintextSerialization`. When the keystore adds a cause, it returns a new
`*KeystoreError`, and `errors.Is` does not match the sentinel. Extract the error with
`errors.As` and compare its `Op` with the sentinel's.

## Security

Package `pkg/frost/security`. Tools that the application applies to its own
message handling. Only the coordinator takes some of them, as listed under
[Coordinator](#coordinator).

### Authentication

```go
type ParticipantAuthenticator interface {
    AuthenticateCommitment(participantID frost.Identifier, commitment frost.SigningCommitments, proof []byte) error
    AuthenticateSignatureShare(participantID frost.Identifier, share frost.SignatureShare, proof []byte) error
}

func NewEd25519Authenticator(publicKeys map[frost.Identifier]ed25519.PublicKey) *Ed25519Authenticator
func NewNoOpAuthenticator() *NoOpAuthenticator // Accepts everything

func SignCommitment(participantID frost.Identifier, commitment frost.SigningCommitments, privateKey ed25519.PrivateKey) ([]byte, error)
func SignSignatureShare(participantID frost.Identifier, share frost.SignatureShare, privateKey ed25519.PrivateKey) ([]byte, error)
```

`SignCommitmentWithSigner` and `SignSignatureShareWithSigner` take a
`crypto.Signer` instead of a private key. `Ed25519Authenticator` also has
`AddPublicKey`, `RemovePublicKey`, `GetPublicKey` and `ParticipantCount`.
`SerializeCommitment` and `SerializeSignatureShare` return the bytes of a value,
and `AuthenticationProof` holds `ParticipantID`, `Signature` and `Timestamp`. No
function in the package takes or returns an `AuthenticationProof`.

`NewEd25519Authenticator` keeps the map that you pass and does not copy it.
`AddPublicKey` writes to that map and panics if it is nil. `GetPublicKey` returns
nil for an identifier that has no key.

`SignCommitment` and `SignSignatureShare` return an error if the private key is not
`ed25519.PrivateKeySize` bytes long. The `WithSigner` functions call `Sign` with a
nil random source and `crypto.Hash(0)`, and wrap the error of the signer.

A proof covers the participant identifier and the commitment or share. The caller
must bind it to a session. See
[Participant authentication](../participant-authentication/user.md).

### Reputation

```go
type ReputationTracker interface {
    RecordMisbehavior(participantID frost.Identifier, misbehaviorType MisbehaviorType, details string) error
    GetReputation(participantID frost.Identifier) (ParticipantReputation, error)
    IsExcluded(participantID frost.Identifier) (bool, error)
    ExcludeParticipant(participantID frost.Identifier, reason string) error
    ReinstateParticipant(participantID frost.Identifier) error
    GetMisbehaviorHistory(participantID frost.Identifier, limit int) ([]MisbehaviorRecord, error)
    CleanupOldRecords(maxAge time.Duration) (int, error)
}

func NewInMemoryReputationTracker(config ReputationConfig) *InMemoryReputationTracker
func DefaultReputationConfig() ReputationConfig
```

Counts misbehavior and excludes a participant at a threshold.

| `MisbehaviorType` | `ReputationConfig` field | Default |
|---|---|---|
| `MisbehaviorAuthenticationFailure` | `MaxAuthenticationFailures` | 3 |
| `MisbehaviorInvalidShare` | `MaxInvalidShares` | 2 |
| `MisbehaviorTimeout` | `MaxTimeouts` | 5 |
| `MisbehaviorNonceReuse` | `MaxNonceReuses` | 1 |
| `MisbehaviorInvalidCommitment` | `MaxInvalidCommitments` | 3 |

`RecordRetention` is 30 days by default. `InMemoryReputationTracker` does not read
it: pass the period to `CleanupOldRecords`. See
[Misbehavior tracking](../misbehavior-tracking/user.md).

```go
type MisbehaviorRecord struct {
    ParticipantID frost.Identifier
    Type          MisbehaviorType
    Timestamp     time.Time
    Details       string
}

type ParticipantReputation struct {
    ParticipantID          frost.Identifier
    AuthenticationFailures int
    InvalidShares          int
    Timeouts               int
    NonceReuses            int
    InvalidCommitments     int
    FirstSeen              time.Time
    LastSeen               time.Time
    Excluded               bool
    ExcludedAt             time.Time
    ExclusionReason        string
}

func (r *ParticipantReputation) TotalViolations() int
```

`TotalViolations` returns the sum of the five counts.

### Commitment Tracking

```go
type CommitmentTracker interface {
    RecordCommitment(ctx context.Context, commitment CommitmentIdentifier) error
    CheckCommitment(ctx context.Context, commitment CommitmentIdentifier) error
    ClearSession(ctx context.Context, sessionID string) error
    ClearExpired(ctx context.Context, ttl time.Duration) (int, error)
    Count(ctx context.Context) (int, error)
    CountSession(ctx context.Context, sessionID string) (int, error)
}

func NewInMemoryCommitmentTracker() *InMemoryCommitmentTracker
func NewFrostNonceTracker(tracker CommitmentTracker) *FrostNonceTracker
func NewDefaultFrostNonceTracker() *FrostNonceTracker
```

A record of the commitments that the application passes to it.
`CommitmentIdentifier` has the fields `SessionID`, `ParticipantID`,
`CommitmentData`, `Timestamp` and `Metadata`.
`func (c *CommitmentIdentifier) Hash() string` returns the SHA-256 hash of
`SessionID`, `ParticipantID` and `CommitmentData` in hexadecimal.

`FrostNonceTracker` takes `frost.SigningCommitments` instead. Its methods are
`RecordSigningCommitments`, `CheckSigningCommitments`, `ClearSession`,
`ClearParticipant`, `ClearExpired`, `SessionCommitmentCount` and
`TotalCommitmentCount`. Trackers are for the application to call.

### Message Validation

```go
type MessageValidator interface {
    ValidateStructure(msg []byte) error
    ValidateSize(msg []byte) error
    ValidatePolicy(msg []byte) error
    Validate(msg []byte) error
}

func NewSizeValidator(maxSize int) *SizeValidator
func NewCompositeValidator(validators ...MessageValidator) *CompositeValidator
func NewNoOpValidator() *NoOpValidator // Accepts everything

func (v *SizeValidator) MaxSize() int
func (v *CompositeValidator) Add(validator MessageValidator)
```

`MaxSize` returns the size limit in bytes. `Add` appends a validator; a composite
runs its validators in order and stops at the first error.

Each signer calls a validator before it signs. See
[Error sanitization](../error-sanitization/user.md#validate-a-message-before-signing).

### Error Sanitization

```go
func NewErrorSanitizer(config ErrorSanitizerConfig) *ErrorSanitizer
func DefaultProductionErrorConfig() ErrorSanitizerConfig
func DefaultDevelopmentErrorConfig() ErrorSanitizerConfig
func SetGlobalSanitizer(sanitizer *ErrorSanitizer)
func SanitizeError(err error) error
```

Removes details from an error before it leaves the process. `ErrorSanitizer` has
`Sanitize`, `SanitizeCommitmentError` and `SanitizeVerificationError`.
`ErrorSanitizerConfig` has `Mode`, `AllowParticipantID` and `AllowSessionID`. `Mode`
has the type `ErrorSanitizationMode`, with the values `ErrorSanitizationProduction`,
`ErrorSanitizationDevelopment` and `ErrorSanitizationDisabled`. Call
`frost.GetCulprits` on the original error first. See [Error sanitization](../error-sanitization/user.md).

### SecurityConfig

```go
func DefaultProductionConfig() SecurityConfig
func DefaultDevelopmentConfig() SecurityConfig
func InsecureConfig() SecurityConfig

func (c *SecurityConfig) Validate() error
func (c *SecurityConfig) GetOrCreateNonceTracker() *FrostNonceTracker
```

A struct for the application's settings. Setting a field changes nothing by
itself: the application reads the values and applies them.

`DefaultProductionConfig` sets no authenticator; supply one.

| Field | `DefaultProductionConfig` | `DefaultDevelopmentConfig` | `InsecureConfig` |
|---|---|---|---|
| `IdentifiableAbortEnabled` | true | true | false |
| `NonceReuseProtection` | true | true | false |
| `NonceTracker` | nil | nil | nil |
| `SessionTimeout` | 1 hour | 5 minutes | 0 |
| `CommitmentExpiration` | 24 hours | 1 hour | 0 |
| `MaxSignersPerSession` | 1000 | 1000 | 0 |
| `RequireCommitmentsSorted` | true | true | true |
| `MessageValidator` | `SizeValidator`, 1 MiB | `SizeValidator`, 1 MiB | `NoOpValidator` |
| `MaxMessageSize` | 1 MiB | 1 MiB | 0 |
| `ParticipantAuthenticator` | nil | nil | nil |
| `ReputationTracker` | `InMemoryReputationTracker` | `InMemoryReputationTracker` | nil |
| `ReputationConfig` | `DefaultReputationConfig()` | `DefaultReputationConfig()` | Zero value |

`Validate` checks three fields. It returns `ErrInvalidSession` for a negative
`SessionTimeout`. It returns `ErrInvalidCommitmentData` for a negative
`CommitmentExpiration` or a `MaxSignersPerSession` above 10000.

`GetOrCreateNonceTracker` wraps `NonceTracker`. If the field is nil, it first stores
a new `InMemoryCommitmentTracker` there, so later calls share one tracker.

### Security Errors

`ErrCommitmentReused`, `ErrInvalidSession`, `ErrSessionExpired`,
`ErrParticipantNotFound`, `ErrInvalidCommitmentData`, `ErrMessageTooLarge`,
`ErrMessageValidationFailed`, `ErrAuthenticationFailed` and
`ErrParticipantExcluded`.

## Secure Memory

Package `pkg/secmem`. Holds secret bytes in encrypted memory while they are not in
use. It holds byte slices; it cannot hold a `group.Scalar`. See
[Secure memory](../secure-memory/engineering.md).

| Function or method | Description |
|---|---|
| `Init()`, `Purge()` | Call at the start and the end of the process |
| `NewSecretBytes(data []byte) *SecretBytes` | Seals `data` and overwrites the slice; nil for empty input |
| `NewSecret(size int, fill func(dst []byte) (int, error)) (*SecretBytes, error)` | Lets `fill` write the secret directly into protected memory. `fill` returns the number of bytes it wrote, which becomes the size of the secret |
| `WithSecret(secret *SecretBytes, fn func([]byte) error) error` | Opens the secret for the duration of `fn` |
| `Clone(s *SecretBytes) (*SecretBytes, error)` | Copies a secret |
| `ZeroBytes(b []byte)` | Overwrites a slice with zeros |
| `Open`, `Reseal`, `Destroy`, `Size` | Methods of `SecretBytes` |

Errors: `ErrDestroyed`, `ErrNilSecret` and `ErrEmptySecret`.

## Signer

Package `pkg/signer`. Ed25519 signatures of single participants, for
authentication. It does not make FROST signatures.

```go
type Signer interface {
    crypto.Signer
    PublicKeyBytes() []byte
    SignBytes(message []byte) ([]byte, error)
}

func GenerateEd25519Signer() (Signer, error)
func NewEd25519Signer(privateKey ed25519.PrivateKey) (Signer, error)
func FromCryptoSigner(cryptoSigner crypto.Signer) (Signer, error)
func VerifySignature(publicKey ed25519.PublicKey, message, signature []byte) bool
func NewMultiSigner() *MultiSigner
```

`FromCryptoSigner` wraps a key held elsewhere, for example in an HSM.
`Ed25519Signer` is the type behind the first two constructors; call its `Destroy`
method when you are finished. Its `PrivateKey` method is deprecated. Neither method
is part of `Signer`, so both need a type assertion to `*signer.Ed25519Signer`.

`MultiSigner` maps participant numbers to signers: `AddSigner`, `GetSigner`,
`HasSigner`, `RemoveSigner`, `PublicKeys` and `Ed25519PublicKeys`. `GetSigner`
returns nil for a number that has no signer.

## Storage

Package `pkg/storage`. A key-value store for bytes, in files or in
memory. It does not encrypt: the caller protects secret data before storing it.

```go
type Backend interface {
    Put(key string, data []byte, opts *Options) error
    Get(key string) ([]byte, error)
    Delete(key string) error
    Exists(key string) (bool, error)
    List(prefix string) ([]string, error)
    Close() error
}

func NewFileBackend(basePath string) (Backend, error)
func NewMemoryBackend() Backend
func DefaultOptions() *Options
```

`Options` has `Permissions`, `Metadata` and `TTL` in seconds. The file backend uses
only `Permissions`, and the memory backend uses only `TTL` and `Metadata`. Errors:
`ErrNotFound`, `ErrAlreadyExists`, `ErrInvalidKey`, `ErrPermissionDenied` and
`ErrStorageClosed`.

`Put` replaces an existing value. `Get` returns a copy. `List` returns the keys that
start with `prefix`, or every key when it is empty; do not rely on the order. Both
backends are safe for concurrent use.

`NewFileBackend` returns a `*FileBackend` and `NewMemoryBackend` a
`*MemoryBackend`, both as a `Backend`. `MemoryBackend` has one more method, which
needs a type assertion:

```go
func (m *MemoryBackend) Take(key string) ([]byte, time.Time, error)
```

`Take` removes an entry and returns its data without copying it, with the time the
entry expires. The zero time means it does not expire. An entry with no data stays
in place, and `Take` returns a nil slice and no error. A missing or expired key gives
`ErrNotFound`, an empty key `ErrInvalidKey`, and a closed backend
`ErrStorageClosed`.

A `storage.Backend` is not a `keystore.StorageBackend`: it has no `PutSecret` or
`GetSecret`. For a keystore, use the constructors under [Keystore](#keystore).

## C Library

`cmd/libfrost` builds a C library and its header. `make build-lib-shared` builds
`libfrost.so` and `make build-lib-static` builds `libfrost.a`. Both need cgo and a
C compiler.

```c
char* frost_version(void);
void  frost_free_string(char* s);
void  frost_free_bytes(uint8_t* b);

frost_error_t frost_generate_keys(
    frost_ciphersuite_t cs, uint32_t minSigners, uint32_t maxSigners,
    char** keysOut, size_t* keysOutLen,
    uint8_t** publicKeyOut, size_t* publicKeyOutLen);

frost_error_t frost_sign(
    frost_ciphersuite_t cs,
    char* keysJSON, size_t keysJSONLen,
    uint32_t* signerIndices, size_t signerIndicesLen,
    uint8_t* message, size_t messageLen,
    uint8_t** signatureOut, size_t* signatureOutLen);

frost_error_t frost_verify(
    frost_ciphersuite_t cs,
    uint8_t* message, size_t messageLen,
    uint8_t* signature, size_t signatureLen,
    uint8_t* publicKey, size_t publicKeyLen);
```

- `frost_generate_keys` uses a trusted dealer and the identifiers 1 to
  `maxSigners`. `keysOut` is a JSON array with one entry per key package: treat it as
  secret.
- `signerIndices` holds zero-based positions in `keysJSON`, not identifiers. Pass
  at least two.
- A signature is the serialized `R` followed by the serialized `Z`.
- The caller must pass valid pointers for every input and output.
- Free every returned string, `keysOut` included, with `frost_free_string`, and
  every returned byte buffer with `frost_free_bytes`.

| `frost_ciphersuite_t` | Value |
|---|---|
| `FROST_CIPHERSUITE_RISTRETTO255_SHA512` | 0 |
| `FROST_CIPHERSUITE_ED25519_SHA512` | 1 |
| `FROST_CIPHERSUITE_ED448_SHAKE256` | 2 |
| `FROST_CIPHERSUITE_P256_SHA256` | 3 |
| `FROST_CIPHERSUITE_SECP256K1_SHA256` | 4 |

| `frost_error_t` | Value | Meaning |
|---|---|---|
| `FROST_OK` | 0 | Success |
| `FROST_ERR_INVALID_PARAMS` | 1 | Invalid parameters |
| `FROST_ERR_KEYGEN_FAILED` | 2 | Key generation failed |
| `FROST_ERR_SIGN_FAILED` | 3 | Signing failed |
| `FROST_ERR_VERIFY_FAILED` | 4 | Verification failed |
| `FROST_ERR_SERIALIZE_FAILED` | 5 | Serialization failed |
| `FROST_ERR_DESERIALIZE_FAILED` | 6 | Deserialization failed |
| `FROST_ERR_CIPHERSUITE_NOT_ALLOWED` | 7 | Suite refused in FIPS-only mode |
| `FROST_ERR_INTERNAL` | 99 | Internal error |

For the command-line tool, see [frost CLI](../frost-cli/cli.md).

## Concurrency

`SessionManager` and each `SigningSession` guard their state with a
`sync.RWMutex`. `MultiSigner` and `Ed25519Authenticator` have no lock: guard them
yourself. Run one session at a time on a `Coordinator`.

`InMemoryReputationTracker` and `InMemoryCommitmentTracker` are safe for concurrent
use. `CompositeValidator.Add`, `SetGlobalSanitizer` and
`SecurityConfig.GetOrCreateNonceTracker` take no lock: call them before other
goroutines use the value.

## Constant Time

Timing behavior differs between ciphersuites. Read
[Constant-time arithmetic](../secure-memory/engineering.md#constant-time-arithmetic)
before you choose one.

## See Also

- [RFC 9591 and other references](../reference/)
- [Testing guide](../guides/testing.md)
- [Timing tests](../secure-memory/testing.md)
