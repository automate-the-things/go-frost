# Participant authentication

> **Status: NORMATIVE** · Scope: go-frost participant authentication · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

go-frost has no network layer. Your application carries commitments and signature shares between participants and the coordinator, and it must establish who sent each message. The `security` package supplies an interface and an Ed25519 implementation for that check.

## What RFC 9591 asks of the channel

| Traffic | Authenticated | Confidential | Source |
|---|---|---|---|
| Signing: commitments, message, signature shares | Assumed, so that a misbehaving participant can be identified | Not required | [RFC 9591](../reference/rfc9591.txt) Sections 5, 5.4 and 7 |
| Key generation: the dealer sending secret key shares | Required, mutually | Required | RFC 9591 Appendix C |

- An impersonated participant causes an invalid signature, not a forged one (Section 5). Authentication is what lets you blame the right participant.
- FROST does not hide metadata (Section 7). Encrypt signing traffic too if the message or the list of signers is sensitive.
- Never send a nonce. Use each nonce for one signature, keep it private, and discard it afterwards.

Mutually authenticated TLS satisfies both rows. RFC 9591 Appendix C names it as one option for the dealer channel.

## Check messages before you use them

No method of the `signing.Coordinator` interface authenticates anything, including on a coordinator built with `signing.NewCoordinatorWithAuthenticator` or `signing.NewCoordinatorWithSecurity`. Call the authenticator yourself, on every message you receive, before you pass the contents on.

```go
package transport

import (
	"crypto/ed25519"
	"fmt"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// CommitmentMessage is what a participant sends in round one.
type CommitmentMessage struct {
	Sender     frost.Identifier
	Commitment frost.SigningCommitments
	Proof      []byte
}

// NewCommitmentMessage runs on the participant.
func NewCommitmentMessage(id frost.Identifier, c frost.SigningCommitments, key ed25519.PrivateKey) (CommitmentMessage, error) {
	proof, err := security.SignCommitment(id, c, key)
	if err != nil {
		return CommitmentMessage{}, err
	}
	return CommitmentMessage{Sender: id, Commitment: c, Proof: proof}, nil
}

// AcceptCommitment runs on the receiver. peer is the identifier that belongs
// to the authenticated connection.
func AcceptCommitment(auth security.ParticipantAuthenticator, peer frost.Identifier, m CommitmentMessage) error {
	if m.Sender != peer || m.Commitment.Identifier != peer {
		return fmt.Errorf("message from participant %d names another participant", peer)
	}
	return auth.AuthenticateCommitment(peer, m.Commitment, m.Proof)
}
```

Handle signature shares the same way with `security.SignSignatureShare` and `AuthenticateSignatureShare`.

Create the authenticator from the participants' public keys (fragment):

```go
auth := security.NewEd25519Authenticator(map[frost.Identifier]ed25519.PublicKey{
	1: publicKey1,
	2: publicKey2,
	3: publicKey3,
})
```

A rejected message returns an error for which `errors.Is(err, security.ErrAuthenticationFailed)` is true. An identifier with no registered key is rejected the same way.

## API

| Symbol | Use |
|---|---|
| `security.ParticipantAuthenticator` | Interface: `AuthenticateCommitment`, `AuthenticateSignatureShare` |
| `security.NewEd25519Authenticator` | Verifies Ed25519 proofs against one public key per participant |
| `security.SignCommitment`, `security.SignSignatureShare` | Create a proof with an `ed25519.PrivateKey` |
| `security.SignCommitmentWithSigner`, `security.SignSignatureShareWithSigner` | Create a proof with a `crypto.Signer`, for a key held in hardware |
| `security.NewNoOpAuthenticator` | Accepts everything. Tests only |

`Ed25519Authenticator` also has `AddPublicKey`, `RemovePublicKey`, `GetPublicKey` and `ParticipantCount`.

## What the caller must do

- **Bind each message to its session.** An Ed25519 proof covers the participant identifier and the commitment or share. It does not cover a session identifier or the message being signed, so a recorded proof verifies again. Use a channel that rejects replays, and carry the session identifier inside that channel.
- **Bind the connection to one identifier.** Compare the identifier in the message with the one that belongs to the peer, as in the sample. The proof does not cover the `Identifier` field inside `SigningCommitments` or `SignatureShare`.
- **Register valid keys.** Each key must be `ed25519.PublicKeySize` bytes. Distribute the keys over a channel you already trust.
- **Do not change keys while verifying.** `Ed25519Authenticator` has no lock and keeps the map you pass in. Guard `AddPublicKey` and `RemovePublicKey` with your own mutex, or build a new authenticator.
- **Use separate keys.** An authentication key is not a FROST key share. Rotate it on its own schedule.

## Mutual TLS

This configuration requires TLS 1.3 and a client certificate signed by your own CA.

```go
package transport

import (
	"crypto/tls"
	"crypto/x509"
)

// ServerConfig returns the coordinator's TLS configuration.
func ServerConfig(cert tls.Certificate, participantCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    participantCAs,
	}
}

// ClientConfig returns a participant's TLS configuration.
func ClientConfig(cert tls.Certificate, coordinatorCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      coordinatorCAs,
		ServerName:   "coordinator.example.com",
	}
}
```

A verified certificate proves that your CA issued it. Map its subject to one `frost.Identifier` before you accept a message.

To check that older protocol versions are refused, run this against your coordinator. The handshake must fail:

```bash
openssl s_client -connect coordinator.example.com:8443 -tls1_2
```

## Related

- [Two-round signing](../two-round-signing/user.md)
- [Identifiable abort](../identifiable-abort/engineering.md): finding the participant that sent an invalid share
- [Misbehavior tracking](../misbehavior-tracking/user.md)
