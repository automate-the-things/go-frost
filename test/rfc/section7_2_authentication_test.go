package rfc

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// These tests cover the authenticated channel that Section 5 assumes in order
// to identify misbehaving participants, and that Section 7 requires when the
// channel is public. The RFC does not name an authentication mechanism, and
// Section 7.2 (Optimizations) has no requirement to test.

// authenticationKeys returns an Ed25519 authenticator for the identifiers and
// the private keys that belong to it.
func authenticationKeys(t *testing.T, ids ...frost.Identifier) (*security.Ed25519Authenticator, map[frost.Identifier]ed25519.PrivateKey) {
	t.Helper()
	publicKeys := make(map[frost.Identifier]ed25519.PublicKey)
	privateKeys := make(map[frost.Identifier]ed25519.PrivateKey)
	for _, id := range ids {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey failed: %v", err)
		}
		publicKeys[id], privateKeys[id] = publicKey, privateKey
	}
	return security.NewEd25519Authenticator(publicKeys), privateKeys
}

// flipBit returns a copy of data with one bit changed.
func flipBit(data []byte) []byte {
	changed := append([]byte(nil), data...)
	changed[0] ^= 1
	return changed
}

func requireAuthenticationFailure(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, security.ErrAuthenticationFailed) {
		t.Errorf("%s: got %v, want ErrAuthenticationFailed", what, err)
	}
}

func TestSection7_AuthenticatedCommitments(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 3)
	authenticator, privateKeys := authenticationKeys(t, 1, 2, 3)
	_, commitments := g.roundOne(t, 1, 2)

	proofs := make(map[frost.Identifier][]byte)
	for _, c := range commitments {
		proof, err := security.SignCommitment(c.Identifier, c, privateKeys[c.Identifier])
		if err != nil {
			t.Fatalf("SignCommitment failed: %v", err)
		}
		proofs[c.Identifier] = proof
		if err := authenticator.AuthenticateCommitment(c.Identifier, c, proof); err != nil {
			t.Errorf("Valid commitment of participant %d was rejected: %v", c.Identifier, err)
		}
	}

	requireAuthenticationFailure(t, "changed proof",
		authenticator.AuthenticateCommitment(1, commitments[0], flipBit(proofs[1])))
	requireAuthenticationFailure(t, "commitment and proof of participant 2 sent as participant 1",
		authenticator.AuthenticateCommitment(1, commitments[1], proofs[2]))

	replaced := commitments[0]
	replaced.HidingNonceCommitment = commitments[1].HidingNonceCommitment
	requireAuthenticationFailure(t, "changed hiding commitment",
		authenticator.AuthenticateCommitment(1, replaced, proofs[1]))

	replaced = commitments[0]
	replaced.BindingNonceCommitment = commitments[1].BindingNonceCommitment
	requireAuthenticationFailure(t, "changed binding commitment",
		authenticator.AuthenticateCommitment(1, replaced, proofs[1]))
}

func TestSection7_AuthenticatedSignatureShares(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 3)
	authenticator, privateKeys := authenticationKeys(t, 1, 2, 3)
	message := []byte("test message for authentication")

	nonces, commitments := g.roundOne(t, 1, 2)
	shares := g.roundTwo(t, nonces, message, commitments)

	proof, err := security.SignSignatureShare(1, shares[0], privateKeys[1])
	if err != nil {
		t.Fatalf("SignSignatureShare failed: %v", err)
	}
	if err := authenticator.AuthenticateSignatureShare(1, shares[0], proof); err != nil {
		t.Errorf("Valid signature share was rejected: %v", err)
	}

	requireAuthenticationFailure(t, "changed proof",
		authenticator.AuthenticateSignatureShare(1, shares[0], flipBit(proof)))
	requireAuthenticationFailure(t, "share of participant 1 sent as participant 2",
		authenticator.AuthenticateSignatureShare(2, shares[0], proof))

	replaced := shares[0]
	replaced.SignatureShare = shares[1].SignatureShare
	requireAuthenticationFailure(t, "changed signature share",
		authenticator.AuthenticateSignatureShare(1, replaced, proof))
}

func TestSection7_Ed25519AuthenticatorLifecycle(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 2)
	_, commitments := g.roundOne(t, 1)

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	proof, err := security.SignCommitment(1, commitments[0], privateKey)
	if err != nil {
		t.Fatalf("SignCommitment failed: %v", err)
	}

	authenticator, _ := authenticationKeys(t)
	if n := authenticator.ParticipantCount(); n != 0 {
		t.Errorf("Expected 0 participants, got %d", n)
	}
	requireAuthenticationFailure(t, "participant not added",
		authenticator.AuthenticateCommitment(1, commitments[0], proof))

	authenticator.AddPublicKey(1, publicKey)
	if n := authenticator.ParticipantCount(); n != 1 {
		t.Errorf("Expected 1 participant, got %d", n)
	}
	if !authenticator.GetPublicKey(1).Equal(publicKey) {
		t.Error("Retrieved key does not match original")
	}
	if err := authenticator.AuthenticateCommitment(1, commitments[0], proof); err != nil {
		t.Errorf("Commitment of the added participant was rejected: %v", err)
	}

	authenticator.RemovePublicKey(1)
	if n := authenticator.ParticipantCount(); n != 0 {
		t.Errorf("Expected 0 participants after removal, got %d", n)
	}
	if authenticator.GetPublicKey(1) != nil {
		t.Error("Key should be nil after removal")
	}
	requireAuthenticationFailure(t, "removed participant",
		authenticator.AuthenticateCommitment(1, commitments[0], proof))
}

// TestSection7_NoOpAuthenticator checks that the no-op authenticator accepts
// every proof. It does not give the authenticated channel of Section 7.
func TestSection7_NoOpAuthenticator(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 2)
	authenticator := security.NewNoOpAuthenticator()

	nonces, commitments := g.roundOne(t, 1, 2)
	shares := g.roundTwo(t, nonces, []byte("test message"), commitments)

	for _, proof := range [][]byte{nil, []byte("invalid proof")} {
		if err := authenticator.AuthenticateCommitment(1, commitments[0], proof); err != nil {
			t.Errorf("Commitment with proof %q was rejected: %v", proof, err)
		}
		if err := authenticator.AuthenticateSignatureShare(1, shares[0], proof); err != nil {
			t.Errorf("Signature share with proof %q was rejected: %v", proof, err)
		}
	}
}
