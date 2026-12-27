package signer_test

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers/testutil"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
	"github.com/jeremyhahn/go-frost/pkg/signer"
)

// The functions between the two markers are copies of the examples in doc.go.
// TestDocExamplesMatch fails when the two differ.

// begin doc examples

// signCommitment runs on the participant, which already has its signer.
func signCommitment(s signer.Signer, commitment frost.SigningCommitments) ([]byte, error) {
	return security.SignCommitmentWithSigner(commitment.Identifier, commitment, s)
}

// checkCommitment runs on the receiver. publicKeys holds the participants'
// public keys that the receiver already trusts. peer is the identifier that
// belongs to the authenticated connection.
func checkCommitment(
	publicKeys map[frost.Identifier]ed25519.PublicKey,
	peer frost.Identifier,
	commitment frost.SigningCommitments,
	proof []byte,
) error {
	if commitment.Identifier != peer {
		return fmt.Errorf("commitment from participant %d names participant %d", peer, commitment.Identifier)
	}
	authenticator := security.NewEd25519Authenticator(publicKeys)
	return authenticator.AuthenticateCommitment(peer, commitment, proof)
}

// newTestSigners creates the private keys of all n participants. Tests only.
func newTestSigners(n uint32) (*signer.MultiSigner, *security.Ed25519Authenticator, error) {
	// Add a signer for each participant
	multiSigner := signer.NewMultiSigner()
	for i := uint32(1); i <= n; i++ {
		s, err := signer.GenerateEd25519Signer()
		if err != nil {
			return nil, nil, err
		}
		multiSigner.AddSigner(i, s)
	}

	// Get all public keys. The authenticator needs frost.Identifier keys.
	publicKeys := make(map[frost.Identifier]ed25519.PublicKey)
	for id, pub := range multiSigner.Ed25519PublicKeys() {
		publicKeys[frost.Identifier(id)] = pub
	}
	return multiSigner, security.NewEd25519Authenticator(publicKeys), nil
}

// end doc examples

func newCommitment(t *testing.T, id frost.Identifier) frost.SigningCommitments {
	t.Helper()
	grp := testutil.NewMockCiphersuite().Group()
	hiding, err := grp.RandomScalar()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := grp.RandomScalar()
	if err != nil {
		t.Fatal(err)
	}
	return frost.SigningCommitments{
		Identifier:             id,
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}
}

func TestDocExample_CheckCommitment(t *testing.T) {
	signers, _, err := newTestSigners(2)
	if err != nil {
		t.Fatal(err)
	}
	// The receiver gets only the public keys.
	publicKeys := make(map[frost.Identifier]ed25519.PublicKey)
	for id, pub := range signers.Ed25519PublicKeys() {
		publicKeys[frost.Identifier(id)] = pub
	}

	commitment := newCommitment(t, 1)
	proof, err := signCommitment(signers.GetSigner(1), commitment)
	if err != nil {
		t.Fatal(err)
	}

	if err := checkCommitment(publicKeys, 1, commitment, proof); err != nil {
		t.Errorf("commitment on its own connection rejected: %v", err)
	}
	if err := checkCommitment(publicKeys, 2, commitment, proof); err == nil {
		t.Error("commitment of participant 1 accepted on the connection of participant 2")
	}

	renamed := commitment
	renamed.Identifier = 2
	if err := checkCommitment(publicKeys, 2, renamed, proof); !errors.Is(err, security.ErrAuthenticationFailed) {
		t.Errorf("proof of participant 1 for participant 2: got %v, want ErrAuthenticationFailed", err)
	}
}

func TestDocExample_NewTestSigners(t *testing.T) {
	signers, authenticator, err := newTestSigners(3)
	if err != nil {
		t.Fatal(err)
	}
	for id := uint32(1); id <= 3; id++ {
		commitment := newCommitment(t, frost.Identifier(id))
		proof, err := signCommitment(signers.GetSigner(id), commitment)
		if err != nil {
			t.Fatal(err)
		}
		if err := authenticator.AuthenticateCommitment(frost.Identifier(id), commitment, proof); err != nil {
			t.Errorf("participant %d rejected: %v", id, err)
		}
	}
	if signers.GetSigner(4) != nil {
		t.Error("GetSigner returned a signer for an unknown participant")
	}
}

func TestDocExamplesMatch(t *testing.T) {
	src, err := os.ReadFile("doc_test.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}

	_, examples, _ := strings.Cut(string(src), "\n// begin doc examples\n")
	examples, _, found := strings.Cut(examples, "\n// end doc examples\n")
	if !found {
		t.Fatal("markers not found in doc_test.go")
	}

	var docLines []string
	for _, line := range strings.Split(string(doc), "\n") {
		docLines = append(docLines, strings.TrimSpace(strings.TrimPrefix(line, "//")))
	}
	docText := strings.Join(docLines, "\n")

	for _, example := range strings.Split(strings.TrimSpace(examples), "\n}\n") {
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(example), "\n") {
			lines = append(lines, strings.TrimSpace(line))
		}
		if !strings.Contains(docText, strings.Join(lines, "\n")) {
			t.Errorf("doc.go does not contain this example:\n%s", example)
		}
	}
}
