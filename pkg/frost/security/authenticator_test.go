// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package security

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers/testutil"
)

// TestNoOpAuthenticator_AlwaysSucceeds tests that NoOpAuthenticator accepts all inputs.
func TestNoOpAuthenticator_AlwaysSucceeds(t *testing.T) {
	auth := NewNoOpAuthenticator()
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()

	// Create test commitment
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Test with nil proof
	err := auth.AuthenticateCommitment(frost.Identifier(1), commitment, nil)
	if err != nil {
		t.Errorf("NoOpAuthenticator should accept nil proof, got error: %v", err)
	}

	// Test with empty proof
	err = auth.AuthenticateCommitment(frost.Identifier(1), commitment, []byte{})
	if err != nil {
		t.Errorf("NoOpAuthenticator should accept empty proof, got error: %v", err)
	}

	// Test with random proof
	randomProof := make([]byte, 64)
	rand.Read(randomProof)
	err = auth.AuthenticateCommitment(frost.Identifier(1), commitment, randomProof)
	if err != nil {
		t.Errorf("NoOpAuthenticator should accept random proof, got error: %v", err)
	}
}

// TestNoOpAuthenticator_SignatureShareAlwaysSucceeds tests NoOpAuthenticator for signature shares.
func TestNoOpAuthenticator_SignatureShareAlwaysSucceeds(t *testing.T) {
	auth := NewNoOpAuthenticator()
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()

	// Create test signature share
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: sig,
	}

	// Test with various proofs
	testCases := []struct {
		name  string
		proof []byte
	}{
		{"nil proof", nil},
		{"empty proof", []byte{}},
		{"random proof", make([]byte, 64)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.proof) > 0 {
				rand.Read(tc.proof)
			}
			err := auth.AuthenticateSignatureShare(frost.Identifier(1), share, tc.proof)
			if err != nil {
				t.Errorf("NoOpAuthenticator should always succeed, got error: %v", err)
			}
		})
	}
}

// TestEd25519Authenticator_CommitmentSuccess tests successful commitment authentication.
func TestEd25519Authenticator_CommitmentSuccess(t *testing.T) {
	// Generate Ed25519 keypair
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Create authenticator
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create test commitment
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Sign commitment
	signature, err := SignCommitment(frost.Identifier(1), commitment, privKey)
	if err != nil {
		t.Fatalf("Failed to sign commitment: %v", err)
	}

	// Authenticate should succeed
	err = auth.AuthenticateCommitment(frost.Identifier(1), commitment, signature)
	if err != nil {
		t.Errorf("Expected successful authentication, got error: %v", err)
	}
}

// TestEd25519Authenticator_CommitmentInvalidSignature tests rejection of invalid signatures.
func TestEd25519Authenticator_CommitmentInvalidSignature(t *testing.T) {
	// Generate Ed25519 keypair
	pubKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Create authenticator
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create test commitment
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Create invalid signature (random bytes)
	invalidSignature := make([]byte, ed25519.SignatureSize)
	rand.Read(invalidSignature)

	// Authenticate should fail
	err = auth.AuthenticateCommitment(frost.Identifier(1), commitment, invalidSignature)
	if err == nil {
		t.Error("Expected authentication failure for invalid signature")
	}
	if err != nil && !errors.Is(err, ErrAuthenticationFailed) {
		t.Errorf("Expected ErrAuthenticationFailed, got: %v", err)
	}
}

// TestEd25519Authenticator_CommitmentUnknownParticipant tests rejection of unknown participants.
func TestEd25519Authenticator_CommitmentUnknownParticipant(t *testing.T) {
	// Create empty authenticator (no registered participants)
	auth := NewEd25519Authenticator(make(map[frost.Identifier]ed25519.PublicKey))

	// Create test commitment
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(99),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Authenticate should fail (unknown participant)
	err := auth.AuthenticateCommitment(frost.Identifier(99), commitment, []byte{})
	if err == nil {
		t.Error("Expected authentication failure for unknown participant")
	}
}

// TestEd25519Authenticator_CommitmentWrongSigner tests rejection when signed by different participant.
func TestEd25519Authenticator_CommitmentWrongSigner(t *testing.T) {
	// Generate two keypairs
	pubKey1, privKey1, _ := ed25519.GenerateKey(rand.Reader)
	pubKey2, _, _ := ed25519.GenerateKey(rand.Reader)

	// Create authenticator with both public keys
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey1,
		frost.Identifier(2): pubKey2,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create commitment for participant 2
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(2),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Sign with participant 1's key (wrong signer!)
	signature, _ := SignCommitment(frost.Identifier(2), commitment, privKey1)

	// Authenticate should fail (signature from wrong participant)
	err := auth.AuthenticateCommitment(frost.Identifier(2), commitment, signature)
	if err == nil {
		t.Error("Expected authentication failure when signed by wrong participant")
	}
}

// TestEd25519Authenticator_SignatureShareSuccess tests successful signature share authentication.
func TestEd25519Authenticator_SignatureShareSuccess(t *testing.T) {
	// Generate Ed25519 keypair
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Create authenticator
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create test signature share
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: sig,
	}

	// Sign signature share
	signature, err := SignSignatureShare(frost.Identifier(1), share, privKey)
	if err != nil {
		t.Fatalf("Failed to sign signature share: %v", err)
	}

	// Authenticate should succeed
	err = auth.AuthenticateSignatureShare(frost.Identifier(1), share, signature)
	if err != nil {
		t.Errorf("Expected successful authentication, got error: %v", err)
	}
}

// TestEd25519Authenticator_SignatureShareInvalidSignature tests rejection of invalid signatures.
func TestEd25519Authenticator_SignatureShareInvalidSignature(t *testing.T) {
	// Generate Ed25519 keypair
	pubKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Create authenticator
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create test signature share
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: sig,
	}

	// Create invalid signature
	invalidSignature := make([]byte, ed25519.SignatureSize)
	rand.Read(invalidSignature)

	// Authenticate should fail
	err = auth.AuthenticateSignatureShare(frost.Identifier(1), share, invalidSignature)
	if err == nil {
		t.Error("Expected authentication failure for invalid signature")
	}
}

// TestEd25519Authenticator_SignatureShareUnknownParticipant tests rejection of unknown participants.
func TestEd25519Authenticator_SignatureShareUnknownParticipant(t *testing.T) {
	// Create empty authenticator
	auth := NewEd25519Authenticator(make(map[frost.Identifier]ed25519.PublicKey))

	// Create test signature share
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(99),
		SignatureShare: sig,
	}

	// Authenticate should fail
	err := auth.AuthenticateSignatureShare(frost.Identifier(99), share, []byte{})
	if err == nil {
		t.Error("Expected authentication failure for unknown participant")
	}
}

// TestEd25519Authenticator_AddRemovePublicKey tests key management functions.
func TestEd25519Authenticator_AddRemovePublicKey(t *testing.T) {
	auth := NewEd25519Authenticator(make(map[frost.Identifier]ed25519.PublicKey))

	// Initially no participants
	if auth.ParticipantCount() != 0 {
		t.Errorf("Expected 0 participants, got %d", auth.ParticipantCount())
	}

	// Add participant
	pubKey1, _, _ := ed25519.GenerateKey(rand.Reader)
	auth.AddPublicKey(frost.Identifier(1), pubKey1)

	if auth.ParticipantCount() != 1 {
		t.Errorf("Expected 1 participant, got %d", auth.ParticipantCount())
	}

	// Get public key
	retrieved := auth.GetPublicKey(frost.Identifier(1))
	if !ed25519PublicKeysEqual(retrieved, pubKey1) {
		t.Error("Retrieved public key doesn't match")
	}

	// Add another participant
	pubKey2, _, _ := ed25519.GenerateKey(rand.Reader)
	auth.AddPublicKey(frost.Identifier(2), pubKey2)

	if auth.ParticipantCount() != 2 {
		t.Errorf("Expected 2 participants, got %d", auth.ParticipantCount())
	}

	// Remove participant
	auth.RemovePublicKey(frost.Identifier(1))

	if auth.ParticipantCount() != 1 {
		t.Errorf("Expected 1 participant after removal, got %d", auth.ParticipantCount())
	}

	// Get removed participant's key (should be nil)
	retrieved = auth.GetPublicKey(frost.Identifier(1))
	if retrieved != nil {
		t.Error("Expected nil for removed participant's public key")
	}
}

// TestEd25519Authenticator_UpdatePublicKey tests updating an existing participant's key.
func TestEd25519Authenticator_UpdatePublicKey(t *testing.T) {
	pubKey1, _, _ := ed25519.GenerateKey(rand.Reader)
	auth := NewEd25519Authenticator(map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey1,
	})

	// Update with new key
	pubKey2, _, _ := ed25519.GenerateKey(rand.Reader)
	auth.AddPublicKey(frost.Identifier(1), pubKey2)

	// Should still have 1 participant
	if auth.ParticipantCount() != 1 {
		t.Errorf("Expected 1 participant after update, got %d", auth.ParticipantCount())
	}

	// Retrieved key should be the new one
	retrieved := auth.GetPublicKey(frost.Identifier(1))
	if !ed25519PublicKeysEqual(retrieved, pubKey2) {
		t.Error("Retrieved key doesn't match updated key")
	}
}

// TestSignCommitment_InvalidPrivateKey tests error handling for invalid private keys.
func TestSignCommitment_InvalidPrivateKey(t *testing.T) {
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Test with wrong size private key
	invalidKey := make([]byte, 16) // Too short
	_, err := SignCommitment(frost.Identifier(1), commitment, invalidKey)
	if err == nil {
		t.Error("Expected error for invalid private key size")
	}
}

// TestSignSignatureShare_InvalidPrivateKey tests error handling for invalid private keys.
func TestSignSignatureShare_InvalidPrivateKey(t *testing.T) {
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: sig,
	}

	// Test with wrong size private key
	invalidKey := make([]byte, 32) // Wrong size
	_, err := SignSignatureShare(frost.Identifier(1), share, invalidKey)
	if err == nil {
		t.Error("Expected error for invalid private key size")
	}
}

// TestEd25519Authenticator_MultipleParticipants tests authentication with multiple participants.
func TestEd25519Authenticator_MultipleParticipants(t *testing.T) {
	// Generate 3 keypairs
	pubKey1, privKey1, _ := ed25519.GenerateKey(rand.Reader)
	pubKey2, privKey2, _ := ed25519.GenerateKey(rand.Reader)
	pubKey3, privKey3, _ := ed25519.GenerateKey(rand.Reader)

	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey1,
		frost.Identifier(2): pubKey2,
		frost.Identifier(3): pubKey3,
	}
	auth := NewEd25519Authenticator(publicKeys)

	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()

	// Create and authenticate commitments for each participant
	for i := 1; i <= 3; i++ {
		var privKey ed25519.PrivateKey
		switch i {
		case 1:
			privKey = privKey1
		case 2:
			privKey = privKey2
		case 3:
			privKey = privKey3
		}

		hiding, _ := grp.RandomScalar()
		binding, _ := grp.RandomScalar()
		commitment := frost.SigningCommitments{
			Identifier:             frost.Identifier(i),
			HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
			BindingNonceCommitment: grp.ScalarBaseMult(binding),
		}

		signature, _ := SignCommitment(frost.Identifier(i), commitment, privKey)
		err := auth.AuthenticateCommitment(frost.Identifier(i), commitment, signature)
		if err != nil {
			t.Errorf("Participant %d authentication failed: %v", i, err)
		}
	}
}

// TestEd25519Authenticator_MessageTampering tests detection of tampered messages.
func TestEd25519Authenticator_MessageTampering(t *testing.T) {
	pubKey, privKey, _ := ed25519.GenerateKey(rand.Reader)
	auth := NewEd25519Authenticator(map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	})

	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Sign original commitment
	signature, _ := SignCommitment(frost.Identifier(1), commitment, privKey)

	// Tamper with commitment (change hiding nonce)
	tamperedHiding, _ := grp.RandomScalar()
	tamperedCommitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(tamperedHiding),
		BindingNonceCommitment: commitment.BindingNonceCommitment,
	}

	// Authentication should fail (message was tampered)
	err := auth.AuthenticateCommitment(frost.Identifier(1), tamperedCommitment, signature)
	if err == nil {
		t.Error("Expected authentication failure for tampered message")
	}
}

// Helper function to compare Ed25519 public keys
func ed25519PublicKeysEqual(a, b ed25519.PublicKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mockCryptoSigner implements crypto.Signer for testing
type mockCryptoSigner struct {
	pubKey  ed25519.PublicKey
	privKey ed25519.PrivateKey
}

func (m *mockCryptoSigner) Public() crypto.PublicKey {
	return m.pubKey
}

func (m *mockCryptoSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return ed25519.Sign(m.privKey, digest), nil
}

// TestSignCommitmentWithSigner tests signing commitments using a crypto.Signer
func TestSignCommitmentWithSigner(t *testing.T) {
	// Generate Ed25519 keypair
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Create mock signer
	signer := &mockCryptoSigner{pubKey: pubKey, privKey: privKey}

	// Create authenticator
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create test commitment
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	// Sign commitment using the signer
	signature, err := SignCommitmentWithSigner(frost.Identifier(1), commitment, signer)
	if err != nil {
		t.Fatalf("SignCommitmentWithSigner failed: %v", err)
	}

	// Verify the signature with the authenticator
	err = auth.AuthenticateCommitment(frost.Identifier(1), commitment, signature)
	if err != nil {
		t.Errorf("Authentication failed: %v", err)
	}
}

// TestSignSignatureShareWithSigner tests signing signature shares using a crypto.Signer
func TestSignSignatureShareWithSigner(t *testing.T) {
	// Generate Ed25519 keypair
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key: %v", err)
	}

	// Create mock signer
	signer := &mockCryptoSigner{pubKey: pubKey, privKey: privKey}

	// Create authenticator
	publicKeys := map[frost.Identifier]ed25519.PublicKey{
		frost.Identifier(1): pubKey,
	}
	auth := NewEd25519Authenticator(publicKeys)

	// Create test signature share
	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: sig,
	}

	// Sign signature share using the signer
	signature, err := SignSignatureShareWithSigner(frost.Identifier(1), share, signer)
	if err != nil {
		t.Fatalf("SignSignatureShareWithSigner failed: %v", err)
	}

	// Verify the signature with the authenticator
	err = auth.AuthenticateSignatureShare(frost.Identifier(1), share, signature)
	if err != nil {
		t.Errorf("Authentication failed: %v", err)
	}
}

// failingSigner is a crypto.Signer that always fails
type failingSigner struct {
	pubKey ed25519.PublicKey
}

func (f *failingSigner) Public() crypto.PublicKey {
	return f.pubKey
}

func (f *failingSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signing failed")
}

// TestSignCommitmentWithSigner_Error tests error handling for signing failures
func TestSignCommitmentWithSigner_Error(t *testing.T) {
	pubKey, _, _ := ed25519.GenerateKey(rand.Reader)
	signer := &failingSigner{pubKey: pubKey}

	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	hiding, _ := grp.RandomScalar()
	binding, _ := grp.RandomScalar()
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
		BindingNonceCommitment: grp.ScalarBaseMult(binding),
	}

	_, err := SignCommitmentWithSigner(frost.Identifier(1), commitment, signer)
	if err == nil {
		t.Error("Expected error for failing signer")
	}
}

// TestSignSignatureShareWithSigner_Error tests error handling for signing failures
func TestSignSignatureShareWithSigner_Error(t *testing.T) {
	pubKey, _, _ := ed25519.GenerateKey(rand.Reader)
	signer := &failingSigner{pubKey: pubKey}

	suite := testutil.NewMockCiphersuite()
	grp := suite.Group()
	sig, _ := grp.RandomScalar()
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: sig,
	}

	_, err := SignSignatureShareWithSigner(frost.Identifier(1), share, signer)
	if err == nil {
		t.Error("Expected error for failing signer")
	}
}

// fixedElement is a group element with a fixed encoding.
type fixedElement struct {
	group.Element
	encoding []byte
}

func (e fixedElement) Bytes() []byte { return e.encoding }

// fixedScalar is a scalar with a fixed encoding.
type fixedScalar struct {
	group.Scalar
	encoding []byte
}

func (s fixedScalar) Bytes() []byte { return s.encoding }

// recordingSigner keeps the arguments of the last Sign call.
type recordingSigner struct {
	rand    io.Reader
	message []byte
	opts    crypto.SignerOpts
	err     error
}

func (r *recordingSigner) Public() crypto.PublicKey { return nil }

func (r *recordingSigner) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.rand, r.message, r.opts = rand, message, opts
	return []byte("signature"), r.err
}

// signedMessageCase is one signed message type with fixed inputs.
type signedMessageCase struct {
	name string
	// message is the exact byte string that is signed for signedMessageID.
	message        []byte
	verifyFailure  string
	signerFailure  string
	sign           func(key ed25519.PrivateKey) ([]byte, error)
	signWithSigner func(signer crypto.Signer) ([]byte, error)
	authenticate   func(auth *Ed25519Authenticator, proof []byte) error
	// signEmpty and authenticateEmpty pass a message without any value, which
	// cannot be serialized.
	signEmpty         func(key ed25519.PrivateKey) ([]byte, error)
	authenticateEmpty func(auth *Ed25519Authenticator) error
}

// signedMessageID has a different value in each of its four bytes.
const signedMessageID = frost.Identifier(0x04030201)

func signedMessageCases() []signedMessageCase {
	commitment := frost.SigningCommitments{
		Identifier:             frost.Identifier(9),
		HidingNonceCommitment:  fixedElement{encoding: []byte{0xa1, 0xa2, 0xa3}},
		BindingNonceCommitment: fixedElement{encoding: []byte{0xb1, 0xb2}},
	}
	share := frost.SignatureShare{
		Identifier:     frost.Identifier(9),
		SignatureShare: fixedScalar{encoding: []byte{0xc1, 0xc2, 0xc3}},
	}

	return []signedMessageCase{
		{
			name:          "commitment",
			message:       []byte{0x01, 0x02, 0x03, 0x04, 0xa1, 0xa2, 0xa3, 0xb1, 0xb2},
			verifyFailure: "participant 67305985: commitment signature verification failed: participant authentication failed",
			signerFailure: "failed to sign commitment: signer unavailable",
			sign: func(key ed25519.PrivateKey) ([]byte, error) {
				return SignCommitment(signedMessageID, commitment, key)
			},
			signWithSigner: func(signer crypto.Signer) ([]byte, error) {
				return SignCommitmentWithSigner(signedMessageID, commitment, signer)
			},
			authenticate: func(auth *Ed25519Authenticator, proof []byte) error {
				return auth.AuthenticateCommitment(signedMessageID, commitment, proof)
			},
			signEmpty: func(key ed25519.PrivateKey) ([]byte, error) {
				return SignCommitment(signedMessageID, frost.SigningCommitments{}, key)
			},
			authenticateEmpty: func(auth *Ed25519Authenticator) error {
				return auth.AuthenticateCommitment(signedMessageID, frost.SigningCommitments{}, nil)
			},
		},
		{
			name:          "signature share",
			message:       []byte{0x01, 0x02, 0x03, 0x04, 0xc1, 0xc2, 0xc3},
			verifyFailure: "participant 67305985: signature share signature verification failed: participant authentication failed",
			signerFailure: "failed to sign signature share: signer unavailable",
			sign: func(key ed25519.PrivateKey) ([]byte, error) {
				return SignSignatureShare(signedMessageID, share, key)
			},
			signWithSigner: func(signer crypto.Signer) ([]byte, error) {
				return SignSignatureShareWithSigner(signedMessageID, share, signer)
			},
			authenticate: func(auth *Ed25519Authenticator, proof []byte) error {
				return auth.AuthenticateSignatureShare(signedMessageID, share, proof)
			},
			signEmpty: func(key ed25519.PrivateKey) ([]byte, error) {
				return SignSignatureShare(signedMessageID, frost.SignatureShare{}, key)
			},
			authenticateEmpty: func(auth *Ed25519Authenticator) error {
				return auth.AuthenticateSignatureShare(signedMessageID, frost.SignatureShare{}, nil)
			},
		},
	}
}

// TestSignedMessageBytes pins the bytes that are signed and verified.
func TestSignedMessageBytes(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	auth := NewEd25519Authenticator(map[frost.Identifier]ed25519.PublicKey{
		signedMessageID: key.Public().(ed25519.PublicKey),
	})

	for _, tc := range signedMessageCases() {
		t.Run(tc.name, func(t *testing.T) {
			want := ed25519.Sign(key, tc.message)

			proof, err := tc.sign(key)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if !bytes.Equal(proof, want) {
				t.Errorf("proof = %x, want %x", proof, want)
			}
			if err := tc.authenticate(auth, want); err != nil {
				t.Errorf("authenticate: %v", err)
			}

			signer := &recordingSigner{}
			proof, err = tc.signWithSigner(signer)
			if err != nil {
				t.Fatalf("sign with signer: %v", err)
			}
			if string(proof) != "signature" {
				t.Errorf("proof = %q, want the signer's return value", proof)
			}
			if !bytes.Equal(signer.message, tc.message) {
				t.Errorf("signer message = %x, want %x", signer.message, tc.message)
			}
			if signer.rand != nil || signer.opts != crypto.Hash(0) {
				t.Errorf("signer rand, opts = %v, %v, want nil, crypto.Hash(0)", signer.rand, signer.opts)
			}
		})
	}
}

// TestSignedMessageErrors pins the error values and texts, and that the key is
// checked before the message is serialized.
func TestSignedMessageErrors(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	auth := NewEd25519Authenticator(map[frost.Identifier]ed25519.PublicKey{
		signedMessageID: key.Public().(ed25519.PublicKey),
	})
	noKeys := NewEd25519Authenticator(nil)
	errSigner := errors.New("signer unavailable")

	for _, tc := range signedMessageCases() {
		t.Run(tc.name, func(t *testing.T) {
			check := func(step string, err, wantIs error, wantText string) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: expected an error", step)
				}
				if wantIs != nil && !errors.Is(err, wantIs) {
					t.Errorf("%s: error %v does not wrap %v", step, err, wantIs)
				}
				if err.Error() != wantText {
					t.Errorf("%s: error = %q, want %q", step, err, wantText)
				}
			}

			err := tc.authenticate(auth, make([]byte, ed25519.SignatureSize))
			check("wrong proof", err, ErrAuthenticationFailed, tc.verifyFailure)
			var participantErr *frost.ParticipantError
			if !errors.As(err, &participantErr) || participantErr.Identifier != signedMessageID {
				t.Errorf("wrong proof: error %v does not name participant %d", err, signedMessageID)
			}

			check("unknown participant", tc.authenticateEmpty(noKeys), ErrAuthenticationFailed,
				"participant 67305985: public key not found: participant authentication failed")

			proof, err := tc.signEmpty(make([]byte, 16))
			check("short key", err, nil, "invalid private key size: expected 64, got 16")
			if proof != nil {
				t.Errorf("short key: proof = %x, want nil", proof)
			}

			proof, err = tc.signWithSigner(&recordingSigner{err: errSigner})
			check("failing signer", err, errSigner, tc.signerFailure)
			if proof != nil {
				t.Errorf("failing signer: proof = %x, want nil", proof)
			}
		})
	}
}
