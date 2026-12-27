package signing

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
)

func TestCheaterDetectionStrategy_Constants(t *testing.T) {
	// Verify the strategy constants exist
	if CheaterDetectionDisabled != 0 {
		t.Error("CheaterDetectionDisabled should be 0")
	}
	if CheaterDetectionFirstCheater != 1 {
		t.Error("CheaterDetectionFirstCheater should be 1")
	}
	if CheaterDetectionAllCheaters != 2 {
		t.Error("CheaterDetectionAllCheaters should be 2")
	}
}

func TestCheaterDetectionStrategy_String(t *testing.T) {
	tests := []struct {
		strategy CheaterDetectionStrategy
		expected string
	}{
		{CheaterDetectionDisabled, "Disabled"},
		{CheaterDetectionFirstCheater, "FirstCheater"},
		{CheaterDetectionAllCheaters, "AllCheaters"},
		{CheaterDetectionStrategy(99), "Unknown"},
	}

	for _, tt := range tests {
		result := tt.strategy.String()
		if result != tt.expected {
			t.Errorf("String() for %d: expected %q, got %q", tt.strategy, tt.expected, result)
		}
	}
}

func TestAggregateWithStrategy_DisabledStrategy(t *testing.T) {
	suite := ristretto255_sha512.New()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create participants
	participants := make([]Participant, 2)
	for i := 0; i < 2; i++ {
		participants[i] = NewParticipant(*keyPackages[i], suite)
	}

	// Round 1
	noncesList := make([]frost.SigningNonces, 2)
	commitmentList := make(frost.CommitmentList, 2)

	for i, p := range participants {
		nonces, commitments, err := p.RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		noncesList[i] = nonces
		commitmentList[i] = commitments
	}

	msg := []byte("test message")

	// Round 2
	signatureShares := make([]frost.SignatureShare, 2)
	for i, p := range participants {
		share, err := p.RoundTwo(noncesList[i], msg, commitmentList)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		signatureShares[i] = share
	}

	// Aggregate with disabled strategy (no verification of shares)
	signature, err := AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		msg,
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionDisabled,
		suite,
		2,
	)
	if err != nil {
		t.Fatalf("AggregateWithStrategy failed: %v", err)
	}

	// Verify the signature
	agg := NewAggregator(suite, 2)
	err = agg.Verify(msg, signature, groupPublicKey)
	if err != nil {
		t.Errorf("Signature verification failed: %v", err)
	}
}

func TestAggregateWithStrategy_InvalidShare_FirstCheater(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create participants
	participants := make([]Participant, 2)
	for i := 0; i < 2; i++ {
		participants[i] = NewParticipant(*keyPackages[i], suite)
	}

	// Round 1
	noncesList := make([]frost.SigningNonces, 2)
	commitmentList := make(frost.CommitmentList, 2)

	for i, p := range participants {
		nonces, commitments, err := p.RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		noncesList[i] = nonces
		commitmentList[i] = commitments
	}

	msg := []byte("test message")

	// Round 2 - but corrupt the first participant's share
	signatureShares := make([]frost.SignatureShare, 2)
	for i, p := range participants {
		share, err := p.RoundTwo(noncesList[i], msg, commitmentList)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		signatureShares[i] = share
	}

	// Corrupt first share
	badScalar, _ := grp.RandomScalar()
	signatureShares[0].SignatureShare = badScalar

	// Aggregate with FirstCheater strategy
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		msg,
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionFirstCheater,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for invalid share")
	}

	// Check that culprits can be extracted
	culprits := frost.GetCulprits(err)
	if len(culprits) != 1 {
		t.Errorf("Expected 1 culprit, got %d", len(culprits))
	}

	if culprits[0] != keyPackages[0].Identifier {
		t.Errorf("Expected culprit %d, got %d", keyPackages[0].Identifier, culprits[0])
	}
}

func TestAggregateWithStrategy_InvalidShare_AllCheaters(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create participants
	participants := make([]Participant, 2)
	for i := 0; i < 2; i++ {
		participants[i] = NewParticipant(*keyPackages[i], suite)
	}

	// Round 1
	noncesList := make([]frost.SigningNonces, 2)
	commitmentList := make(frost.CommitmentList, 2)

	for i, p := range participants {
		nonces, commitments, err := p.RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		noncesList[i] = nonces
		commitmentList[i] = commitments
	}

	msg := []byte("test message")

	// Round 2 - corrupt both participants' shares
	signatureShares := make([]frost.SignatureShare, 2)
	for i, p := range participants {
		share, err := p.RoundTwo(noncesList[i], msg, commitmentList)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		signatureShares[i] = share
	}

	// Corrupt both shares
	badScalar1, _ := grp.RandomScalar()
	badScalar2, _ := grp.RandomScalar()
	signatureShares[0].SignatureShare = badScalar1
	signatureShares[1].SignatureShare = badScalar2

	// Aggregate with AllCheaters strategy
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		msg,
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for invalid shares")
	}

	// Check that both culprits are identified
	culprits := frost.GetCulprits(err)
	if len(culprits) != 2 {
		t.Errorf("Expected 2 culprits, got %d", len(culprits))
	}
}

func TestSignatureShareError_Culprits(t *testing.T) {
	culprits := []frost.Identifier{1, 2, 3}

	err := frost.NewSignatureShareError(culprits, "test reason", frost.ErrInvalidSignatureShare)

	extractedCulprits := err.Culprits()
	if len(extractedCulprits) != 3 {
		t.Errorf("Expected 3 culprits, got %d", len(extractedCulprits))
	}

	for i, c := range extractedCulprits {
		if c != culprits[i] {
			t.Errorf("Culprit %d mismatch: expected %d, got %d", i, culprits[i], c)
		}
	}
}

func TestGetCulprits_NonCulpritError(t *testing.T) {
	// Test with a regular error that doesn't implement CulpritError
	regularErr := errors.New("regular error")
	culprits := frost.GetCulprits(regularErr)

	if culprits != nil {
		t.Error("GetCulprits should return nil for non-CulpritError")
	}
}

func TestGetCulprits_NilError(t *testing.T) {
	culprits := frost.GetCulprits(nil)
	if culprits != nil {
		t.Error("GetCulprits should return nil for nil error")
	}
}

func TestProofOfKnowledgeError_Culprits(t *testing.T) {
	identifier := frost.Identifier(42)
	err := frost.NewProofOfKnowledgeError(identifier, "invalid proof", frost.ErrInvalidParameters)

	culprits := err.Culprits()
	if len(culprits) != 1 {
		t.Errorf("Expected 1 culprit, got %d", len(culprits))
	}

	if culprits[0] != identifier {
		t.Errorf("Expected culprit %d, got %d", identifier, culprits[0])
	}
}

func TestSecretShareError_Culprits(t *testing.T) {
	identifier := frost.Identifier(99)
	err := frost.NewSecretShareError(identifier, "invalid share", frost.ErrInvalidKeyShare)

	culprits := err.Culprits()
	if len(culprits) != 1 {
		t.Errorf("Expected 1 culprit, got %d", len(culprits))
	}

	if culprits[0] != identifier {
		t.Errorf("Expected culprit %d, got %d", identifier, culprits[0])
	}
}

func TestErrorMessages(t *testing.T) {
	// Test SignatureShareError message
	ssErr := frost.NewSignatureShareError([]frost.Identifier{1, 2}, "test reason", nil)
	if ssErr.Error() == "" {
		t.Error("SignatureShareError should have an error message")
	}

	// Test ProofOfKnowledgeError message
	pokErr := frost.NewProofOfKnowledgeError(1, "invalid proof", nil)
	if pokErr.Error() == "" {
		t.Error("ProofOfKnowledgeError should have an error message")
	}

	// Test SecretShareError message
	secErr := frost.NewSecretShareError(1, "invalid share", nil)
	if secErr.Error() == "" {
		t.Error("SecretShareError should have an error message")
	}
}

func TestErrorUnwrap(t *testing.T) {
	wrappedErr := frost.ErrInvalidSignatureShare

	ssErr := frost.NewSignatureShareError([]frost.Identifier{1}, "test", wrappedErr)

	// Check that Unwrap returns the wrapped error
	if !errors.Is(ssErr, wrappedErr) {
		t.Error("SignatureShareError should wrap the underlying error")
	}
}

func TestSignatureShareError_AddCulprit(t *testing.T) {
	err := frost.NewSignatureShareError([]frost.Identifier{1}, "test", nil)

	// Add another culprit
	err = err.AddCulprit(2)

	culprits := err.Culprits()
	if len(culprits) != 2 {
		t.Errorf("Expected 2 culprits after AddCulprit, got %d", len(culprits))
	}
}

func TestParticipantError_Culprits(t *testing.T) {
	err := frost.NewParticipantError(42, "test error", nil)

	culprits := err.Culprits()
	if len(culprits) != 1 {
		t.Errorf("Expected 1 culprit, got %d", len(culprits))
	}

	if culprits[0] != 42 {
		t.Errorf("Expected culprit 42, got %d", culprits[0])
	}
}

func TestAggregateWithStrategy_UnknownStrategy(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate minimal test data
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey
	commitmentList := make(frost.CommitmentList, 2)
	signatureShares := make([]frost.SignatureShare, 2)

	// Create minimal commitments
	for i := 0; i < 2; i++ {
		hidingNonce, _ := grp.RandomScalar()
		bindingNonce, _ := grp.RandomScalar()
		commitmentList[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(i + 1),
			HidingNonceCommitment:  grp.ScalarBaseMult(hidingNonce),
			BindingNonceCommitment: grp.ScalarBaseMult(bindingNonce),
		}
		share, _ := grp.RandomScalar()
		signatureShares[i] = frost.SignatureShare{
			Identifier:     frost.Identifier(i + 1),
			SignatureShare: share,
		}
	}

	// Test with unknown strategy value
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		[]byte("test"),
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionStrategy(99), // Unknown strategy
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for unknown strategy")
	}
}

func TestAggregateWithStrategy_AllCheaters_NilGroupPublicKey(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate minimal test data
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, _, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	commitmentList := make(frost.CommitmentList, 2)
	signatureShares := make([]frost.SignatureShare, 2)

	for i := 0; i < 2; i++ {
		hidingNonce, _ := grp.RandomScalar()
		bindingNonce, _ := grp.RandomScalar()
		commitmentList[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(i + 1),
			HidingNonceCommitment:  grp.ScalarBaseMult(hidingNonce),
			BindingNonceCommitment: grp.ScalarBaseMult(bindingNonce),
		}
		share, _ := grp.RandomScalar()
		signatureShares[i] = frost.SignatureShare{
			Identifier:     frost.Identifier(i + 1),
			SignatureShare: share,
		}
	}

	// Test with nil group public key
	_, err = AggregateWithStrategy(
		nil, // nil group public key
		commitmentList,
		[]byte("test"),
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for nil group public key")
	}
}

func TestAggregateWithStrategy_AllCheaters_EmptyVerificationShares(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate minimal test data
	identifiers := []frost.Identifier{1, 2, 3}
	_, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey
	commitmentList := make(frost.CommitmentList, 2)
	signatureShares := make([]frost.SignatureShare, 2)

	for i := 0; i < 2; i++ {
		hidingNonce, _ := grp.RandomScalar()
		bindingNonce, _ := grp.RandomScalar()
		commitmentList[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(i + 1),
			HidingNonceCommitment:  grp.ScalarBaseMult(hidingNonce),
			BindingNonceCommitment: grp.ScalarBaseMult(bindingNonce),
		}
		share, _ := grp.RandomScalar()
		signatureShares[i] = frost.SignatureShare{
			Identifier:     frost.Identifier(i + 1),
			SignatureShare: share,
		}
	}

	// Test with empty verification shares
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		[]byte("test"),
		signatureShares,
		[]frost.VerificationShare{}, // empty
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for empty verification shares")
	}
}

func TestAggregateWithStrategy_AllCheaters_InsufficientSignatureShares(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate minimal test data
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey
	commitmentList := make(frost.CommitmentList, 1)    // Only 1 commitment
	signatureShares := make([]frost.SignatureShare, 1) // Only 1 share

	hidingNonce, _ := grp.RandomScalar()
	bindingNonce, _ := grp.RandomScalar()
	commitmentList[0] = frost.SigningCommitments{
		Identifier:             frost.Identifier(1),
		HidingNonceCommitment:  grp.ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: grp.ScalarBaseMult(bindingNonce),
	}
	share, _ := grp.RandomScalar()
	signatureShares[0] = frost.SignatureShare{
		Identifier:     frost.Identifier(1),
		SignatureShare: share,
	}

	// Test with insufficient signature shares (need 2, have 1)
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		[]byte("test"),
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2, // minSigners = 2
	)

	if err == nil {
		t.Fatal("Expected error for insufficient signature shares")
	}
}

func TestAggregateWithStrategy_AllCheaters_MissingVerificationKey(t *testing.T) {
	suite := ristretto255_sha512.New()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create participants
	participants := make([]Participant, 2)
	for i := 0; i < 2; i++ {
		participants[i] = NewParticipant(*keyPackages[i], suite)
	}

	// Round 1
	noncesList := make([]frost.SigningNonces, 2)
	commitmentList := make(frost.CommitmentList, 2)

	for i, p := range participants {
		nonces, commitments, err := p.RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		noncesList[i] = nonces
		commitmentList[i] = commitments
	}

	msg := []byte("test message")

	// Round 2
	signatureShares := make([]frost.SignatureShare, 2)
	for i, p := range participants {
		share, err := p.RoundTwo(noncesList[i], msg, commitmentList)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		signatureShares[i] = share
	}

	// Create verification shares with missing key for participant 1
	incompleteVerificationShares := []frost.VerificationShare{
		keyPackages[0].VerificationShares[1], // Only participant 2's verification share
		keyPackages[0].VerificationShares[2], // participant 3
	}

	// Test with missing verification key - should identify culprit
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		msg,
		signatureShares,
		incompleteVerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for missing verification key")
	}

	// Should identify the participant with missing verification key as culprit
	culprits := frost.GetCulprits(err)
	if len(culprits) == 0 {
		t.Error("Expected at least one culprit for missing verification key")
	}
}

func TestAggregateWithStrategy_AllCheaters_ValidSignatures(t *testing.T) {
	suite := ristretto255_sha512.New()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create participants
	participants := make([]Participant, 2)
	for i := 0; i < 2; i++ {
		participants[i] = NewParticipant(*keyPackages[i], suite)
	}

	// Round 1
	noncesList := make([]frost.SigningNonces, 2)
	commitmentList := make(frost.CommitmentList, 2)

	for i, p := range participants {
		nonces, commitments, err := p.RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		noncesList[i] = nonces
		commitmentList[i] = commitments
	}

	msg := []byte("test message for all cheaters strategy")

	// Round 2
	signatureShares := make([]frost.SignatureShare, 2)
	for i, p := range participants {
		share, err := p.RoundTwo(noncesList[i], msg, commitmentList)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		signatureShares[i] = share
	}

	// Test with all valid signatures using AllCheaters strategy
	signature, err := AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		msg,
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err != nil {
		t.Fatalf("AggregateWithStrategy with AllCheaters failed: %v", err)
	}

	// Verify the signature
	agg := NewAggregator(suite, 2)
	err = agg.Verify(msg, signature, groupPublicKey)
	if err != nil {
		t.Errorf("Signature verification failed: %v", err)
	}
}

func TestAggregateWithStrategy_AllCheaters_MissingBindingFactor(t *testing.T) {
	suite := ristretto255_sha512.New()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create participants
	participants := make([]Participant, 2)
	for i := 0; i < 2; i++ {
		participants[i] = NewParticipant(*keyPackages[i], suite)
	}

	// Round 1
	noncesList := make([]frost.SigningNonces, 2)
	commitmentList := make(frost.CommitmentList, 2)

	for i, p := range participants {
		nonces, commitments, err := p.RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		noncesList[i] = nonces
		commitmentList[i] = commitments
	}

	msg := []byte("test message")

	// Round 2
	signatureShares := make([]frost.SignatureShare, 2)
	for i, p := range participants {
		share, err := p.RoundTwo(noncesList[i], msg, commitmentList)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		signatureShares[i] = share
	}

	// Create a signature share with an identifier that is NOT in the commitment list
	// This will cause a missing binding factor lookup failure
	signatureShares[0].Identifier = frost.Identifier(999) // Not in commitment list

	// Test should identify culprit for missing binding factor
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		msg,
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for missing binding factor")
	}

	// Should identify the participant with missing binding factor as culprit
	culprits := frost.GetCulprits(err)
	if len(culprits) == 0 {
		t.Error("Expected at least one culprit for missing binding factor")
	}
}

func TestAggregateWithStrategy_AllCheaters_MissingCommitment(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate keys
	identifiers := []frost.Identifier{1, 2, 3}
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, identifiers, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}

	groupPublicKey := pubKeyPkg.GroupPublicKey

	// Create commitment list for identifiers 1 and 2
	commitmentList := make(frost.CommitmentList, 2)
	for i := 0; i < 2; i++ {
		hidingNonce, _ := grp.RandomScalar()
		bindingNonce, _ := grp.RandomScalar()
		commitmentList[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(i + 1),
			HidingNonceCommitment:  grp.ScalarBaseMult(hidingNonce),
			BindingNonceCommitment: grp.ScalarBaseMult(bindingNonce),
		}
	}

	// Create signature shares but one has identifier that IS in verification shares
	// but NOT in commitment list
	signatureShares := make([]frost.SignatureShare, 2)
	share1, _ := grp.RandomScalar()
	share2, _ := grp.RandomScalar()
	signatureShares[0] = frost.SignatureShare{
		Identifier:     frost.Identifier(1), // In commitment list
		SignatureShare: share1,
	}
	signatureShares[1] = frost.SignatureShare{
		Identifier:     frost.Identifier(3), // NOT in commitment list (only 1,2)
		SignatureShare: share2,
	}

	// Test should identify culprit for missing commitment
	_, err = AggregateWithStrategy(
		groupPublicKey,
		commitmentList,
		[]byte("test"),
		signatureShares,
		keyPackages[0].VerificationShares,
		CheaterDetectionAllCheaters,
		suite,
		2,
	)

	if err == nil {
		t.Fatal("Expected error for missing commitment")
	}

	// Should identify the participant with missing commitment as culprit
	culprits := frost.GetCulprits(err)
	if len(culprits) == 0 {
		t.Error("Expected at least one culprit for missing commitment")
	}
}

// hookSuite replaces the group and single hash functions of a ciphersuite.
type hookSuite struct {
	ciphersuite.Ciphersuite
	grp        group.Group
	h1, h2, h3 func([]byte) group.Scalar
}

func (s *hookSuite) Group() group.Group {
	if s.grp != nil {
		return s.grp
	}
	return s.Ciphersuite.Group()
}

func (s *hookSuite) H1(m []byte) group.Scalar {
	if s.h1 != nil {
		return s.h1(m)
	}
	return s.Ciphersuite.H1(m)
}

func (s *hookSuite) H2(m []byte) group.Scalar {
	if s.h2 != nil {
		return s.h2(m)
	}
	return s.Ciphersuite.H2(m)
}

func (s *hookSuite) H3(m []byte) group.Scalar {
	if s.h3 != nil {
		return s.h3(m)
	}
	return s.Ciphersuite.H3(m)
}

// deserializeGroup answers one DeserializeScalar call with a fixed result.
type deserializeGroup struct {
	group.Group
	call, calls int
	scalar      group.Scalar
	err         error
}

func (g *deserializeGroup) DeserializeScalar(data []byte) (group.Scalar, error) {
	g.calls++
	if g.calls == g.call {
		return g.scalar, g.err
	}
	return g.Group.DeserializeScalar(data)
}

// aggregateInput holds the arguments of one aggregation.
type aggregateInput struct {
	suite       ciphersuite.Ciphersuite
	publicKey   group.Element
	commitments frost.CommitmentList
	msg         []byte
	shares      []frost.SignatureShare
	keys        []frost.VerificationShare
}

func (in aggregateInput) aggregate(strategy CheaterDetectionStrategy) (frost.Signature, error) {
	return AggregateWithStrategy(in.publicKey, in.commitments, in.msg, in.shares, in.keys, strategy, in.suite, 2)
}

// newAggregateInput signs with participants 1 and 2 of a 2-of-3 group.
func newAggregateInput(t *testing.T) aggregateInput {
	t.Helper()
	suite := ristretto255_sha512.New()
	keyPackages, pubKeyPkg, err := keygen.TrustedDealerKeygen(3, 2, []frost.Identifier{1, 2, 3}, suite)
	if err != nil {
		t.Fatalf("TrustedDealerKeygen failed: %v", err)
	}
	in := aggregateInput{
		suite:     suite,
		publicKey: pubKeyPkg.GroupPublicKey,
		msg:       []byte("test message"),
		keys:      slices.Clone(keyPackages[0].VerificationShares),
	}
	nonces := make([]frost.SigningNonces, 2)
	for i := range nonces {
		n, c, err := NewParticipant(*keyPackages[i], suite).RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed: %v", err)
		}
		nonces[i] = n
		in.commitments = append(in.commitments, c)
	}
	for i := range nonces {
		share, err := NewParticipant(*keyPackages[i], suite).RoundTwo(nonces[i], in.msg, in.commitments)
		if err != nil {
			t.Fatalf("RoundTwo failed: %v", err)
		}
		in.shares = append(in.shares, share)
	}
	return in
}

// wantAggregate is the expected result of one aggregation. An empty text means
// that no error is expected.
type wantAggregate struct {
	text     string
	target   error
	culprits []frost.Identifier
}

func (w wantAggregate) check(t *testing.T, in aggregateInput, strategy CheaterDetectionStrategy) {
	t.Helper()
	_, err := in.aggregate(strategy)
	if w.text == "" {
		if err != nil {
			t.Errorf("%s: unexpected error: %v", strategy, err)
		}
		return
	}
	if err == nil {
		t.Errorf("%s: no error, want %q", strategy, w.text)
		return
	}
	if err.Error() != w.text {
		t.Errorf("%s: error %q, want %q", strategy, err, w.text)
	}
	if !errors.Is(err, w.target) {
		t.Errorf("%s: error %q does not wrap %q", strategy, err, w.target)
	}
	if got := frost.GetCulprits(err); !slices.Equal(got, w.culprits) {
		t.Errorf("%s: culprits %v, want %v", strategy, got, w.culprits)
	}
}

func TestAggregateWithStrategy_SameSignature(t *testing.T) {
	in := newAggregateInput(t)
	want, err := in.aggregate(CheaterDetectionDisabled)
	if err != nil {
		t.Fatalf("aggregation failed: %v", err)
	}
	if err := NewAggregator(in.suite, 2).Verify(in.msg, want, in.publicKey); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	for _, strategy := range []CheaterDetectionStrategy{CheaterDetectionFirstCheater, CheaterDetectionAllCheaters} {
		got, err := in.aggregate(strategy)
		if err != nil {
			t.Fatalf("%s: aggregation failed: %v", strategy, err)
		}
		if !slices.Equal(got.R.Bytes(), want.R.Bytes()) || !slices.Equal(got.Z.Bytes(), want.Z.Bytes()) {
			t.Errorf("%s: signature differs from the one of %s", strategy, CheaterDetectionDisabled)
		}
	}
}

// TestAggregateWithStrategy_CheckOrder starts with every input invalid and
// repairs one input per step, so each step shows the next check.
func TestAggregateWithStrategy_CheckOrder(t *testing.T) {
	valid := newAggregateInput(t)
	grp := valid.suite.Group()
	one, err := helpers.IdentifierToScalar(grp, 1)
	if err != nil {
		t.Fatalf("IdentifierToScalar failed: %v", err)
	}
	suite := &hookSuite{
		Ciphersuite: valid.suite,
		h1:          func([]byte) group.Scalar { return one },
		h2:          func([]byte) group.Scalar { return grp.NewScalar() },
	}

	identityNonce := slices.Clone(valid.commitments)
	identityNonce[0].HidingNonceCommitment = grp.Identity()

	// With binding factors of one, the four commitments add up to the identity.
	canceling := slices.Clone(valid.commitments)
	canceling[1].HidingNonceCommitment = canceling[0].HidingNonceCommitment.
		Add(canceling[0].BindingNonceCommitment).
		Add(canceling[1].BindingNonceCommitment).
		Negate()

	empty := wantAggregate{text: frost.ErrEmptyCommitmentList.Error(), target: frost.ErrEmptyCommitmentList}
	nilKey := wantAggregate{
		text:   "parameter groupPublicKey is invalid: cannot be nil: " + frost.ErrInvalidParameters.Error(),
		target: frost.ErrInvalidParameters,
	}
	tooFew := wantAggregate{text: frost.ErrInsufficientParticipants.Error(), target: frost.ErrInsufficientParticipants}
	nonce := wantAggregate{
		text:     "participant 1: hiding nonce commitment is identity element: " + frost.ErrIdentityElement.Error(),
		target:   frost.ErrIdentityElement,
		culprits: []frost.Identifier{1},
	}
	sum := wantAggregate{
		text:   "verification failed for groupCommitment: group commitment is identity element: " + frost.ErrIdentityElement.Error(),
		target: frost.ErrIdentityElement,
	}
	challenge := wantAggregate{
		text: "parameter challenge is invalid: failed to compute: verification failed for challenge: " +
			"computed challenge is zero - possible hash collision: " + frost.ErrInvalidChallenge.Error(),
		target: frost.ErrInvalidChallenge,
	}

	in := aggregateInput{suite: suite, msg: valid.msg}
	steps := []struct {
		name                 string
		repair               func()
		disabled, first, all wantAggregate
	}{
		{"commitment list", func() {}, empty, empty, empty},
		{"group public key", func() { in.commitments = identityNonce }, nilKey, nilKey, nilKey},
		{"number of shares", func() { in.publicKey = valid.publicKey }, tooFew, tooFew, tooFew},
		{
			"verification shares", func() { in.shares = valid.shares },
			nonce,
			wantAggregate{
				text:   "parameter verificationShares is invalid: cannot be empty for verification: " + frost.ErrInvalidParameters.Error(),
				target: frost.ErrInvalidParameters,
			},
			wantAggregate{
				text:   "parameter verificationShares is invalid: cannot be empty for cheater detection: " + frost.ErrInvalidParameters.Error(),
				target: frost.ErrInvalidParameters,
			},
		},
		{"nonce commitment", func() { in.keys = valid.keys }, nonce, nonce, nonce},
		{"group commitment", func() { in.commitments = canceling }, sum, sum, sum},
		{"challenge", func() { in.commitments = valid.commitments }, wantAggregate{}, challenge, challenge},
	}
	for _, step := range steps {
		step.repair()
		t.Run(step.name, func(t *testing.T) {
			step.disabled.check(t, in, CheaterDetectionDisabled)
			step.first.check(t, in, CheaterDetectionFirstCheater)
			step.all.check(t, in, CheaterDetectionAllCheaters)
		})
	}

	errScalar := errors.New("scalar rejected")
	t.Run("challenge before participant scalar", func(t *testing.T) {
		for _, strategy := range []CheaterDetectionStrategy{CheaterDetectionFirstCheater, CheaterDetectionAllCheaters} {
			in := valid
			in.suite = &hookSuite{
				Ciphersuite: valid.suite,
				grp:         &deserializeGroup{Group: grp, call: 2, err: errScalar},
				h2:          suite.h2,
			}
			challenge.check(t, in, strategy)
		}
	})

	t.Run("participant scalar", func(t *testing.T) {
		want := wantAggregate{text: "parameter participantScalar is invalid: failed to create: scalar rejected", target: errScalar}
		for _, strategy := range []CheaterDetectionStrategy{CheaterDetectionFirstCheater, CheaterDetectionAllCheaters} {
			in := valid
			in.suite = &hookSuite{Ciphersuite: valid.suite, grp: &deserializeGroup{Group: grp, call: 2, err: errScalar}}
			want.check(t, in, strategy)
		}
	})
}

// TestAggregateWithStrategy_ShareErrors compares what the first-cheater and the
// all-cheaters strategies report for the same input.
func TestAggregateWithStrategy_ShareErrors(t *testing.T) {
	valid := newAggregateInput(t)
	grp := valid.suite.Group()
	one, err := helpers.IdentifierToScalar(grp, 1)
	if err != nil {
		t.Fatalf("IdentifierToScalar failed: %v", err)
	}
	errScalar := errors.New("scalar rejected")

	good1, good2 := valid.shares[0], valid.shares[1]
	bad := func(share frost.SignatureShare) frost.SignatureShare {
		share.SignatureShare = share.SignatureShare.Add(one)
		return share
	}
	key1, key2, key3 := valid.keys[0], valid.keys[1], valid.keys[2]
	wrongKey1 := frost.VerificationShare{Identifier: 1, VerificationKey: key2.VerificationKey}
	share3 := frost.SignatureShare{Identifier: 3, SignatureShare: one}

	ok := wantAggregate{}
	participant := func(id frost.Identifier, reason string, target error) wantAggregate {
		return wantAggregate{fmt.Sprintf("participant %d: %s: %v", id, reason, target), target, []frost.Identifier{id}}
	}
	badShare := func(id frost.Identifier) wantAggregate {
		return wantAggregate{
			fmt.Sprintf("invalid signature share from participant %d: signature share verification failed: "+
				"sig_share*G != commitment + lambda*pk*challenge: %v", id, frost.ErrInvalidSignatureShare),
			frost.ErrInvalidSignatureShare,
			[]frost.Identifier{id},
		}
	}
	culprits := func(ids ...frost.Identifier) wantAggregate {
		from := fmt.Sprintf("s from %d participants", len(ids))
		if len(ids) == 1 {
			from = fmt.Sprintf(" from participant %d", ids[0])
		}
		return wantAggregate{
			fmt.Sprintf("invalid signature share%s: signature share verification failed: %v", from, frost.ErrInvalidSignatureShare),
			frost.ErrInvalidSignatureShare,
			ids,
		}
	}

	tests := []struct {
		name       string
		shares     []frost.SignatureShare
		keys       []frost.VerificationShare
		grp        func() group.Group
		first, all wantAggregate
	}{
		{name: "one invalid share", shares: []frost.SignatureShare{good1, bad(good2)}, first: badShare(2), all: culprits(2)},
		{name: "two invalid shares", shares: []frost.SignatureShare{bad(good1), bad(good2)}, first: badShare(1), all: culprits(1, 2)},
		{name: "order of the shares", shares: []frost.SignatureShare{bad(good2), bad(good1)}, first: badShare(2), all: culprits(2, 1)},
		{name: "same invalid share twice", shares: []frost.SignatureShare{bad(good1), bad(good1)}, first: badShare(1), all: culprits(1, 1)},
		{
			name:   "missing key before invalid share",
			shares: []frost.SignatureShare{good1, bad(good2)},
			keys:   []frost.VerificationShare{key2, key3},
			first:  participant(1, "verification key not found", frost.ErrInvalidParameters),
			all:    culprits(1, 2),
		},
		{
			name:   "invalid share before missing key",
			shares: []frost.SignatureShare{bad(good1), good2},
			keys:   []frost.VerificationShare{key1},
			first:  badShare(1),
			all:    culprits(1, 2),
		},
		{
			name:   "no commitment for the share",
			shares: []frost.SignatureShare{good1, share3},
			first: wantAggregate{
				"participant 3: binding factor not found: participant 3: binding factor not found: " + frost.ErrInvalidParticipant.Error(),
				frost.ErrInvalidParticipant,
				[]frost.Identifier{3},
			},
			all: culprits(3),
		},
		{
			name:   "no key and no commitment for the share",
			shares: []frost.SignatureShare{good1, share3},
			keys:   []frost.VerificationShare{key1, key2},
			first:  participant(3, "verification key not found", frost.ErrInvalidParameters),
			all:    culprits(3),
		},
		{name: "repeated key, valid entry last", keys: []frost.VerificationShare{wrongKey1, key1, key2}, first: badShare(1), all: ok},
		{name: "repeated key, valid entry first", keys: []frost.VerificationShare{key1, wrongKey1, key2}, first: ok, all: culprits(1)},
		{
			name:  "repeated key, nil entry first",
			keys:  []frost.VerificationShare{{Identifier: 1}, key1, key2},
			first: participant(1, "verification key not found", frost.ErrInvalidParameters),
			all:   ok,
		},
		{
			// Calls 1 and 2 convert the identifiers of the commitment list.
			name:  "identifier of the share is no scalar",
			grp:   func() group.Group { return &deserializeGroup{Group: grp, call: 3, err: errScalar} },
			first: wantAggregate{"parameter shareIDScalar is invalid: failed to create: scalar rejected", errScalar, nil},
			all:   culprits(1),
		},
		{
			name: "no interpolating value",
			grp:  func() group.Group { return &deserializeGroup{Group: grp, call: 3, scalar: grp.NewScalar()} },
			first: wantAggregate{
				"participant 1: failed to compute interpolating value: parameter xi is invalid: not found in x-coordinates: " +
					frost.ErrInvalidParameters.Error(),
				frost.ErrInvalidParameters,
				[]frost.Identifier{1},
			},
			all: culprits(1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for strategy, want := range map[CheaterDetectionStrategy]wantAggregate{
				CheaterDetectionFirstCheater: tt.first,
				CheaterDetectionAllCheaters:  tt.all,
			} {
				in := valid
				if tt.shares != nil {
					in.shares = tt.shares
				}
				if tt.keys != nil {
					in.keys = tt.keys
				}
				if tt.grp != nil {
					in.suite = &hookSuite{Ciphersuite: valid.suite, grp: tt.grp()}
				}
				want.check(t, in, strategy)
			}
		})
	}
}
