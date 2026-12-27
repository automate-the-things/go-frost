package signing

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ed25519_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ed448_shake256"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/p256_sha256"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/secp256k1_sha256"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

func TestPreprocess_GeneratesCorrectCount(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate a secret share
	secretShare, err := grp.RandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate secret share: %v", err)
	}

	identifier := frost.Identifier(1)
	count := 10

	// Preprocess nonces
	preprocessed, err := Preprocess(count, identifier, secretShare, suite)
	if err != nil {
		t.Fatalf("Preprocess failed: %v", err)
	}

	// Verify count
	if len(preprocessed.Nonces) != count {
		t.Errorf("Expected %d nonces, got %d", count, len(preprocessed.Nonces))
	}

	if len(preprocessed.Commitments) != count {
		t.Errorf("Expected %d commitments, got %d", count, len(preprocessed.Commitments))
	}
}

func TestPreprocess_NoncesAreUnique(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()
	identifier := frost.Identifier(1)

	preprocessed, err := Preprocess(5, identifier, secretShare, suite)
	if err != nil {
		t.Fatalf("Preprocess failed: %v", err)
	}

	// Check that all hiding nonces are unique
	seenHiding := make(map[string]bool)
	seenBinding := make(map[string]bool)

	for i, nonce := range preprocessed.Nonces {
		hidingBytes := string(nonce.HidingNonce.Bytes())
		bindingBytes := string(nonce.BindingNonce.Bytes())

		if seenHiding[hidingBytes] {
			t.Errorf("Duplicate hiding nonce at index %d", i)
		}
		if seenBinding[bindingBytes] {
			t.Errorf("Duplicate binding nonce at index %d", i)
		}

		seenHiding[hidingBytes] = true
		seenBinding[bindingBytes] = true
	}
}

func TestPreprocess_CommitmentsMatchNonces(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()
	identifier := frost.Identifier(42)

	preprocessed, err := Preprocess(3, identifier, secretShare, suite)
	if err != nil {
		t.Fatalf("Preprocess failed: %v", err)
	}

	for i, nonce := range preprocessed.Nonces {
		commitment := preprocessed.Commitments[i]

		// Verify hiding commitment
		expectedHiding := grp.ScalarBaseMult(nonce.HidingNonce)
		if !commitment.HidingNonceCommitment.Equal(expectedHiding) {
			t.Errorf("Hiding commitment mismatch at index %d", i)
		}

		// Verify binding commitment
		expectedBinding := grp.ScalarBaseMult(nonce.BindingNonce)
		if !commitment.BindingNonceCommitment.Equal(expectedBinding) {
			t.Errorf("Binding commitment mismatch at index %d", i)
		}

		// Verify identifier
		if commitment.Identifier != identifier {
			t.Errorf("Identifier mismatch at index %d: expected %d, got %d",
				i, identifier, commitment.Identifier)
		}
	}
}

func TestPreprocess_InvalidCount(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()
	identifier := frost.Identifier(1)

	// Zero count
	_, err := Preprocess(0, identifier, secretShare, suite)
	if err == nil {
		t.Error("Expected error for zero count")
	}

	// Negative count
	_, err = Preprocess(-1, identifier, secretShare, suite)
	if err == nil {
		t.Error("Expected error for negative count")
	}
}

func TestPreprocess_InvalidIdentifier(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()

	// Zero identifier
	_, err := Preprocess(5, frost.Identifier(0), secretShare, suite)
	if err == nil {
		t.Error("Expected error for zero identifier")
	}
}

func TestPreprocess_NilSecretShare(t *testing.T) {
	suite := ristretto255_sha512.New()

	_, err := Preprocess(5, frost.Identifier(1), nil, suite)
	if err == nil {
		t.Error("Expected error for nil secret share")
	}
}

func TestPreprocessDeterministic_SameSeedSameOutput(t *testing.T) {
	suite := ristretto255_sha512.New()

	identifier := frost.Identifier(1)
	seed := []byte("deterministic seed for testing")
	count := 5

	// Generate twice with same seed
	preprocessed1, err := PreprocessDeterministic(count, identifier, seed, suite)
	if err != nil {
		t.Fatalf("PreprocessDeterministic failed: %v", err)
	}

	preprocessed2, err := PreprocessDeterministic(count, identifier, seed, suite)
	if err != nil {
		t.Fatalf("PreprocessDeterministic failed: %v", err)
	}

	// Verify outputs are identical
	for i := 0; i < count; i++ {
		if !preprocessed1.Nonces[i].HidingNonce.Equal(preprocessed2.Nonces[i].HidingNonce) {
			t.Errorf("Hiding nonces differ at index %d", i)
		}
		if !preprocessed1.Nonces[i].BindingNonce.Equal(preprocessed2.Nonces[i].BindingNonce) {
			t.Errorf("Binding nonces differ at index %d", i)
		}
	}
}

func TestPreprocessDeterministic_DifferentSeedDifferentOutput(t *testing.T) {
	suite := ristretto255_sha512.New()

	identifier := frost.Identifier(1)
	seed1 := []byte("seed one")
	seed2 := []byte("seed two")

	preprocessed1, err := PreprocessDeterministic(3, identifier, seed1, suite)
	if err != nil {
		t.Fatalf("PreprocessDeterministic failed: %v", err)
	}

	preprocessed2, err := PreprocessDeterministic(3, identifier, seed2, suite)
	if err != nil {
		t.Fatalf("PreprocessDeterministic failed: %v", err)
	}

	// Verify outputs are different
	allSame := true
	for i := 0; i < 3; i++ {
		if !preprocessed1.Nonces[i].HidingNonce.Equal(preprocessed2.Nonces[i].HidingNonce) {
			allSame = false
			break
		}
	}

	if allSame {
		t.Error("Different seeds should produce different nonces")
	}
}

func TestPreprocessDeterministic_DifferentIdentifierSameNonces(t *testing.T) {
	suite := ristretto255_sha512.New()

	seed := []byte("same seed")

	preprocessed1, err := PreprocessDeterministic(3, frost.Identifier(1), seed, suite)
	if err != nil {
		t.Fatalf("PreprocessDeterministic failed: %v", err)
	}

	preprocessed2, err := PreprocessDeterministic(3, frost.Identifier(2), seed, suite)
	if err != nil {
		t.Fatalf("PreprocessDeterministic failed: %v", err)
	}

	// The nonces should be the same since only seed is used for derivation
	// The identifier is only used in the commitment struct, not nonce derivation
	for i := 0; i < 3; i++ {
		if !preprocessed1.Nonces[i].HidingNonce.Equal(preprocessed2.Nonces[i].HidingNonce) {
			t.Errorf("Nonces should be same for same seed regardless of identifier at index %d", i)
		}
	}

	// But the commitments should have different identifiers
	if preprocessed1.Commitments[0].Identifier == preprocessed2.Commitments[0].Identifier {
		t.Error("Commitments should have different identifiers")
	}
}

func TestPreprocessDeterministic_InvalidInputs(t *testing.T) {
	suite := ristretto255_sha512.New()

	// Zero count
	_, err := PreprocessDeterministic(0, frost.Identifier(1), []byte("seed"), suite)
	if err == nil {
		t.Error("Expected error for zero count")
	}

	// Zero identifier
	_, err = PreprocessDeterministic(5, frost.Identifier(0), []byte("seed"), suite)
	if err == nil {
		t.Error("Expected error for zero identifier")
	}

	// Empty seed
	_, err = PreprocessDeterministic(5, frost.Identifier(1), []byte{}, suite)
	if err == nil {
		t.Error("Expected error for empty seed")
	}

	// Nil seed
	_, err = PreprocessDeterministic(5, frost.Identifier(1), nil, suite)
	if err == nil {
		t.Error("Expected error for nil seed")
	}
}

func TestPreprocessedNonces_Next(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()
	identifier := frost.Identifier(1)

	preprocessed, err := Preprocess(5, identifier, secretShare, suite)
	if err != nil {
		t.Fatalf("Preprocess failed: %v", err)
	}

	initialLen := preprocessed.Len()

	// Next should return and remove the first nonce/commitment pair
	nonce, commitment, ok := preprocessed.Next()
	if !ok {
		t.Fatal("Next failed")
	}

	// Verify length decreased
	if preprocessed.Len() != initialLen-1 {
		t.Errorf("Expected %d nonces after Next, got %d", initialLen-1, preprocessed.Len())
	}

	// Verify returned values are valid
	if nonce.HidingNonce == nil || nonce.BindingNonce == nil {
		t.Error("Next nonce has nil values")
	}

	if commitment.HidingNonceCommitment == nil || commitment.BindingNonceCommitment == nil {
		t.Error("Next commitment has nil values")
	}
}

func TestPreprocessedNonces_Next_Empty(t *testing.T) {
	preprocessed := &PreprocessedNonces{
		Nonces:      []frost.SigningNonces{},
		Commitments: []frost.SigningCommitments{},
	}

	_, _, ok := preprocessed.Next()
	if ok {
		t.Error("Expected ok=false when calling Next on empty preprocessed nonces")
	}
}

func TestPreprocessedNonces_Len(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()
	identifier := frost.Identifier(1)

	preprocessed, err := Preprocess(10, identifier, secretShare, suite)
	if err != nil {
		t.Fatalf("Preprocess failed: %v", err)
	}

	if preprocessed.Len() != 10 {
		t.Errorf("Expected 10 remaining, got %d", preprocessed.Len())
	}

	preprocessed.Next()
	preprocessed.Next()

	if preprocessed.Len() != 8 {
		t.Errorf("Expected 8 remaining, got %d", preprocessed.Len())
	}
}

func TestPreprocessedNonces_Zeroize(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	secretShare, _ := grp.RandomScalar()
	identifier := frost.Identifier(1)

	preprocessed, err := Preprocess(3, identifier, secretShare, suite)
	if err != nil {
		t.Fatalf("Preprocess failed: %v", err)
	}

	// Store original byte values
	originalNonces := make([][]byte, len(preprocessed.Nonces))
	for i, nonce := range preprocessed.Nonces {
		originalNonces[i] = make([]byte, len(nonce.HidingNonce.Bytes()))
		copy(originalNonces[i], nonce.HidingNonce.Bytes())
	}

	// Zeroize
	preprocessed.Zeroize()

	// Verify all nonces are zeroed
	for i, nonce := range preprocessed.Nonces {
		if !nonce.HidingNonce.IsZero() {
			t.Errorf("Hiding nonce %d should be zero after Zeroize()", i)
		}
		if !nonce.BindingNonce.IsZero() {
			t.Errorf("Binding nonce %d should be zero after Zeroize()", i)
		}
	}
}

// TestPreprocessDeterministic_FixedSeed pins the derived nonces. The digest
// covers every nonce and commitment; index 256 uses the second index byte.
func TestPreprocessDeterministic_FixedSeed(t *testing.T) {
	tests := []struct {
		suite           ciphersuite.Ciphersuite
		hiding, binding string // nonces of index 1
		digest          string
	}{
		{
			suite:   ed25519_sha512.New(),
			hiding:  "f5c4e85c38988cee43cd649e70fbd21db8bbcca2a21bd399cb72f71826b78504",
			binding: "cc6b2d5b71e1a434121b21f1c3d99f9543640aa0089b895454f4ec3ee04d6007",
			digest:  "faf98e89b3351924106f40a3282856dd216b14d009194926cacd413cc060c8ac",
		},
		{
			suite:   ed448_shake256.New(),
			hiding:  "7e201b6838af306ba216104f629b43086f70e23cad2548adbe0cb7471b909f46a8b0677817a4a0b08e5115843c026d7c58ca11051188ae1700",
			binding: "1cb1973f59cfc5fd0b9d2bc74a18fb87ad0dbd897f0e1eed18e7fb6382961f385681ed9f81d1e85d92f3b6dea6efcaab82392413ac961f1100",
			digest:  "117f6ea883e108882a64882b3f663cd477bff98c546c180023be20a6e45a190a",
		},
		{
			suite:   p256_sha256.New(),
			hiding:  "e19573b45ee9a827921db51ff0fb5c7fedd3d06a28e0fa849ca0de103d0180b0",
			binding: "74350ac1dc26184e09e0675b7da1cbdbe6e9b57dad6ad122a3f30c228603e02b",
			digest:  "686e28aa3188e34b57b6625884d186fa6564bbbc0066b5555b4d88786b86202e",
		},
		{
			suite:   ristretto255_sha512.New(),
			hiding:  "a038dea904728b6ce51f9d0264e1b9840f3886a65a8da958ac56e108fcd27f0c",
			binding: "b9b1ae5d486c5a6a8f3f4ba2ff5b414f7cd25d07b0493174018d511d7f7fad0f",
			digest:  "7fe9befcd1551c79640567dee8f1636a392fdfd8a6adc5602b9acb8fac31551f",
		},
		{
			suite:   secp256k1_sha256.New(),
			hiding:  "fcfa5be9605dc81573cebdf0b2f6631480904e2e323653a60d232992285c88a4",
			binding: "a16681c3902655a8463f4417ce0bbe31c36e4229da2f68e1e3fe998aad8b4f50",
			digest:  "7639760ae0ad54b5b139738ee49ebca71c8bdd488c9d2113205967a379135f6e",
		},
	}
	for _, tt := range tests {
		t.Run(tt.suite.ID(), func(t *testing.T) {
			got, err := PreprocessDeterministic(257, 7, []byte("fixed seed for the nonce derivation"), tt.suite)
			if err != nil {
				t.Fatalf("PreprocessDeterministic failed: %v", err)
			}
			if len(got.Nonces) != 257 || len(got.Commitments) != 257 {
				t.Fatalf("got %d nonces and %d commitments, want 257", len(got.Nonces), len(got.Commitments))
			}
			digest := sha256.New()
			for i, n := range got.Nonces {
				c := got.Commitments[i]
				if c.Identifier != 7 || n.Commitments.Identifier != 7 ||
					!n.Commitments.HidingNonceCommitment.Equal(c.HidingNonceCommitment) ||
					!n.Commitments.BindingNonceCommitment.Equal(c.BindingNonceCommitment) {
					t.Fatalf("index %d: commitments of the nonces are %v, want %v", i, n.Commitments, c)
				}
				digest.Write(n.HidingNonce.Bytes())
				digest.Write(n.BindingNonce.Bytes())
				digest.Write(c.HidingNonceCommitment.Bytes())
				digest.Write(c.BindingNonceCommitment.Bytes())
			}
			for _, v := range []struct{ name, got, want string }{
				{"hiding nonce", hex.EncodeToString(got.Nonces[1].HidingNonce.Bytes()), tt.hiding},
				{"binding nonce", hex.EncodeToString(got.Nonces[1].BindingNonce.Bytes()), tt.binding},
				{"digest", hex.EncodeToString(digest.Sum(nil)), tt.digest},
			} {
				if v.got != v.want {
					t.Errorf("%s is %s, want %s", v.name, v.got, v.want)
				}
			}
		})
	}
}

// nonceGroup keeps every nonce it hands out. It fails on one RandomScalar call
// or returns the identity from the listed ScalarBaseMult calls.
type nonceGroup struct {
	group.Group
	issued                  []group.Scalar
	randomCalls, failRandom int
	scalarWithError         bool // the failing RandomScalar call also returns a scalar
	multCalls               int
	identity                map[int]bool
	err                     error
}

func (g *nonceGroup) issue(scalar group.Scalar) group.Scalar {
	g.issued = append(g.issued, scalar)
	return scalar
}

func (g *nonceGroup) RandomScalar() (group.Scalar, error) {
	g.randomCalls++
	failing := g.randomCalls == g.failRandom
	if failing && !g.scalarWithError {
		return nil, g.err
	}
	scalar, err := g.Group.RandomScalar()
	if err != nil {
		return nil, err
	}
	if failing {
		return g.issue(scalar), g.err
	}
	return g.issue(scalar), nil
}

func (g *nonceGroup) ScalarBaseMult(scalar group.Scalar) group.Element {
	g.multCalls++
	if g.identity[g.multCalls] {
		return g.Identity()
	}
	return g.Group.ScalarBaseMult(scalar)
}

// TestPreprocess_FailedPair lets the first or the third of four nonce pairs fail
// and checks the error and that every issued nonce is zero, also one that the group
// returned together with the error.
func TestPreprocess_FailedPair(t *testing.T) {
	errRandom := errors.New("no randomness")
	hidingText := "parameter hidingNonce is invalid: failed to generate: no randomness"
	bindingText := "parameter bindingNonce is invalid: failed to generate: no randomness"
	identityText := " is invalid: commitment is identity: " + frost.ErrIdentityElement.Error()

	// The call numbers are relative to the failing pair.
	tests := []struct {
		name            string
		failRandom      int
		scalarWithError bool
		identity        []int
		issued          int // nonces of the failing pair issued, also with the error
		text            string
		target          error
	}{
		{"hiding nonce", 1, false, nil, 0, hidingText, errRandom},
		{"hiding nonce with scalar", 1, true, nil, 1, hidingText, errRandom},
		{"binding nonce", 2, false, nil, 1, bindingText, errRandom},
		{"binding nonce with scalar", 2, true, nil, 2, bindingText, errRandom},
		{"hiding commitment", 0, false, []int{1}, 2, "parameter hidingCommitment" + identityText, frost.ErrIdentityElement},
		{"binding commitment", 0, false, []int{2}, 2, "parameter bindingCommitment" + identityText, frost.ErrIdentityElement},
		{"both commitments", 0, false, []int{1, 2}, 2, "parameter hidingCommitment" + identityText, frost.ErrIdentityElement},
	}
	for _, tt := range tests {
		for _, earlier := range []int{0, 2} {
			for _, deterministic := range []bool{false, true} {
				if deterministic && tt.failRandom != 0 {
					continue // derived nonces use no randomness
				}
				name := fmt.Sprintf("%s/pair %d/deterministic=%t", tt.name, earlier+1, deterministic)
				t.Run(name, func(t *testing.T) {
					base := ristretto255_sha512.New()
					grp := &nonceGroup{Group: base.Group(), identity: map[int]bool{}, scalarWithError: tt.scalarWithError, err: errRandom}
					if tt.failRandom != 0 {
						grp.failRandom = 2*earlier + tt.failRandom
					}
					for _, call := range tt.identity {
						grp.identity[2*earlier+call] = true
					}
					suite := &hookSuite{Ciphersuite: base, grp: grp, h3: func(m []byte) group.Scalar {
						return grp.issue(base.H3(m))
					}}

					var got *PreprocessedNonces
					var err error
					if deterministic {
						got, err = PreprocessDeterministic(4, 1, []byte("seed"), suite)
					} else {
						got, err = Preprocess(4, 1, base.Group().NewScalar(), suite)
					}
					if got != nil {
						t.Error("nonces returned together with an error")
					}
					if err == nil || err.Error() != tt.text || !errors.Is(err, tt.target) {
						t.Errorf("error %v, want %q", err, tt.text)
					}
					if want := 2*earlier + tt.issued; len(grp.issued) != want {
						t.Errorf("%d nonces issued, want %d", len(grp.issued), want)
					}
					for i, scalar := range grp.issued {
						if !scalar.IsZero() {
							t.Errorf("issued nonce %d is not zero", i)
						}
					}
				})
			}
		}
	}
}
