package rfc

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers"
)

// TestSection4_1_NonceGeneration tests RFC 9591 Section 4.1
// nonce_generate function requirements
func TestSection4_1_NonceGeneration(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("NonceGenerationBasic", func(t *testing.T) {
		// Section 4.1: nonce_generate(secret) returns a nonce Scalar
		nonce, err := helpers.NewNonceGenerator(suite).Generate(randomScalar(t, grp))
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if nonce.IsZero() {
			t.Error("Generated nonce should not be zero")
		}
		decoded, err := grp.DeserializeScalar(grp.SerializeScalar(nonce))
		if err != nil {
			t.Fatalf("Nonce is not a valid scalar encoding: %v", err)
		}
		if !decoded.Equal(nonce) {
			t.Error("Decoded nonce does not match the generated nonce")
		}
	})

	t.Run("NonceUniqueness", func(t *testing.T) {
		// Section 4.1: fresh randomness gives a new nonce for the same secret
		secret := randomScalar(t, grp)
		nonceGen := helpers.NewNonceGenerator(suite)

		nonce1, err := nonceGen.Generate(secret)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		nonce2, err := nonceGen.Generate(secret)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if nonce1.Equal(nonce2) {
			t.Error("Two nonces generated with same secret should be different")
		}
	})

	t.Run("NoRepeatInSample", func(t *testing.T) {
		// Section 4.1 bounds the probability of nonce reuse by 2^-128 for up
		// to 2^64 signatures; a small sample must therefore have no repeat
		secret := randomScalar(t, grp)
		nonceGen := helpers.NewNonceGenerator(suite)

		nonces := make(map[string]bool)
		for i := range 100 {
			nonce, err := nonceGen.Generate(secret)
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}
			key := string(nonce.Bytes())
			if nonces[key] {
				t.Errorf("Nonce collision detected at iteration %d", i)
			}
			nonces[key] = true
		}
	})

	t.Run("NonceIsH3OfRandomnessAndSecret", func(t *testing.T) {
		// Section 4.1: nonce = H3(random_bytes(32) || SerializeScalar(secret))
		secret := randomScalar(t, grp)
		randomness := bytes.Repeat([]byte{0xa5}, 32)
		source := bytes.NewReader(append(bytes.Clone(randomness), 0xff))

		original := rand.Reader
		rand.Reader = source
		t.Cleanup(func() { rand.Reader = original })

		nonce, err := helpers.NewNonceGenerator(suite).Generate(secret)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if source.Len() != 1 {
			t.Errorf("Generate left %d of 33 random bytes unread, want 1", source.Len())
		}
		if !nonce.Equal(suite.H3(slices.Concat(randomness, grp.SerializeScalar(secret)))) {
			t.Error("Nonce does not match H3(random_bytes || secret_enc)")
		}
	})
}

// TestSection4_2_Polynomials tests RFC 9591 Section 4.2
// polynomial operations requirements
func TestSection4_2_Polynomials(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	polyHelper := helpers.NewPolynomialHelper(grp)

	t.Run("PolynomialRepresentation", func(t *testing.T) {
		// Section 4.2: a polynomial of maximum degree t is a list of t+1
		// coefficients, constant term first and highest degree last
		constant := scalarFromUint64(grp, 3)
		generated, err := polyHelper.Generate(constant, 2)
		if err != nil {
			t.Fatalf("Generate failed: %v", err)
		}
		if len(generated.Coefficients) != 3 {
			t.Fatalf("Expected 3 coefficients for degree 2, got %d", len(generated.Coefficients))
		}
		if !generated.Coefficients[0].Equal(constant) {
			t.Error("The constant term should be in the first position")
		}

		// [0, 0, 1] is x^2, so f(3) = 9
		square := frost.Polynomial{
			Coefficients: []group.Scalar{grp.NewScalar(), grp.NewScalar(), scalarFromUint64(grp, 1)},
		}
		if !polyHelper.Evaluate(square, scalarFromUint64(grp, 3)).Equal(scalarFromUint64(grp, 9)) {
			t.Error("The highest-degree coefficient should be in the last position")
		}
	})

	t.Run("PolynomialEvaluation", func(t *testing.T) {
		// Section 4.2: A point on the polynomial f is a tuple (x, y),
		// where y = f(x)

		// Create polynomial: 3 + 2x + 1x^2
		coeff0 := scalarFromUint64(grp, 3)
		coeff1 := scalarFromUint64(grp, 2)
		coeff2 := scalarFromUint64(grp, 1)

		poly := frost.Polynomial{
			Coefficients: []group.Scalar{coeff0, coeff1, coeff2},
		}

		// Evaluate at x = 0: f(0) = 3
		x0 := grp.NewScalar() // zero
		y0 := polyHelper.Evaluate(poly, x0)
		if !y0.Equal(coeff0) {
			t.Error("f(0) should equal the constant term")
		}

		// Evaluate at x = 1: f(1) = 3 + 2(1) + 1(1)^2 = 6
		x1 := scalarFromUint64(grp, 1)
		y1 := polyHelper.Evaluate(poly, x1)
		expected1 := scalarFromUint64(grp, 6)
		if !y1.Equal(expected1) {
			t.Errorf("f(1) should equal 6, got %v", y1)
		}

		// Evaluate at x = 2: f(2) = 3 + 2(2) + 1(2)^2 = 3 + 4 + 4 = 11
		x2 := scalarFromUint64(grp, 2)
		y2 := polyHelper.Evaluate(poly, x2)
		expected2 := scalarFromUint64(grp, 11)
		if !y2.Equal(expected2) {
			t.Errorf("f(2) should equal 11, got %v", y2)
		}
	})

	t.Run("DeriveInterpolatingValue", func(t *testing.T) {
		// Section 4.2: value = product of x_j / (x_j - x_i) over x_j != x_i.
		// For L = [1, 2, 3] the values are 3, -3 and 1.
		x1 := scalarFromUint64(grp, 1)
		x2 := scalarFromUint64(grp, 2)
		x3 := scalarFromUint64(grp, 3)
		xCoords := []group.Scalar{x1, x2, x3}

		for i, want := range []group.Scalar{x3, x3.Negate(), x1} {
			value, err := polyHelper.DeriveInterpolatingValue(xCoords, xCoords[i])
			if err != nil {
				t.Fatalf("DeriveInterpolatingValue failed for x_%d: %v", i+1, err)
			}
			if !value.Equal(want) {
				t.Errorf("Wrong interpolating value for x_%d", i+1)
			}
		}
	})

	t.Run("InterpolationErrorConditions", func(t *testing.T) {
		// Section 4.2: derive_interpolating_value raises error if:
		// 1) x_i is not in L, or
		// 2) any x-coordinate is represented more than once in L

		x1 := scalarFromUint64(grp, 1)
		x2 := scalarFromUint64(grp, 2)
		x3 := scalarFromUint64(grp, 3)
		x4 := scalarFromUint64(grp, 4)

		// Test 1: x_i not in L
		xCoords := []group.Scalar{x1, x2, x3}
		_, err := polyHelper.DeriveInterpolatingValue(xCoords, x4)
		if err == nil {
			t.Error("Should error when x_i is not in list")
		}

		// Test 2: Duplicate x-coordinate in L
		duplicateCoords := []group.Scalar{x1, x2, x2, x3}
		_, err = polyHelper.DeriveInterpolatingValue(duplicateCoords, x1)
		if err == nil {
			t.Error("Should error when list contains duplicate x-coordinates")
		}
	})
}

// TestSection4_3_ListOperations tests RFC 9591 Section 4.3
// list operation requirements
func TestSection4_3_ListOperations(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("EncodeGroupCommitmentList", func(t *testing.T) {
		// Section 4.3: encode_group_commitment_list concatenates the
		// serialized identifier, hiding and binding commitment of each entry
		commitments := randomCommitments(t, grp, 1, 2, 300)
		encoded, err := helpers.NewCommitmentListEncoder(grp).Encode(commitments)
		if err != nil {
			t.Fatalf("Encode failed: %v", err)
		}
		if want := encodeCommitments(t, grp, commitments); !bytes.Equal(encoded, want) {
			t.Errorf("Encoded list = %x, want %x", encoded, want)
		}
	})

	t.Run("ParticipantsFromCommitmentList", func(t *testing.T) {
		// Section 4.3: participants_from_commitment_list extracts the
		// identifiers in list order
		expectedIDs := []frost.Identifier{2, 5, 9}
		commitments := randomCommitments(t, grp, expectedIDs...)
		identifiers := helpers.NewCommitmentListEncoder(grp).GetParticipants(commitments)
		if !slices.Equal(identifiers, expectedIDs) {
			t.Errorf("Expected identifiers %v, got %v", expectedIDs, identifiers)
		}
	})

	t.Run("BindingFactorForParticipant", func(t *testing.T) {
		// Section 4.3: binding_factor_for_participant extracts a binding
		// factor for a specific participant

		bf1 := randomScalar(t, grp)
		bf2 := randomScalar(t, grp)
		bf3 := randomScalar(t, grp)

		bindingFactors := frost.BindingFactorList{
			{Identifier: 1, BindingFactor: bf1},
			{Identifier: 2, BindingFactor: bf2},
			{Identifier: 3, BindingFactor: bf3},
		}

		bfComputer := helpers.NewBindingFactorComputer(suite)

		// Test successful lookup
		bf, err := bfComputer.GetBindingFactor(bindingFactors, 2)
		if err != nil {
			t.Fatalf("GetBindingFactor failed: %v", err)
		}

		if !bf.Equal(bindingFactors[1].BindingFactor) {
			t.Error("Retrieved binding factor does not match expected value")
		}

		// Section 4.3: Raise error when participant is not known
		_, err = bfComputer.GetBindingFactor(bindingFactors, 99)
		if err == nil {
			t.Error("Should error for unknown participant")
		}
	})
}

// TestSection4_4_BindingFactors tests RFC 9591 Section 4.4
// binding factor computation requirements
func TestSection4_4_BindingFactors(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("ComputeBindingFactors", func(t *testing.T) {
		// Section 4.4: binding_factor = H1(group_public_key_enc || H4(msg) ||
		// H5(encoded_commitment_list) || SerializeScalar(identifier))
		groupPublicKey := randomElement(t, grp)
		commitments := randomCommitments(t, grp, 1, 2, 5)
		message := []byte("test message")

		bindingFactors, err := helpers.NewBindingFactorComputer(suite).Compute(groupPublicKey, commitments, message)
		if err != nil {
			t.Fatalf("Compute failed: %v", err)
		}
		if len(bindingFactors) != len(commitments) {
			t.Fatalf("Expected %d binding factors, got %d", len(commitments), len(bindingFactors))
		}

		prefix := slices.Concat(serializeElement(t, grp, groupPublicKey),
			suite.H4(message), suite.H5(encodeCommitments(t, grp, commitments)))
		for i, bf := range bindingFactors {
			id := commitments[i].Identifier
			if bf.Identifier != id {
				t.Errorf("Binding factor %d has identifier %d, want %d", i, bf.Identifier, id)
			}
			want := suite.H1(slices.Concat(prefix, grp.SerializeScalar(scalarFromUint64(grp, uint64(id)))))
			if !bf.BindingFactor.Equal(want) {
				t.Errorf("Binding factor for participant %d does not match the H1 formula", id)
			}
		}
	})

	t.Run("BindingFactorInputDependence", func(t *testing.T) {
		// Section 4.4: the binding factors are a function of the group public
		// key, the commitment list and the message
		groupPublicKey := randomElement(t, grp)
		commitments := randomCommitments(t, grp, 1, 2)
		message := []byte("test message")

		compute := func(key group.Element, list frost.CommitmentList, msg []byte) frost.BindingFactorList {
			t.Helper()
			factors, err := helpers.NewBindingFactorComputer(suite).Compute(key, list, msg)
			if err != nil {
				t.Fatalf("Compute failed: %v", err)
			}
			if len(factors) != len(list) {
				t.Fatalf("Expected %d binding factors, got %d", len(list), len(factors))
			}
			return factors
		}

		base := compute(groupPublicKey, commitments, message)
		same := compute(groupPublicKey, commitments, message)
		changed := map[string]frost.BindingFactorList{
			"group public key": compute(randomElement(t, grp), commitments, message),
			"commitment list":  compute(groupPublicKey, randomCommitments(t, grp, 1, 2), message),
			"message":          compute(groupPublicKey, commitments, []byte("other message")),
		}
		for i := range base {
			if !base[i].BindingFactor.Equal(same[i].BindingFactor) {
				t.Errorf("Binding factor %d differs for the same inputs", i)
			}
			for input, factors := range changed {
				if base[i].BindingFactor.Equal(factors[i].BindingFactor) {
					t.Errorf("Binding factor %d does not depend on the %s", i, input)
				}
			}
		}
	})
}

// TestSection4_5_GroupCommitment tests RFC 9591 Section 4.5
// group commitment computation requirements
func TestSection4_5_GroupCommitment(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("ComputeGroupCommitment", func(t *testing.T) {
		// Section 4.5: group_commitment is the sum over all participants of
		// hiding_nonce_commitment + binding_factor * binding_nonce_commitment.
		// The factors are listed in another order: they are looked up by identifier.
		commitments := randomCommitments(t, grp, 1, 2, 3)
		factors := map[frost.Identifier]group.Scalar{}
		var bindingFactors frost.BindingFactorList
		for _, id := range []frost.Identifier{3, 1, 2} {
			factors[id] = randomScalar(t, grp)
			bindingFactors = append(bindingFactors, frost.BindingFactor{Identifier: id, BindingFactor: factors[id]})
		}

		computer := helpers.NewGroupCommitmentComputer(grp)
		groupCommitment, err := computer.Compute(commitments, bindingFactors)
		if err != nil {
			t.Fatalf("Compute failed: %v", err)
		}

		expected := grp.Identity()
		for _, c := range commitments {
			expected = expected.Add(c.HidingNonceCommitment).
				Add(grp.ScalarMult(c.BindingNonceCommitment, factors[c.Identifier]))
		}
		if !groupCommitment.Equal(expected) {
			t.Error("Group commitment does not match the sum over all participants")
		}

		// binding_factor_for_participant raises "invalid participant"
		if _, err := computer.Compute(commitments, bindingFactors[:2]); err == nil {
			t.Error("Should error when a participant has no binding factor")
		}
	})

	t.Run("GroupCommitmentFormula", func(t *testing.T) {
		// Section 4.5: group_commitment = sum of
		// (hiding_nonce_commitment + binding_factor * binding_nonce_commitment)

		// One participant
		hidingNonce := randomScalar(t, grp)
		bindingNonce := randomScalar(t, grp)
		bindingFactor := randomScalar(t, grp)

		hidingCommitment := grp.ScalarBaseMult(hidingNonce)
		bindingCommitment := grp.ScalarBaseMult(bindingNonce)

		commitments := frost.CommitmentList{
			{
				Identifier:             1,
				HidingNonceCommitment:  hidingCommitment,
				BindingNonceCommitment: bindingCommitment,
			},
		}

		bindingFactors := frost.BindingFactorList{
			{
				Identifier:    1,
				BindingFactor: bindingFactor,
			},
		}

		gcComputer := helpers.NewGroupCommitmentComputer(grp)
		groupCommitment, err := gcComputer.Compute(commitments, bindingFactors)
		if err != nil {
			t.Fatalf("Compute failed: %v", err)
		}

		// Manually compute expected: hiding_commitment + (binding_factor * binding_commitment)
		expected := hidingCommitment.Add(grp.ScalarMult(bindingCommitment, bindingFactor))

		if !groupCommitment.Equal(expected) {
			t.Error("Group commitment does not match expected formula")
		}
	})
}

// TestSection4_6_SignatureChallenge tests RFC 9591 Section 4.6
// signature challenge computation requirements
func TestSection4_6_SignatureChallenge(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	compute := func(t *testing.T, commitment, key group.Element, message []byte) group.Scalar {
		t.Helper()
		challenge, err := helpers.NewChallengeComputer(suite).Compute(commitment, key, message)
		if err != nil {
			t.Fatalf("Compute failed: %v", err)
		}
		return challenge
	}

	t.Run("ChallengeInputDependence", func(t *testing.T) {
		// Section 4.6: the challenge is a function of group_commitment,
		// group_public_key, and msg
		commitment, key, message := randomElement(t, grp), randomElement(t, grp), []byte("test message")
		base := compute(t, commitment, key, message)

		if !base.Equal(compute(t, commitment, key, message)) {
			t.Error("Challenge should be the same for the same inputs")
		}
		if base.Equal(compute(t, randomElement(t, grp), key, message)) {
			t.Error("Challenge should depend on the group commitment")
		}
		if base.Equal(compute(t, commitment, randomElement(t, grp), message)) {
			t.Error("Challenge should depend on the group public key")
		}
		if base.Equal(compute(t, commitment, key, []byte("other message"))) {
			t.Error("Challenge should depend on the message")
		}
	})

	t.Run("ChallengeUsesH2", func(t *testing.T) {
		// Section 4.6: challenge = H2(group_comm_enc || group_public_key_enc || msg)
		commitment, key, message := randomElement(t, grp), randomElement(t, grp), []byte("test message")
		want := suite.H2(slices.Concat(serializeElement(t, grp, commitment), serializeElement(t, grp, key), message))
		if !compute(t, commitment, key, message).Equal(want) {
			t.Error("Challenge does not match H2 computation")
		}
	})
}
