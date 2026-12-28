package rfc

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// signValues holds the values that sign and verify_signature_share derive from
// the message and the commitment list.
type signValues struct {
	bindingFactors  map[frost.Identifier]group.Scalar
	groupCommitment group.Element
	lambdas         map[frost.Identifier]group.Scalar
	challenge       group.Scalar
}

// deriveSignValues follows Sections 4.2 and 4.4 to 4.6 with the hash and group
// functions only, so that it does not depend on pkg/frost/helpers.
func (g *signingGroup) deriveSignValues(t testing.TB, msg []byte, commitments frost.CommitmentList) signValues {
	t.Helper()
	grp := g.suite.Group()
	publicKeyEnc := serializeElement(t, grp, g.publicKey)
	prefix := slices.Concat(publicKeyEnc, g.suite.H4(msg), g.suite.H5(encodeCommitments(t, grp, commitments)))

	ids := make([]frost.Identifier, len(commitments))
	for i, c := range commitments {
		ids[i] = c.Identifier
	}

	values := signValues{
		bindingFactors:  make(map[frost.Identifier]group.Scalar),
		groupCommitment: grp.Identity(),
		lambdas:         make(map[frost.Identifier]group.Scalar),
	}
	for _, c := range commitments {
		factor := g.suite.H1(slices.Concat(prefix, grp.SerializeScalar(scalarFromUint64(grp, uint64(c.Identifier)))))
		values.bindingFactors[c.Identifier] = factor
		values.groupCommitment = values.groupCommitment.
			Add(c.HidingNonceCommitment).
			Add(grp.ScalarMult(c.BindingNonceCommitment, factor))
		values.lambdas[c.Identifier] = computeLagrangeCoefficient(grp, c.Identifier, ids)
	}
	values.challenge = g.suite.H2(slices.Concat(serializeElement(t, grp, values.groupCommitment), publicKeyEnc, msg))
	return values
}

// invert returns the inverse of s and stops the test if s has none.
func invert(t testing.TB, s group.Scalar) group.Scalar {
	t.Helper()
	inverse, err := s.Inv()
	if err != nil {
		t.Fatalf("Inv failed: %v", err)
	}
	return inverse
}

// sharesWithOneChanged returns the shares of participants 1 and 2, with one
// added to the share of the participant changed.
func (g *signingGroup) sharesWithOneChanged(t testing.TB, msg []byte, changed frost.Identifier) (frost.CommitmentList, []frost.SignatureShare) {
	t.Helper()
	nonces, commitments := g.roundOne(t, 1, 2)
	shares := g.roundTwo(t, nonces, msg, commitments)
	share := &shares[changed-1]
	share.SignatureShare = share.SignatureShare.Add(scalarFromUint64(g.suite.Group(), 1))
	return commitments, shares
}

func TestSection5_1_RoundOneCommitment(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	g := newSigningGroup(t, suite, 2, 3)

	t.Run("CommitmentGeneration", func(t *testing.T) {
		// Section 5.1: commit returns a pair of nonces and a pair of
		// commitments, and the participant keeps both for the second round
		nonces, commitments := g.roundOne(t, 1)

		for name, nonce := range map[string]group.Scalar{
			"hiding":  nonces[1].HidingNonce,
			"binding": nonces[1].BindingNonce,
		} {
			decoded, err := grp.DeserializeScalar(grp.SerializeScalar(nonce))
			if err != nil {
				t.Fatalf("The %s nonce is not a valid scalar encoding: %v", name, err)
			}
			if !decoded.Equal(nonce) {
				t.Errorf("The decoded %s nonce does not match", name)
			}
		}
		if commitments[0].Identifier != 1 {
			t.Errorf("Expected identifier 1, got %d", commitments[0].Identifier)
		}
		stored := nonces[1].Commitments
		if stored.Identifier != commitments[0].Identifier ||
			!stored.HidingNonceCommitment.Equal(commitments[0].HidingNonceCommitment) ||
			!stored.BindingNonceCommitment.Equal(commitments[0].BindingNonceCommitment) {
			t.Error("The commitments stored with the nonces differ from the published ones")
		}
	})

	t.Run("NonceGenerationAlgorithm", func(t *testing.T) {
		// Section 5.1: hiding_nonce = nonce_generate(sk_i) and
		// binding_nonce = nonce_generate(sk_i), each with its own 32 random bytes
		hidingRandomness := bytes.Repeat([]byte{0xa5}, 32)
		bindingRandomness := bytes.Repeat([]byte{0x5a}, 32)

		replaceRandomness(t, hidingRandomness, bindingRandomness)

		nonces, _ := g.roundOne(t, 1)
		secret := grp.SerializeScalar(g.keyPackages[1].SecretShare)
		if !nonces[1].HidingNonce.Equal(suite.H3(slices.Concat(hidingRandomness, secret))) {
			t.Error("HidingNonce does not match H3(random_bytes || secret_enc)")
		}
		if !nonces[1].BindingNonce.Equal(suite.H3(slices.Concat(bindingRandomness, secret))) {
			t.Error("BindingNonce does not match H3(random_bytes || secret_enc)")
		}
	})

	t.Run("CommitmentFormat", func(t *testing.T) {
		// Section 5.1: hiding_nonce_commitment = G.ScalarBaseMult(hiding_nonce)
		// and binding_nonce_commitment = G.ScalarBaseMult(binding_nonce)
		nonces, commitments := g.roundOne(t, 1)

		if !commitments[0].HidingNonceCommitment.Equal(grp.ScalarBaseMult(nonces[1].HidingNonce)) {
			t.Error("HidingNonceCommitment does not match G.ScalarBaseMult(hiding_nonce)")
		}
		if !commitments[0].BindingNonceCommitment.Equal(grp.ScalarBaseMult(nonces[1].BindingNonce)) {
			t.Error("BindingNonceCommitment does not match G.ScalarBaseMult(binding_nonce)")
		}
	})

	t.Run("FreshNoncesPerCall", func(t *testing.T) {
		// Section 5.1: nonces MUST NOT be used in more than one invocation of
		// sign, so each call of commit returns new ones
		nonces1, commitments1 := g.roundOne(t, 1)
		nonces2, commitments2 := g.roundOne(t, 1)

		seenNonces := make(map[string]bool)
		for _, nonces := range []frost.SigningNonces{nonces1[1], nonces2[1]} {
			seenNonces[string(nonces.HidingNonce.Bytes())] = true
			seenNonces[string(nonces.BindingNonce.Bytes())] = true
		}
		if len(seenNonces) != 4 {
			t.Errorf("Two RoundOne calls gave %d different nonces, want 4", len(seenNonces))
		}
		if commitments1[0].HidingNonceCommitment.Equal(commitments2[0].HidingNonceCommitment) {
			t.Error("Multiple RoundOne calls should produce different hiding commitments")
		}
		if commitments1[0].BindingNonceCommitment.Equal(commitments2[0].BindingNonceCommitment) {
			t.Error("Multiple RoundOne calls should produce different binding commitments")
		}
	})

	t.Run("CommitmentsAreValidElements", func(t *testing.T) {
		// Section 5: Elements received over the network are deserialized with
		// DeserializeElement, which rejects the identity element (Section 3.1)
		_, commitments := g.roundOne(t, 1)

		for name, commitment := range map[string]group.Element{
			"hiding":  commitments[0].HidingNonceCommitment,
			"binding": commitments[0].BindingNonceCommitment,
		} {
			decoded, err := grp.DeserializeElement(serializeElement(t, grp, commitment))
			if err != nil {
				t.Fatalf("The %s commitment is not a valid element encoding: %v", name, err)
			}
			if !decoded.Equal(commitment) {
				t.Errorf("The decoded %s commitment does not match", name)
			}
		}
	})
}

// countingParticipant counts the calls of RoundTwo.
type countingParticipant struct {
	signing.Participant
	roundTwoCalls int
}

func (p *countingParticipant) RoundTwo(nonces frost.SigningNonces, msg []byte, commitments frost.CommitmentList) (frost.SignatureShare, error) {
	p.roundTwoCalls++
	return p.Participant.RoundTwo(nonces, msg, commitments)
}

func TestSection5_2_RoundTwoSignatureShareGeneration(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	g := newSigningGroup(t, suite, 2, 3)
	message := []byte("Test message for FROST signing")

	t.Run("OwnCommitmentListEntry", func(t *testing.T) {
		// Section 5.2: each participant MUST ensure that its identifier and
		// commitments (from the first round) appear in commitment_list
		for _, id := range []frost.Identifier{1, 2} {
			for _, tc := range []struct {
				name   string
				change func(own *frost.SigningCommitments)
				want   error
			}{
				{"unchanged", func(*frost.SigningCommitments) {}, nil},
				{"other hiding commitment", func(own *frost.SigningCommitments) {
					own.HidingNonceCommitment = randomElement(t, grp)
				}, errOwnCommitments},
				{"other binding commitment", func(own *frost.SigningCommitments) {
					own.BindingNonceCommitment = randomElement(t, grp)
				}, errOwnCommitments},
				{"exchanged commitments", func(own *frost.SigningCommitments) {
					own.HidingNonceCommitment, own.BindingNonceCommitment = own.BindingNonceCommitment, own.HidingNonceCommitment
				}, errOwnCommitments},
				{"other identifier", func(own *frost.SigningCommitments) { own.Identifier = 3 }, errOwnCommitments},
			} {
				nonces, commitments := g.roundOne(t, 1, 2)
				tc.change(&commitments[id-1])
				slices.SortFunc(commitments, func(a, b frost.SigningCommitments) int { return cmp.Compare(a.Identifier, b.Identifier) })
				participant := &countingParticipant{Participant: g.participants[id]}

				share, err := signShare(participant, nonces[id], message, commitments)
				if !errors.Is(err, tc.want) {
					t.Errorf("%s: participant %d returned %v, want %v", tc.name, id, err, tc.want)
				}
				if tc.want == nil {
					if participant.roundTwoCalls != 1 || share.SignatureShare == nil {
						t.Errorf("%s: participant %d made no share", tc.name, id)
					}
				} else if participant.roundTwoCalls != 0 || share.SignatureShare != nil {
					t.Errorf("%s: participant %d made a share", tc.name, id)
				}
			}
		}
	})

	t.Run("SignatureShareGeneration", func(t *testing.T) {
		// Section 5.2: each signer produces its own signature share, a Scalar
		nonces, commitments := g.roundOne(t, 1, 2)
		shares := g.roundTwo(t, nonces, message, commitments)

		for i, id := range []frost.Identifier{1, 2} {
			if shares[i].Identifier != id {
				t.Errorf("Expected identifier %d, got %d", id, shares[i].Identifier)
			}
			decoded, err := grp.DeserializeScalar(grp.SerializeScalar(shares[i].SignatureShare))
			if err != nil {
				t.Fatalf("Share of participant %d is not a valid scalar encoding: %v", id, err)
			}
			if !decoded.Equal(shares[i].SignatureShare) {
				t.Errorf("Decoded share of participant %d does not match", id)
			}
		}
		if shares[0].SignatureShare.Equal(shares[1].SignatureShare) {
			t.Error("Two participants should produce different signature shares")
		}
	})

	t.Run("BindingFactorComputation", func(t *testing.T) {
		// Section 5.2: sign uses the binding factor of this participant from
		// compute_binding_factors(group_public_key, commitment_list, msg).
		// The factor is recovered from the share with the known nonces and key.
		for _, msg := range [][]byte{[]byte("Message 1"), []byte("Message 2")} {
			nonces, commitments := g.roundOne(t, 1, 2)
			values := g.deriveSignValues(t, msg, commitments)

			// The nonces are read before RoundTwo uses them
			knownParts := make(map[frost.Identifier]group.Scalar)
			inverseNonces := make(map[frost.Identifier]group.Scalar)
			for id, nonce := range nonces {
				keyPart := values.lambdas[id].Mul(g.keyPackages[id].SecretShare).Mul(values.challenge)
				knownParts[id] = nonce.HidingNonce.Add(keyPart)
				inverseNonces[id] = invert(t, nonce.BindingNonce)
			}

			for _, share := range g.roundTwo(t, nonces, msg, commitments) {
				id := share.Identifier
				factor := share.SignatureShare.Sub(knownParts[id]).Mul(inverseNonces[id])
				if !factor.Equal(values.bindingFactors[id]) {
					t.Errorf("Share of participant %d for %q does not use the binding factor of Section 4.4", id, msg)
				}
			}
		}
	})

	t.Run("GroupCommitmentComputation", func(t *testing.T) {
		// Section 5.2: group_commitment = compute_group_commitment(
		// commitment_list, binding_factor_list). The signers and the aggregator
		// must agree on it, or the signature does not verify.
		nonces, commitments := g.roundOne(t, 1, 2)
		signature := g.aggregate(t, message, commitments, g.roundTwo(t, nonces, message, commitments))

		if !signature.R.Equal(g.deriveSignValues(t, message, commitments).groupCommitment) {
			t.Error("R does not match the group commitment of Section 4.5")
		}
		g.requireVerifies(t, message, signature)
	})

	t.Run("ChallengeComputation", func(t *testing.T) {
		// Section 5.2: challenge = compute_challenge(group_commitment,
		// group_public_key, msg). The challenge is recovered from the share with
		// the known nonces and key.
		for _, msg := range [][]byte{[]byte("First message"), []byte("Second message")} {
			nonces, commitments := g.roundOne(t, 1, 2)
			values := g.deriveSignValues(t, msg, commitments)

			// The nonces are read before RoundTwo uses them
			nonceParts := make(map[frost.Identifier]group.Scalar)
			for id, nonce := range nonces {
				nonceParts[id] = nonce.HidingNonce.Add(nonce.BindingNonce.Mul(values.bindingFactors[id]))
			}

			for _, share := range g.roundTwo(t, nonces, msg, commitments) {
				id := share.Identifier
				challenge := share.SignatureShare.Sub(nonceParts[id]).
					Mul(invert(t, values.lambdas[id].Mul(g.keyPackages[id].SecretShare)))
				if !challenge.Equal(values.challenge) {
					t.Errorf("Share of participant %d for %q does not use the challenge of Section 4.6", id, msg)
				}
			}
		}
	})

	t.Run("SignatureShareFormat", func(t *testing.T) {
		// Section 5.2: sig_share = hiding_nonce + (binding_nonce * binding_factor)
		// + (lambda_i * sk_i * challenge)
		nonces, commitments := g.roundOne(t, 1, 3)
		values := g.deriveSignValues(t, message, commitments)

		// The nonces are read before RoundTwo uses them
		expected := make(map[frost.Identifier]group.Scalar)
		for id, nonce := range nonces {
			expected[id] = nonce.HidingNonce.
				Add(nonce.BindingNonce.Mul(values.bindingFactors[id])).
				Add(values.lambdas[id].Mul(g.keyPackages[id].SecretShare).Mul(values.challenge))
		}

		for _, share := range g.roundTwo(t, nonces, message, commitments) {
			id := share.Identifier
			if !share.SignatureShare.Equal(expected[id]) {
				t.Errorf("Share of participant %d does not match the formula", id)
			}
			if n := len(grp.SerializeScalar(share.SignatureShare)); n != grp.ScalarLength() {
				t.Errorf("Expected share length %d, got %d", grp.ScalarLength(), n)
			}
		}
	})

	t.Run("DifferentParticipantCombinations", func(t *testing.T) {
		// Section 5.2: the Coordinator chooses the participants, a number of at
		// least MIN_PARTICIPANTS
		for _, ids := range [][]frost.Identifier{{1, 2}, {1, 3}, {2, 3}} {
			g.requireVerifies(t, message, g.sign(t, message, ids...))
		}
	})
}

func TestSection5_3_SignatureShareAggregation(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	g := newSigningGroup(t, suite, 2, 3)
	message := []byte("Test message for aggregation")

	t.Run("AggregationOfValidShares", func(t *testing.T) {
		// Section 5.3: the aggregate signature will verify successfully if all
		// signature shares are valid
		nonces, commitments := g.roundOne(t, 1, 2)
		shares := g.roundTwo(t, nonces, message, commitments)
		for _, share := range shares {
			if err := g.participants[1].VerifySignatureShare(share, message, commitments); err != nil {
				t.Fatalf("Share of participant %d is not valid: %v", share.Identifier, err)
			}
		}
		g.requireVerifies(t, message, g.aggregate(t, message, commitments, shares))
	})

	t.Run("FinalSignatureVerification", func(t *testing.T) {
		// Section 5.3: the Coordinator SHOULD verify the signature using the
		// group public key before it publishes the signature
		signature := g.sign(t, message, 1, 2)
		g.requireVerifies(t, message, signature)
		g.requireRejected(t, []byte("Another message"), signature)

		other := newSigningGroup(t, suite, 2, 3)
		other.requireRejected(t, message, signature)
	})

	t.Run("ThresholdParticipants", func(t *testing.T) {
		// Section 5.3: MIN_PARTICIPANTS <= NUM_PARTICIPANTS, here equal
		nonces, commitments := g.roundOne(t, 1, 2)
		shares := g.roundTwo(t, nonces, message, commitments)
		g.requireVerifies(t, message, g.aggregate(t, message, commitments, shares))

		_, err := g.aggregator.Aggregate(g.publicKey, commitments, message, shares[:1])
		if !errors.Is(err, frost.ErrInsufficientParticipants) {
			t.Errorf("Aggregate of one share returned %v, want ErrInsufficientParticipants", err)
		}
	})

	t.Run("MoreThanThresholdParticipants", func(t *testing.T) {
		// Section 5.3: NUM_PARTICIPANTS <= MAX_PARTICIPANTS, here equal
		g.requireVerifies(t, message, g.sign(t, message, 1, 2, 3))
	})

	t.Run("SubsetOfSharesFailsVerification", func(t *testing.T) {
		// Section 5.3: subsets of valid signature shares will not yield a valid
		// aggregate signature themselves
		nonces, commitments := g.roundOne(t, 1, 2, 3)
		shares := g.roundTwo(t, nonces, message, commitments)
		for i := range shares {
			subset := slices.Delete(slices.Clone(shares), i, i+1)
			g.requireNoValidSignature(t, message, commitments, subset, frost.ErrInsufficientParticipants)
		}
	})

	t.Run("InvalidShareFailsVerification", func(t *testing.T) {
		// Section 5.3: the verification of the aggregate signature fails if a
		// signature share is not valid
		for _, changed := range []frost.Identifier{1, 2} {
			commitments, shares := g.sharesWithOneChanged(t, message, changed)
			g.requireNoValidSignature(t, message, commitments, shares, frost.ErrInvalidSignatureShare)
		}
	})

	t.Run("AggregationAlgorithm", func(t *testing.T) {
		// Section 5.3: aggregate returns (group_commitment, z), where z is the
		// sum of the signature shares
		nonces, commitments := g.roundOne(t, 1, 2)
		shares := g.roundTwo(t, nonces, message, commitments)
		signature := g.aggregate(t, message, commitments, shares)

		if !signature.R.Equal(g.deriveSignValues(t, message, commitments).groupCommitment) {
			t.Error("Aggregated R does not match the group commitment")
		}
		z := grp.NewScalar()
		for _, share := range shares {
			z = z.Add(share.SignatureShare)
		}
		if !signature.Z.Equal(z) {
			t.Error("Aggregated z does not match sum of signature shares")
		}
	})
}

func TestSection5_4_IdentifiableAbort(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	g := newSigningGroup(t, suite, 2, 3)
	message := []byte("Test message for identifiable abort")

	t.Run("IndividualSignatureShareVerification", func(t *testing.T) {
		// Section 5.4: shares are checked with verify_signature_share, which
		// needs only public values, so participant 3 can check the other shares
		nonces, commitments := g.roundOne(t, 1, 2)
		for _, share := range g.roundTwo(t, nonces, message, commitments) {
			if err := g.participants[3].VerifySignatureShare(share, message, commitments); err != nil {
				t.Errorf("Valid signature share from participant %d should verify: %v", share.Identifier, err)
			}
		}
	})

	t.Run("DetectionOfInvalidShares", func(t *testing.T) {
		// Section 5.3: verify_signature_share is True if the signature share is
		// valid, and False otherwise
		nonces, commitments := g.roundOne(t, 1, 2)
		verifier := g.participants[1]
		for _, valid := range g.roundTwo(t, nonces, message, commitments) {
			id := valid.Identifier
			changed := valid
			changed.SignatureShare = valid.SignatureShare.Add(scalarFromUint64(grp, 1))
			otherSigner := valid
			otherSigner.Identifier = 3 - id

			if err := verifier.VerifySignatureShare(valid, message, commitments); err != nil {
				t.Errorf("Valid signature share of participant %d should verify: %v", id, err)
			}
			if err := verifier.VerifySignatureShare(changed, message, commitments); err == nil {
				t.Errorf("Changed signature share of participant %d should not verify", id)
			}
			if err := verifier.VerifySignatureShare(otherSigner, message, commitments); err == nil {
				t.Errorf("Signature share of participant %d should not verify for another participant", id)
			}
			if err := verifier.VerifySignatureShare(valid, []byte("Another message"), commitments); err == nil {
				t.Errorf("Signature share of participant %d should not verify for another message", id)
			}
		}
	})

	t.Run("IdentificationOfMisbehavingParticipants", func(t *testing.T) {
		// Section 5.4: misbehaving participants that produce invalid shares are
		// identified by checking the share of each participant
		for _, changed := range []frost.Identifier{1, 2} {
			commitments, shares := g.sharesWithOneChanged(t, message, changed)

			var misbehaving []frost.Identifier
			for _, share := range shares {
				if err := g.participants[1].VerifySignatureShare(share, message, commitments); err != nil {
					misbehaving = append(misbehaving, share.Identifier)
				}
			}
			if !slices.Equal(misbehaving, []frost.Identifier{changed}) {
				t.Errorf("Identified participants %v, want [%d]", misbehaving, changed)
			}
		}
	})

	t.Run("VerificationEquation", func(t *testing.T) {
		// Section 5.3: l = G.ScalarBaseMult(sig_share_i),
		// r = comm_share + G.ScalarMult(PK_i, challenge * lambda_i),
		// return l == r
		nonces, commitments := g.roundOne(t, 1, 2)
		values := g.deriveSignValues(t, message, commitments)

		for i, share := range g.roundTwo(t, nonces, message, commitments) {
			id := share.Identifier
			commShare := commitments[i].HidingNonceCommitment.
				Add(grp.ScalarMult(commitments[i].BindingNonceCommitment, values.bindingFactors[id]))
			publicShare := grp.ScalarBaseMult(g.keyPackages[id].SecretShare)
			r := commShare.Add(grp.ScalarMult(publicShare, values.challenge.Mul(values.lambdas[id])))

			if !grp.ScalarBaseMult(share.SignatureShare).Equal(r) {
				t.Errorf("Share of participant %d does not satisfy the equation", id)
			}
			if err := g.participants[1].VerifySignatureShare(share, message, commitments); err != nil {
				t.Errorf("VerifySignatureShare rejects the share of participant %d: %v", id, err)
			}
		}
	})
}

func TestSection5_CompleteProtocolFlow(t *testing.T) {
	suite := ristretto255_sha512.New()

	t.Run("Complete2of3Protocol", func(t *testing.T) {
		message := []byte("Complete protocol test message")
		g := newSigningGroup(t, suite, 2, 3)
		g.requireVerifies(t, message, g.sign(t, message, 1, 2))
	})

	t.Run("Complete3of5Protocol", func(t *testing.T) {
		message := []byte("3-of-5 threshold test")
		g := newSigningGroup(t, suite, 3, 5)
		g.requireVerifies(t, message, g.sign(t, message, 1, 3, 5))
	})

	t.Run("DifferentMessages", func(t *testing.T) {
		// Section 5.2: msg is a byte string, which includes the empty one
		g := newSigningGroup(t, suite, 2, 3)
		for _, message := range [][]byte{
			[]byte("Message 1"),
			[]byte("Message 2"),
			{},
			{0x00, 0x01, 0x02, 0xFF},
		} {
			signature := g.sign(t, message, 1, 2)
			g.requireVerifies(t, message, signature)
			g.requireRejected(t, slices.Concat(message, []byte{0xFF}), signature)
		}
	})

	t.Run("InterleavedSigningSessions", func(t *testing.T) {
		// Section 5: the commitments of round one are for one use, so two
		// sessions that overlap have their own nonces and both complete
		message := []byte("Same message, different sessions")
		g := newSigningGroup(t, suite, 2, 3)

		nonces1, commitments1 := g.roundOne(t, 1, 2)
		nonces2, commitments2 := g.roundOne(t, 1, 2)
		signature2 := g.aggregate(t, message, commitments2, g.roundTwo(t, nonces2, message, commitments2))
		signature1 := g.aggregate(t, message, commitments1, g.roundTwo(t, nonces1, message, commitments1))

		g.requireVerifies(t, message, signature1)
		g.requireVerifies(t, message, signature2)
		if signature1.R.Equal(signature2.R) {
			t.Error("Different sessions should produce signatures with different R values")
		}
		if signature1.Z.Equal(signature2.Z) {
			t.Error("Different sessions should produce signatures with different Z values")
		}
	})

	t.Run("CoordinatorIntegration", func(t *testing.T) {
		// Section 5: the Coordinator determines the participants, coordinates
		// the rounds and aggregates the shares
		message := []byte("Coordinator test message")
		g := newSigningGroup(t, suite, 2, 3)
		coordinator := signing.NewCoordinatorWithPublicKey(suite, g.participants, g.aggregator, g.publicKey)

		commitments, err := coordinator.RequestCommitments([]frost.Identifier{2, 1}, message)
		if err != nil {
			t.Fatalf("RequestCommitments failed: %v", err)
		}
		if len(commitments) != 2 || commitments[0].Identifier != 1 || commitments[1].Identifier != 2 {
			t.Fatalf("Commitments are not those of participants 1 and 2 in ascending order: %v", commitments)
		}
		shares, err := coordinator.RequestSignatureShares(commitments, message)
		if err != nil {
			t.Fatalf("RequestSignatureShares failed: %v", err)
		}
		g.requireVerifies(t, message, g.aggregate(t, message, commitments, shares))

		signature, err := coordinator.Sign([]frost.Identifier{1, 3}, message)
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		g.requireVerifies(t, message, signature)
	})
}

func TestSection5_1_NoncesAreUsedOnce(t *testing.T) {
	suite := ristretto255_sha512.New()
	g := newSigningGroup(t, suite, 2, 2)

	t.Run("CoordinatorUsesNoncesOnce", func(t *testing.T) {
		// Section 5.1: the nonces MUST NOT be used in more than one invocation
		// of sign
		coordinator := signing.NewCoordinatorWithPublicKey(suite, g.participants, g.aggregator, g.publicKey)
		message := []byte("First message")

		commitments, err := coordinator.RequestCommitments([]frost.Identifier{1, 2}, message)
		if err != nil {
			t.Fatalf("RequestCommitments failed: %v", err)
		}
		if _, err := coordinator.RequestSignatureShares(commitments, message); err != nil {
			t.Fatalf("RequestSignatureShares failed: %v", err)
		}
		// A request stops at the first participant without nonces, so each
		// participant gets a request of its own. With nonces it would return
		// ErrInsufficientParticipants.
		for i, c := range commitments {
			_, err := coordinator.RequestSignatureShares(commitments[i:i+1], []byte("Second message"))
			if !errors.Is(err, frost.ErrInvalidNonce) {
				t.Errorf("Second use of the nonces of participant %d returned %v, want ErrInvalidNonce", c.Identifier, err)
			}
		}
	})
}

func TestSection5_SignatureUniqueness(t *testing.T) {
	// Section 5.1: every session has fresh nonces, so signatures of one message
	// by the same participants differ
	const sessions = 10
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 2)
	message := []byte("Same message")

	rValues := make(map[string]bool)
	zValues := make(map[string]bool)
	for range sessions {
		signature := g.sign(t, message, 1, 2)
		g.requireVerifies(t, message, signature)
		rValues[string(signature.R.Bytes())] = true
		zValues[string(signature.Z.Bytes())] = true
	}
	if len(rValues) != sessions || len(zValues) != sessions {
		t.Errorf("%d signatures have %d different R and %d different Z values", sessions, len(rValues), len(zValues))
	}
}
