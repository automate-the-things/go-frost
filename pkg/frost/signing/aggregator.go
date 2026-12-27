package signing

import (
	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers"
)

// Aggregator aggregates signature shares from participants into a complete signature.
type Aggregator interface {
	// Aggregate combines signature shares from threshold participants into a complete signature.
	//
	// Inputs:
	// - groupPublicKey: The group's public key (needed for binding factor computation)
	// - commitmentList: Sorted list of participant commitments from round one
	// - msg: The message being signed
	// - signatureShares: List of signature shares from round two
	//
	// Outputs:
	// - signature: The complete FROST threshold signature
	//
	// The aggregated signature is (R, z) where:
	// - R is the group commitment point
	// - z is the sum of all signature shares
	//
	// Errors:
	// - Returns error if insufficient signature shares
	// - Returns error if commitment list is invalid
	Aggregate(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte, signatureShares []frost.SignatureShare) (frost.Signature, error)

	// AggregateWithVerification combines signature shares with identifiable abort protection.
	//
	// This method verifies each signature share before aggregation, enabling
	// identification of malicious participants who provide invalid shares.
	// This implements RFC 9591 Section 5.4 (Identifiable Abort).
	//
	// Inputs:
	// - groupPublicKey: The group's public key (needed for binding factor computation)
	// - commitmentList: Sorted list of participant commitments from round one
	// - msg: The message being signed
	// - signatureShares: List of signature shares from round two
	// - verificationShares: Public key shares for all participants (for share verification)
	//
	// Outputs:
	// - signature: The complete FROST threshold signature
	//
	// Errors:
	// - Returns error if any signature share fails verification (identifies malicious participant)
	// - Returns error if insufficient signature shares
	// - Returns error if commitment list is invalid
	//
	// Security: Enabling identifiable abort prevents malicious participants from causing
	// signature failure without detection. The cost is additional verification overhead.
	AggregateWithVerification(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte, signatureShares []frost.SignatureShare, verificationShares []frost.VerificationShare) (frost.Signature, error)

	// Verify verifies a FROST signature against a message and public key.
	//
	// Inputs:
	// - msg: The message that was signed
	// - signature: The FROST signature to verify
	// - publicKey: The group's public key
	//
	// Errors:
	// - Returns error if signature verification fails
	//
	// Verification checks: ScalarBaseMult(z) == R + challenge * publicKey
	Verify(msg []byte, signature frost.Signature, publicKey group.Element) error
}

// NewAggregator creates a new signature aggregator.
func NewAggregator(suite ciphersuite.Ciphersuite, minSigners uint32) Aggregator {
	return &aggregator{
		suite:      suite,
		minSigners: minSigners,
	}
}

type aggregator struct {
	suite      ciphersuite.Ciphersuite
	minSigners uint32
}

// Aggregate implements Aggregator.Aggregate
//
// Combines signature shares from threshold participants into a complete signature.
// The aggregated signature is (R, z) where:
// - R is the group commitment point
// - z is the sum of all signature shares
//
// Algorithm (from RFC 9591 Section 5.3):
// 1. Validate commitment list (must be sorted and non-empty)
// 2. Check that len(signatureShares) >= minSigners
// 3. Compute binding factors for all participants
// 4. Compute group commitment R
// 5. Initialize z = 0
// 6. For each signature share: z = z + signature_share
// 7. Return signature (R, z)
func (a *aggregator) Aggregate(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte, signatureShares []frost.SignatureShare) (frost.Signature, error) {
	// 1-2. Validate the inputs
	if err := validateAggregateInputs(a.suite.Group(), groupPublicKey, commitmentList, signatureShares, a.minSigners); err != nil {
		return frost.Signature{}, err
	}

	// 3-4. Compute binding factors and group commitment R
	_, groupCommitment, err := computeGroupCommitment(a.suite, groupPublicKey, commitmentList, msg)
	if err != nil {
		return frost.Signature{}, err
	}

	// 5-7. Sum the shares and return signature (R, z)
	return sumSignatureShares(a.suite.Group(), groupCommitment, signatureShares), nil
}

// AggregateWithVerification implements Aggregator.AggregateWithVerification
//
// Combines signature shares with identifiable abort protection by verifying
// each share before aggregation. This implements RFC 9591 Section 5.4.
//
// Algorithm:
// 1-4. Same as Aggregate (validate, compute binding factors, group commitment)
//  5. For each signature share:
//     a. Find participant's verification key
//     b. Verify share using verification equation
//     c. If verification fails, return error identifying the malicious participant
//  6. Sum all signature shares into z (only if all shares verified)
//  7. Return signature (R, z)
func (a *aggregator) AggregateWithVerification(groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte, signatureShares []frost.SignatureShare, verificationShares []frost.VerificationShare) (frost.Signature, error) {
	// 1-2. Validate the inputs
	if err := validateAggregateInputs(a.suite.Group(), groupPublicKey, commitmentList, signatureShares, a.minSigners); err != nil {
		return frost.Signature{}, err
	}

	if len(verificationShares) == 0 {
		return frost.Signature{}, frost.NewParameterError("verificationShares", "cannot be empty for verification", frost.ErrInvalidParameters)
	}

	// 3-4. Compute binding factors, group commitment R and challenge
	verifier, err := newShareVerifier(a.suite, groupPublicKey, commitmentList, msg)
	if err != nil {
		return frost.Signature{}, err
	}

	// 5. Verify each signature share before aggregating
	for _, share := range signatureShares {
		// The first entry for an identifier counts
		var verificationKey group.Element
		for _, vs := range verificationShares {
			if vs.Identifier == share.Identifier {
				verificationKey = vs.VerificationKey
				break
			}
		}

		if verificationKey == nil {
			return frost.Signature{}, frost.NewParticipantError(share.Identifier,
				"verification key not found", frost.ErrInvalidParameters)
		}

		if err := verifier.verify(share, verificationKey); err != nil {
			return frost.Signature{}, err
		}
	}

	// 6-7. All shares verified: sum them and return signature (R, z)
	return sumSignatureShares(a.suite.Group(), verifier.groupCommitment, signatureShares), nil
}

// validateAggregateInputs checks the commitment list, the group public key and
// the number of signature shares, in this order.
func validateAggregateInputs(grp group.Group, groupPublicKey group.Element, commitmentList frost.CommitmentList, signatureShares []frost.SignatureShare, minSigners uint32) error {
	if err := helpers.NewCommitmentListEncoder(grp).ValidateCommitmentList(commitmentList); err != nil {
		return err
	}
	if groupPublicKey == nil {
		return frost.NewParameterError("groupPublicKey", "cannot be nil", frost.ErrInvalidParameters)
	}
	if uint(len(signatureShares)) < uint(minSigners) {
		return frost.ErrInsufficientParticipants
	}
	return nil
}

// computeGroupCommitment returns the binding factors and the group commitment.
// A group commitment that is the identity element is an error: the commitments
// cancel out, which can indicate an attack.
func computeGroupCommitment(suite ciphersuite.Ciphersuite, groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte) (frost.BindingFactorList, group.Element, error) {
	bindingFactors, err := helpers.NewBindingFactorComputer(suite).Compute(groupPublicKey, commitmentList, msg)
	if err != nil {
		return nil, nil, err
	}
	groupCommitment, err := helpers.NewGroupCommitmentComputer(suite.Group()).Compute(commitmentList, bindingFactors)
	if err != nil {
		return nil, nil, err
	}
	if groupCommitment.IsIdentity() {
		return nil, nil, frost.NewVerificationError("groupCommitment",
			"group commitment is identity element", frost.ErrIdentityElement)
	}
	return bindingFactors, groupCommitment, nil
}

// sumSignatureShares returns the signature (R, z) with z the sum of all shares.
func sumSignatureShares(grp group.Group, groupCommitment group.Element, signatureShares []frost.SignatureShare) frost.Signature {
	z := grp.NewScalar()
	for _, share := range signatureShares {
		z = z.Add(share.SignatureShare)
	}
	return frost.Signature{R: groupCommitment, Z: z}
}

// shareVerifier holds the values that the checks of all signature shares of one
// signature have in common.
type shareVerifier struct {
	suite              ciphersuite.Ciphersuite
	commitmentList     frost.CommitmentList
	bindingFactors     frost.BindingFactorList  // in the order of commitmentList
	indexes            map[frost.Identifier]int // positions in both lists
	groupCommitment    group.Element
	challenge          group.Scalar
	participantScalars []group.Scalar
}

// newShareVerifier computes the common values from validated inputs.
func newShareVerifier(suite ciphersuite.Ciphersuite, groupPublicKey group.Element, commitmentList frost.CommitmentList, msg []byte) (*shareVerifier, error) {
	bindingFactors, groupCommitment, err := computeGroupCommitment(suite, groupPublicKey, commitmentList, msg)
	if err != nil {
		return nil, err
	}

	challenge, err := helpers.NewChallengeComputer(suite).Compute(groupCommitment, groupPublicKey, msg)
	if err != nil {
		return nil, frost.NewParameterError("challenge", "failed to compute", err)
	}

	// Participant identifiers as scalars for the Lagrange interpolation
	participantScalars := make([]group.Scalar, len(commitmentList))
	indexes := make(map[frost.Identifier]int, len(commitmentList))
	for i, commitment := range commitmentList {
		indexes[commitment.Identifier] = i
		participantScalars[i], err = helpers.IdentifierToScalar(suite.Group(), commitment.Identifier)
		if err != nil {
			return nil, frost.NewParameterError("participantScalar", "failed to create", err)
		}
	}

	return &shareVerifier{
		suite:              suite,
		commitmentList:     commitmentList,
		bindingFactors:     bindingFactors,
		indexes:            indexes,
		groupCommitment:    groupCommitment,
		challenge:          challenge,
		participantScalars: participantScalars,
	}, nil
}

// verify checks one signature share against the participant's verification key:
// sig_share * G == hiding + binding_factor * binding + lambda_i * verification_key * challenge
func (v *shareVerifier) verify(share frost.SignatureShare, verificationKey group.Element) error {
	grp := v.suite.Group()

	index, ok := v.indexes[share.Identifier]
	if !ok {
		return frost.NewParticipantError(share.Identifier, "binding factor not found",
			frost.NewParticipantError(share.Identifier, "binding factor not found", frost.ErrInvalidParticipant))
	}
	commitment := v.commitmentList[index]
	bindingFactor := v.bindingFactors[index].BindingFactor

	// Compute lambda_i (Lagrange coefficient) for this participant
	shareIDScalar, err := helpers.IdentifierToScalar(grp, share.Identifier)
	if err != nil {
		return frost.NewParameterError("shareIDScalar", "failed to create", err)
	}
	lambda, err := helpers.NewPolynomialHelper(grp).DeriveInterpolatingValue(v.participantScalars, shareIDScalar)
	if err != nil {
		return frost.NewParticipantError(share.Identifier, "failed to compute interpolating value", err)
	}

	left := grp.ScalarBaseMult(share.SignatureShare)
	right := commitment.HidingNonceCommitment.Copy().
		Add(grp.ScalarMult(commitment.BindingNonceCommitment, bindingFactor)).
		Add(grp.ScalarMult(grp.ScalarMult(verificationKey, v.challenge), lambda))

	if !left.Equal(right) {
		return frost.NewSignatureShareError(
			[]frost.Identifier{share.Identifier},
			"signature share verification failed: sig_share*G != commitment + lambda*pk*challenge",
			frost.ErrInvalidSignatureShare)
	}
	return nil
}

// Verify implements Aggregator.Verify
//
// Verifies a FROST signature against a message and public key.
// Verification checks: ScalarBaseMult(z) == R + challenge * publicKey
//
// Algorithm (from RFC 9591 Section 5.3):
// 1. Validate inputs (signature R and Z, public key)
// 2. Compute challenge = H2(R || publicKey || msg)
// 3. Compute left = ScalarBaseMult(z)
// 4. Compute right = R + ScalarMult(publicKey, challenge)
// 5. Verify left == right
// 6. Return error if verification fails
func (a *aggregator) Verify(msg []byte, signature frost.Signature, publicKey group.Element) error {
	// 1. Validate inputs
	if signature.R == nil {
		return frost.NewParameterError("signature.R", "cannot be nil", frost.ErrInvalidSignature)
	}
	if signature.Z == nil {
		return frost.NewParameterError("signature.Z", "cannot be nil", frost.ErrInvalidSignature)
	}
	if publicKey == nil {
		return frost.NewParameterError("publicKey", "cannot be nil", frost.ErrInvalidParameters)
	}

	// Security check: R must not be the identity element
	// An identity R would indicate a malformed or malicious signature
	if signature.R.IsIdentity() {
		return frost.NewVerificationError("signature", "R is identity element", frost.ErrIdentityElement)
	}

	// Security check: Public key must not be the identity element
	if publicKey.IsIdentity() {
		return frost.NewParameterError("publicKey", "public key is identity element", frost.ErrIdentityElement)
	}

	// 2. Compute challenge = H2(R || publicKey || msg)
	challengeComputer := helpers.NewChallengeComputer(a.suite)
	challenge, err := challengeComputer.Compute(signature.R, publicKey, msg)
	if err != nil {
		return frost.NewVerificationError("signature", "failed to compute challenge", err)
	}

	// 3. Compute left = ScalarBaseMult(z)
	left := a.suite.Group().ScalarBaseMult(signature.Z)

	// 4. Compute right = R + ScalarMult(publicKey, challenge)
	challengePublicKey := a.suite.Group().ScalarMult(publicKey, challenge)
	right := signature.R.Add(challengePublicKey)

	// 5. Verify left == right
	if !left.Equal(right) {
		return frost.NewVerificationError("signature", "signature verification equation failed", frost.ErrInvalidSignature)
	}

	// 6. Return success
	return nil
}
