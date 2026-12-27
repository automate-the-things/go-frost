package signing

import (
	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// CheaterDetectionStrategy defines how the aggregator handles invalid signature shares.
type CheaterDetectionStrategy int

const (
	// CheaterDetectionDisabled performs no per-share verification.
	// Fastest option, but provides no attribution on failure.
	// Use when all participants are trusted.
	CheaterDetectionDisabled CheaterDetectionStrategy = iota

	// CheaterDetectionFirstCheater stops verification at the first invalid share.
	// Identifies the first malicious participant found.
	// Good balance between performance and attribution.
	CheaterDetectionFirstCheater

	// CheaterDetectionAllCheaters verifies all shares to find all invalid ones.
	// Identifies all malicious participants at the cost of checking every share.
	// Use when you want to identify and exclude all cheaters.
	CheaterDetectionAllCheaters
)

// String returns a human-readable name for the strategy.
func (s CheaterDetectionStrategy) String() string {
	switch s {
	case CheaterDetectionDisabled:
		return "Disabled"
	case CheaterDetectionFirstCheater:
		return "FirstCheater"
	case CheaterDetectionAllCheaters:
		return "AllCheaters"
	default:
		return "Unknown"
	}
}

// AggregateWithStrategy combines signature shares using the specified cheater detection strategy.
//
// Strategies:
//   - CheaterDetectionDisabled: No verification, fastest but no attribution
//   - CheaterDetectionFirstCheater: Stop at first invalid share
//   - CheaterDetectionAllCheaters: Verify all shares, collect all cheaters
//
// Inputs:
//   - groupPublicKey: The group's public key
//   - commitmentList: Sorted list of participant commitments
//   - msg: The message being signed
//   - signatureShares: List of signature shares
//   - verificationShares: Public key shares for verification (required unless strategy is Disabled)
//   - strategy: The cheater detection strategy to use
//   - suite: The ciphersuite to use
//   - minSigners: Minimum number of signers required
//
// Outputs:
//   - signature: The complete FROST threshold signature
//
// Errors:
//   - Returns SignatureShareError with culprits if any invalid shares detected
//   - Returns error if insufficient signature shares
func AggregateWithStrategy(
	groupPublicKey group.Element,
	commitmentList frost.CommitmentList,
	msg []byte,
	signatureShares []frost.SignatureShare,
	verificationShares []frost.VerificationShare,
	strategy CheaterDetectionStrategy,
	suite ciphersuite.Ciphersuite,
	minSigners uint32,
) (frost.Signature, error) {
	agg := NewAggregator(suite, minSigners)

	switch strategy {
	case CheaterDetectionDisabled:
		return agg.Aggregate(groupPublicKey, commitmentList, msg, signatureShares)

	case CheaterDetectionFirstCheater:
		return agg.AggregateWithVerification(groupPublicKey, commitmentList, msg, signatureShares, verificationShares)

	case CheaterDetectionAllCheaters:
		return aggregateWithAllCheaterDetection(
			groupPublicKey,
			commitmentList,
			msg,
			signatureShares,
			verificationShares,
			suite,
			minSigners,
		)

	default:
		return frost.Signature{}, frost.NewParameterError("strategy", "unknown cheater detection strategy", frost.ErrInvalidParameters)
	}
}

// aggregateWithAllCheaterDetection verifies all shares and collects all cheaters before failing.
func aggregateWithAllCheaterDetection(
	groupPublicKey group.Element,
	commitmentList frost.CommitmentList,
	msg []byte,
	signatureShares []frost.SignatureShare,
	verificationShares []frost.VerificationShare,
	suite ciphersuite.Ciphersuite,
	minSigners uint32,
) (frost.Signature, error) {
	if err := validateAggregateInputs(suite.Group(), groupPublicKey, commitmentList, signatureShares, minSigners); err != nil {
		return frost.Signature{}, err
	}

	if len(verificationShares) == 0 {
		return frost.Signature{}, frost.NewParameterError("verificationShares", "cannot be empty for cheater detection", frost.ErrInvalidParameters)
	}

	verifier, err := newShareVerifier(suite, groupPublicKey, commitmentList, msg)
	if err != nil {
		return frost.Signature{}, err
	}

	// The last entry for an identifier counts
	verificationKeys := make(map[frost.Identifier]group.Element, len(verificationShares))
	for _, vs := range verificationShares {
		verificationKeys[vs.Identifier] = vs.VerificationKey
	}

	// Verify ALL shares and collect culprits
	var culprits []frost.Identifier
	for _, share := range signatureShares {
		verificationKey, ok := verificationKeys[share.Identifier]
		if !ok || verifier.verify(share, verificationKey) != nil {
			culprits = append(culprits, share.Identifier)
		}
	}

	// If any cheaters found, return error with all culprits
	if len(culprits) > 0 {
		return frost.Signature{}, frost.NewSignatureShareError(
			culprits,
			"signature share verification failed",
			frost.ErrInvalidSignatureShare)
	}

	// All shares verified: aggregate them
	return sumSignatureShares(suite.Group(), verifier.groupCommitment, signatureShares), nil
}
