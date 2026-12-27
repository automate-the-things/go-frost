package signing

import (
	"encoding/binary"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/secmem"
)

// PreprocessedNonces contains multiple nonces and commitments generated in advance.
// This enables 1-round signing by pre-generating nonces before the message is known.
type PreprocessedNonces struct {
	// Nonces contains the secret nonces (must be kept private)
	Nonces []frost.SigningNonces

	// Commitments contains the corresponding public commitments
	Commitments []frost.SigningCommitments
}

// Zeroize securely erases all nonces from memory.
// This should be called when the preprocessed nonces are no longer needed.
func (p *PreprocessedNonces) Zeroize() {
	for i := range p.Nonces {
		p.Nonces[i].Zeroize()
	}
}

// Len returns the number of remaining nonces available.
func (p *PreprocessedNonces) Len() int {
	return len(p.Nonces)
}

// Next returns and removes the next nonce and commitment pair.
// Returns empty structs and false if no nonces remain.
func (p *PreprocessedNonces) Next() (frost.SigningNonces, frost.SigningCommitments, bool) {
	if len(p.Nonces) == 0 {
		return frost.SigningNonces{}, frost.SigningCommitments{}, false
	}

	nonces := p.Nonces[0]
	commitments := p.Commitments[0]

	// Remove the used nonce and commitment
	p.Nonces = p.Nonces[1:]
	p.Commitments = p.Commitments[1:]

	return nonces, commitments, true
}

// Preprocess generates multiple nonces and commitments for future signing operations.
// This enables 1-round FROST by allowing nonces to be generated before the message is known.
//
// Security Note: Each nonce MUST only be used once. Reusing a nonce will compromise
// the participant's secret key. The PreprocessedNonces.Next() method ensures each
// nonce is only returned once.
//
// Inputs:
//   - count: Number of nonces to generate
//   - identifier: The participant's identifier
//   - secretShare: The participant's secret share (used for deterministic nonce generation)
//   - suite: The ciphersuite to use
//
// Outputs:
//   - preprocessed: The generated nonces and commitments
//
// Errors:
//   - Returns error if count is 0
//   - Returns error if random generation fails
func Preprocess(
	count int,
	identifier frost.Identifier,
	secretShare group.Scalar,
	suite ciphersuite.Ciphersuite,
) (*PreprocessedNonces, error) {
	if count <= 0 {
		return nil, frost.NewParameterError("count", "must be positive", frost.ErrInvalidParameters)
	}

	if identifier == 0 {
		return nil, frost.NewParameterError("identifier", "cannot be zero", frost.ErrInvalidParticipant)
	}

	if secretShare == nil {
		return nil, frost.NewParameterError("secretShare", "cannot be nil", frost.ErrInvalidParameters)
	}

	grp := suite.Group()
	return newPreprocessedNonces(count, identifier, grp, func(int) (hiding, binding group.Scalar, err error) {
		hiding, err = grp.RandomScalar()
		if err != nil {
			return hiding, nil, frost.NewParameterError("hidingNonce", "failed to generate", err)
		}
		binding, err = grp.RandomScalar()
		if err != nil {
			return hiding, binding, frost.NewParameterError("bindingNonce", "failed to generate", err)
		}
		return hiding, binding, nil
	})
}

// PreprocessDeterministic generates nonces deterministically from a seed.
// This is useful for applications that need reproducible nonce generation
// or want to derive nonces from a master secret.
//
// WARNING: Using the same seed twice will result in nonce reuse, which
// compromises the secret key. Only use this if you have a secure way
// to ensure unique seeds.
//
// Inputs:
//   - count: Number of nonces to generate
//   - identifier: The participant's identifier
//   - seed: Seed for deterministic generation (must be unique per signing session)
//   - suite: The ciphersuite to use
//
// Outputs:
//   - preprocessed: The generated nonces and commitments
func PreprocessDeterministic(
	count int,
	identifier frost.Identifier,
	seed []byte,
	suite ciphersuite.Ciphersuite,
) (*PreprocessedNonces, error) {
	if count <= 0 {
		return nil, frost.NewParameterError("count", "must be positive", frost.ErrInvalidParameters)
	}

	if identifier == 0 {
		return nil, frost.NewParameterError("identifier", "cannot be zero", frost.ErrInvalidParticipant)
	}

	if len(seed) == 0 {
		return nil, frost.NewParameterError("seed", "cannot be empty", frost.ErrInvalidParameters)
	}

	return newPreprocessedNonces(count, identifier, suite.Group(), func(i int) (hiding, binding group.Scalar, err error) {
		return deriveNonce(suite, seed, i, "hiding"), deriveNonce(suite, seed, i, "binding"), nil
	})
}

// deriveNonce computes H3(seed || i || label || 0000). The index i takes four
// bytes in little-endian order; four zero bytes follow the label.
func deriveNonce(suite ciphersuite.Ciphersuite, seed []byte, i int, label string) group.Scalar {
	input := make([]byte, len(seed)+8+len(label))
	copy(input, seed)
	binary.LittleEndian.PutUint32(input[len(seed):], uint32(i))
	copy(input[len(seed)+4:], label)
	nonce := suite.H3(input)
	secmem.ZeroBytes(input)
	return nonce
}

// newPreprocessedNonces builds count nonce pairs from the scalars that
// nextNonces returns for each index. If nextNonces fails, it returns the scalars
// it already made together with the error, including one that came with the error,
// and nil for the others. On an error
// newPreprocessedNonces calls Zeroize on every scalar it received.
func newPreprocessedNonces(
	count int,
	identifier frost.Identifier,
	grp group.Group,
	nextNonces func(i int) (hiding, binding group.Scalar, err error),
) (*PreprocessedNonces, error) {
	nonces := make([]frost.SigningNonces, count)
	commitments := make([]frost.SigningCommitments, count)

	for i := range count {
		hiding, binding, err := nextNonces(i)
		if err == nil {
			commitments[i] = frost.SigningCommitments{
				Identifier:             identifier,
				HidingNonceCommitment:  grp.ScalarBaseMult(hiding),
				BindingNonceCommitment: grp.ScalarBaseMult(binding),
			}
			err = checkNonceCommitments(commitments[i])
		}
		if err != nil {
			zeroizeScalars(hiding, binding)
			for _, n := range nonces[:i] {
				zeroizeScalars(n.HidingNonce, n.BindingNonce)
			}
			return nil, err
		}
		nonces[i] = frost.SigningNonces{
			HidingNonce:  hiding,
			BindingNonce: binding,
			Commitments:  commitments[i],
		}
	}

	return &PreprocessedNonces{
		Nonces:      nonces,
		Commitments: commitments,
	}, nil
}

// zeroizeScalars calls Zeroize on each scalar that is not nil.
func zeroizeScalars(scalars ...group.Scalar) {
	for _, scalar := range scalars {
		if scalar != nil {
			scalar.Zeroize()
		}
	}
}

// checkNonceCommitments returns an error if a commitment is the identity element.
func checkNonceCommitments(c frost.SigningCommitments) error {
	if c.HidingNonceCommitment.IsIdentity() {
		return frost.NewParameterError("hidingCommitment", "commitment is identity", frost.ErrIdentityElement)
	}
	if c.BindingNonceCommitment.IsIdentity() {
		return frost.NewParameterError("bindingCommitment", "commitment is identity", frost.ErrIdentityElement)
	}
	return nil
}
