package suiteutil

import (
	"slices"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// VerifySignature checks the Schnorr signature R || z over message.
//
// Verification equation: z * G == R + c * PK
// where c = H2(R || PK || msg)
func VerifySignature(cs ciphersuite.Ciphersuite, message, signature []byte, publicKey group.Element) error {
	left, right, err := equationSides(cs, message, signature, publicKey)
	if err != nil {
		return err
	}
	return compareSides(left, right)
}

// VerifySignatureCofactored is VerifySignature with both sides of the equation
// multiplied by the cofactor h of the group: [h][z]G == [h](R + [c]PK)
func VerifySignatureCofactored(cs ciphersuite.Ciphersuite, message, signature []byte, publicKey group.Element) error {
	left, right, err := equationSides(cs, message, signature, publicKey)
	if err != nil {
		return err
	}
	g := cs.Group()
	cofactor := g.Cofactor()
	return compareSides(g.ScalarMult(left, cofactor), g.ScalarMult(right, cofactor))
}

// equationSides validates the inputs, decodes the signature and returns
// z * G and R + c * PK.
func equationSides(cs ciphersuite.Ciphersuite, message, signature []byte, publicKey group.Element) (left, right group.Element, err error) {
	if publicKey == nil {
		return nil, nil, frost.NewParameterError("publicKey", "public key is nil", frost.ErrInvalidParameters)
	}
	if publicKey.IsIdentity() {
		return nil, nil, frost.NewVerificationError("signature", "public key is identity element", frost.ErrIdentityElement)
	}

	g := cs.Group()
	elementLen := g.ElementLength()
	if len(signature) != elementLen+g.ScalarLength() {
		return nil, nil, frost.NewParameterError("signature", "invalid signature length", frost.ErrInvalidSignature)
	}

	R, err := g.DeserializeElement(signature[:elementLen])
	if err != nil {
		return nil, nil, frost.NewVerificationError("signature", "failed to deserialize R", err)
	}
	z, err := g.DeserializeScalar(signature[elementLen:])
	if err != nil {
		return nil, nil, frost.NewVerificationError("signature", "failed to deserialize z", err)
	}

	c := cs.H2(slices.Concat(R.Bytes(), publicKey.Bytes(), message))
	return g.ScalarBaseMult(z), R.Add(g.ScalarMult(publicKey, c)), nil
}

func compareSides(left, right group.Element) error {
	if !left.Equal(right) {
		return frost.NewVerificationError("signature", "signature verification failed", frost.ErrInvalidSignature)
	}
	return nil
}
