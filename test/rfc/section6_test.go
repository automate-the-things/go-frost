package rfc

import (
	"bytes"
	"crypto/sha512"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// TestSection6_Ciphersuites tests FROST(ristretto255, SHA-512) against
// RFC 9591 Section 6.2 and the ciphersuite requirements of Section 6.6
func TestSection6_Ciphersuites(t *testing.T) {
	const contextString = "FROST-RISTRETTO255-SHA512-v1"
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("Ristretto255SHA512", func(t *testing.T) {
		// Section 6.2: Ne = 32, Ns = 32 and SHA-512 with 64 bytes of output.
		// Section3_1/Order checks the group order.
		if grp.ElementLength() != 32 {
			t.Errorf("Expected element length 32, got %d", grp.ElementLength())
		}
		if grp.ScalarLength() != 32 {
			t.Errorf("Expected scalar length 32, got %d", grp.ScalarLength())
		}
		input := []byte("test")
		if want := sha512.Sum512(input); !bytes.Equal(suite.Hash(input), want[:]) {
			t.Error("H should be SHA-512")
		}
	})

	t.Run("ContextString", func(t *testing.T) {
		// Section 6.2: contextString is "FROST-RISTRETTO255-SHA512-v1", which
		// the library also uses as the ciphersuite ID
		if got := suite.ContextString(); got != contextString {
			t.Errorf("Expected context string %s, got %s", contextString, got)
		}
		if got := suite.ID(); got != contextString {
			t.Errorf("Expected ciphersuite ID %s, got %s", contextString, got)
		}
	})

	t.Run("GroupValidation", func(t *testing.T) {
		// Section 6.6: deserialization functions output elements of their
		// respective sets, or else fail
		element := randomElement(t, grp)
		decoded, err := grp.DeserializeElement(serializeElement(t, grp, element))
		if err != nil {
			t.Fatalf("DeserializeElement failed: %v", err)
		}
		if !decoded.Equal(element) {
			t.Error("Deserialized element should equal original")
		}

		if _, err := grp.DeserializeScalar(grp.Order()); err == nil {
			t.Error("DeserializeScalar should reject p, which is outside [0, p-1]")
		}
		if _, err := grp.DeserializeElement(bytes.Repeat([]byte{0xff}, grp.ElementLength())); err == nil {
			t.Error("DeserializeElement should reject bytes that encode no element")
		}
	})

	t.Run("HashFunctions", func(t *testing.T) {
		// Section 6.2: each function hashes contextString, its own tag and the
		// input; H1, H2, and H3 then reduce the 64 bytes to a Scalar
		input := []byte("hash function test")
		digest := func(tag string) []byte {
			sum := sha512.Sum512(slices.Concat([]byte(contextString+tag), input))
			return sum[:]
		}

		for tag, got := range map[string]group.Scalar{"rho": suite.H1(input), "chal": suite.H2(input), "nonce": suite.H3(input)} {
			// Horner's rule over the little-endian digest
			want := grp.NewScalar()
			for _, b := range slices.Backward(digest(tag)) {
				want = want.Mul(scalarFromUint64(grp, 256)).Add(scalarFromUint64(grp, uint64(b)))
			}
			if !got.Equal(want) {
				t.Errorf("Hash with tag %q does not match Section 6.2", tag)
			}
		}
		if !bytes.Equal(suite.H4(input), digest("msg")) {
			t.Error("H4 does not match Section 6.2")
		}
		if !bytes.Equal(suite.H5(input), digest("com")) {
			t.Error("H5 does not match Section 6.2")
		}
	})

	t.Run("SignatureVerification", func(t *testing.T) {
		// Section 6.2: signatures are verified as in Appendix B and encoded as
		// in Appendix A: SerializeElement(R) || SerializeScalar(z)
		message := []byte("test message")
		secret, nonce := randomScalar(t, grp), randomScalar(t, grp)
		publicKey := grp.ScalarBaseMult(secret)
		encodedR := serializeElement(t, grp, grp.ScalarBaseMult(nonce))
		challenge := suite.H2(slices.Concat(encodedR, serializeElement(t, grp, publicKey), message))
		z := nonce.Add(challenge.Mul(secret))

		signature := slices.Concat(encodedR, grp.SerializeScalar(z))
		if err := suite.VerifySignature(message, signature, publicKey); err != nil {
			t.Errorf("Valid signature rejected: %v", err)
		}
		if err := suite.VerifySignature([]byte("other message"), signature, publicKey); err == nil {
			t.Error("Signature accepted for another message")
		}
		wrongZ := slices.Concat(encodedR, grp.SerializeScalar(z.Add(scalarFromUint64(grp, 1))))
		if err := suite.VerifySignature(message, wrongZ, publicKey); err == nil {
			t.Error("Signature with a wrong z accepted")
		}
	})
}
