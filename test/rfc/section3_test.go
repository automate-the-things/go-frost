package rfc

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// TestSection3_1_PrimeOrderGroup tests RFC 9591 Section 3.1 requirements
// for prime-order group operations
func TestSection3_1_PrimeOrderGroup(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("Order", func(t *testing.T) {
		// Section 3.1: Order() outputs the order of G (i.e., p), and for any
		// element A, ScalarMult(A, p) = I. Section 6.2 gives p as
		// 2^252 + 27742317777372353535851937790883648493, little-endian here.
		want, err := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
		if err != nil {
			t.Fatal(err)
		}
		order := grp.Order()
		if !bytes.Equal(order, want) {
			t.Fatalf("Order() = %x, want %x", order, want)
		}

		// p itself is not a Scalar, so p*A is computed as (p-1)*A + A.
		order[0]--
		orderMinusOne, err := grp.DeserializeScalar(order)
		if err != nil {
			t.Fatalf("p-1 should be a valid scalar: %v", err)
		}
		element := randomElement(t, grp)
		if !grp.ScalarMult(element, orderMinusOne).Add(element).Equal(grp.Identity()) {
			t.Error("ScalarMult(A, p) should equal identity")
		}
	})

	t.Run("Identity", func(t *testing.T) {
		// Section 3.1: Identity() outputs the identity Element of the group (i.e., I)
		identity := grp.Identity()
		if identity == nil {
			t.Fatal("Identity() returned nil")
		}

		// Section 3.1: For any A in G, A + (-A) = (-A) + A = I
		randomScalar := randomScalar(t, grp)
		element := grp.ScalarBaseMult(randomScalar)
		negElement := element.Negate()

		// A + (-A) = I
		result1 := element.Add(negElement)
		if !result1.Equal(identity) {
			t.Error("A + (-A) should equal identity")
		}

		// (-A) + A = I
		result2 := negElement.Add(element)
		if !result2.Equal(identity) {
			t.Error("(-A) + A should equal identity")
		}
	})

	t.Run("RandomScalar", func(t *testing.T) {
		// Section 3.1: RandomScalar() outputs a random Scalar element in GF(p)
		scalar1 := randomScalar(t, grp)
		scalar2 := randomScalar(t, grp)

		if scalar1 == nil || scalar2 == nil {
			t.Fatal("RandomScalar() returned nil")
		}

		// With overwhelming probability, two random scalars should be different
		if scalar1.Equal(scalar2) {
			t.Error("Two random scalars should be different (with overwhelming probability)")
		}
	})

	t.Run("ScalarBaseMult", func(t *testing.T) {
		// Section 3.1: ScalarBaseMult(r) is the repeated application of the
		// group operation on B with itself r-1 times
		b := grp.Generator()
		if !grp.ScalarBaseMult(scalarFromUint64(grp, 1)).Equal(b) {
			t.Error("ScalarBaseMult(1) should equal the generator")
		}
		if !grp.ScalarBaseMult(scalarFromUint64(grp, 3)).Equal(b.Add(b).Add(b)) {
			t.Error("ScalarBaseMult(3) should equal B + B + B")
		}
		if !grp.ScalarBaseMult(grp.NewScalar()).Equal(grp.Identity()) {
			t.Error("ScalarBaseMult(0) should equal identity")
		}
	})

	t.Run("ScalarMult", func(t *testing.T) {
		// Section 3.1: ScalarMult(A, r) is the repeated application of the
		// group operation on A with itself r-1 times
		baseScalar := randomScalar(t, grp)
		element := grp.ScalarBaseMult(baseScalar)
		if !grp.ScalarMult(element, scalarFromUint64(grp, 3)).Equal(element.Add(element).Add(element)) {
			t.Error("ScalarMult(A, 3) should equal A + A + A")
		}

		// k2 * (k1 * B) = (k1 * k2) * B
		multScalar := randomScalar(t, grp)
		if !grp.ScalarMult(element, multScalar).Equal(grp.ScalarBaseMult(baseScalar.Mul(multScalar))) {
			t.Error("ScalarMult does not match the product of the scalars")
		}
	})

	t.Run("GroupAddition", func(t *testing.T) {
		// Section 3.1: For any elements A and B of the group G, A + B = B + A
		// is also a member of G (commutative property)
		scalar1 := randomScalar(t, grp)
		scalar2 := randomScalar(t, grp)

		element1 := grp.ScalarBaseMult(scalar1)
		element2 := grp.ScalarBaseMult(scalar2)

		// Test commutativity: A + B = B + A
		result1 := element1.Add(element2)
		result2 := element2.Add(element1)

		if !result1.Equal(result2) {
			t.Error("Group addition should be commutative (A + B = B + A)")
		}

		// Verify the result equals (scalar1 + scalar2) * G
		scalarSum := scalar1.Add(scalar2)
		expected := grp.ScalarBaseMult(scalarSum)

		if !result1.Equal(expected) {
			t.Error("Group addition does not match scalar addition")
		}
	})

	t.Run("SerializeDeserializeElement", func(t *testing.T) {
		// Section 3.1: SerializeElement(A) maps an Element A to a canonical
		// byte array buf of fixed length Ne
		scalar := randomScalar(t, grp)
		element := grp.ScalarBaseMult(scalar)

		// Serialize
		serialized := serializeElement(t, grp, element)
		if len(serialized) != grp.ElementLength() {
			t.Errorf("Serialized element length %d != expected %d", len(serialized), grp.ElementLength())
		}

		// Section 3.1: DeserializeElement(buf) attempts to map a byte array
		// buf to an Element A
		deserialized, err := grp.DeserializeElement(serialized)
		if err != nil {
			t.Fatalf("DeserializeElement failed: %v", err)
		}

		if !deserialized.Equal(element) {
			t.Error("Deserialized element does not match original")
		}
	})

	t.Run("SerializeDeserializeScalar", func(t *testing.T) {
		// Section 3.1: SerializeScalar(s) maps a Scalar s to a canonical
		// byte array buf of fixed length Ns
		scalar := randomScalar(t, grp)

		// Serialize
		serialized := grp.SerializeScalar(scalar)
		if len(serialized) != grp.ScalarLength() {
			t.Errorf("Serialized scalar length %d != expected %d", len(serialized), grp.ScalarLength())
		}

		// Section 3.1: DeserializeScalar(buf) attempts to map a byte array
		// buf to a Scalar s
		deserialized, err := grp.DeserializeScalar(serialized)
		if err != nil {
			t.Fatalf("DeserializeScalar failed: %v", err)
		}

		if !deserialized.Equal(scalar) {
			t.Error("Deserialized scalar does not match original")
		}
	})

	t.Run("IdentityRejection", func(t *testing.T) {
		// Section 3.1: SerializeElement and DeserializeElement each raise an
		// error if A is the identity element of the group
		identity := grp.Identity()
		if _, err := grp.SerializeElement(identity); err == nil {
			t.Error("SerializeElement should reject identity element")
		}
		if _, err := grp.DeserializeElement(identity.Bytes()); err == nil {
			t.Error("DeserializeElement should reject identity element")
		}
	})

	t.Run("ScalarArithmetic", func(t *testing.T) {
		// Section 3.1: arithmetic operations on Scalars are implicitly
		// performed modulo p, and Scalars form a finite field
		one := scalarFromUint64(grp, 1)
		minusOne := grp.NewScalar().Sub(one)
		if !minusOne.Add(scalarFromUint64(grp, 2)).Equal(one) {
			t.Error("(p-1) + 2 should equal 1")
		}
		if !minusOne.Mul(minusOne).Equal(one) {
			t.Error("(p-1) * (p-1) should equal 1")
		}

		scalar1 := randomScalar(t, grp)
		scalar2 := randomScalar(t, grp)
		if !scalar1.Sub(scalar2).Add(scalar2).Equal(scalar1) {
			t.Error("Scalar arithmetic does not satisfy (a - b) + b = a")
		}

		inverse, err := scalar1.Inv()
		if err != nil {
			t.Fatalf("Inv failed: %v", err)
		}
		if !scalar1.Mul(inverse).Equal(one) {
			t.Error("Scalar arithmetic does not satisfy a * a^-1 = 1")
		}
	})
}

// TestSection3_2_CryptographicHashFunction tests RFC 9591 Section 3.2
// requirements for cryptographic hash functions
func TestSection3_2_CryptographicHashFunction(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	t.Run("H1_HashToScalar", func(t *testing.T) {
		// Section 3.2: H1 maps arbitrary byte strings to Scalar elements
		input1 := []byte("test input 1")
		input2 := []byte("test input 2")

		scalar1 := suite.H1(input1)
		scalar2 := suite.H1(input2)

		if scalar1 == nil || scalar2 == nil {
			t.Fatal("H1 returned nil")
		}

		// Different inputs should produce different outputs
		if scalar1.Equal(scalar2) {
			t.Error("H1 should produce different outputs for different inputs")
		}

		// Same input should produce same output (deterministic)
		scalar1Again := suite.H1(input1)
		if !scalar1.Equal(scalar1Again) {
			t.Error("H1 should be deterministic")
		}
	})

	t.Run("H2_ChallengeHash", func(t *testing.T) {
		// Section 3.2: H2 maps arbitrary byte strings to Scalar elements
		input1 := []byte("challenge input 1")
		input2 := []byte("challenge input 2")

		scalar1 := suite.H2(input1)
		scalar2 := suite.H2(input2)

		if scalar1 == nil || scalar2 == nil {
			t.Fatal("H2 returned nil")
		}

		// Different inputs should produce different outputs
		if scalar1.Equal(scalar2) {
			t.Error("H2 should produce different outputs for different inputs")
		}
	})

	t.Run("H3_NonceHash", func(t *testing.T) {
		// Section 3.2: H3 maps arbitrary byte strings to Scalar elements
		input1 := []byte("nonce input 1")
		input2 := []byte("nonce input 2")

		scalar1 := suite.H3(input1)
		scalar2 := suite.H3(input2)

		if scalar1 == nil || scalar2 == nil {
			t.Fatal("H3 returned nil")
		}

		// Different inputs should produce different outputs
		if scalar1.Equal(scalar2) {
			t.Error("H3 should produce different outputs for different inputs")
		}
	})

	t.Run("H4_MessageHash", func(t *testing.T) {
		// Section 3.2: H4 is an alias for H with distinct domain separator
		input1 := []byte("message 1")
		input2 := []byte("message 2")

		hash1 := suite.H4(input1)
		hash2 := suite.H4(input2)

		if hash1 == nil || hash2 == nil {
			t.Fatal("H4 returned nil")
		}

		// Different inputs should produce different outputs
		if string(hash1) == string(hash2) {
			t.Error("H4 should produce different outputs for different inputs")
		}
	})

	t.Run("H5_CommitmentHash", func(t *testing.T) {
		// Section 3.2: H5 is an alias for H with distinct domain separator
		input1 := []byte("commitment data 1")
		input2 := []byte("commitment data 2")

		hash1 := suite.H5(input1)
		hash2 := suite.H5(input2)

		if hash1 == nil || hash2 == nil {
			t.Fatal("H5 returned nil")
		}

		// Different inputs should produce different outputs
		if string(hash1) == string(hash2) {
			t.Error("H5 should produce different outputs for different inputs")
		}
	})

	t.Run("DomainSeparation", func(t *testing.T) {
		// Section 3.2: H1, H2, H3, H4, and H5 are domain-separated
		// The same input to different hash functions should produce different outputs
		input := []byte("same input")

		scalar1 := suite.H1(input)
		scalar2 := suite.H2(input)
		scalar3 := suite.H3(input)

		// H1, H2, H3 should produce different outputs due to domain separation
		if scalar1.Equal(scalar2) || scalar1.Equal(scalar3) || scalar2.Equal(scalar3) {
			t.Error("Domain-separated hash functions should produce different outputs for the same input")
		}

		hash4 := suite.H4(input)
		hash5 := suite.H5(input)

		// H4 and H5 should produce different outputs due to domain separation
		if string(hash4) == string(hash5) {
			t.Error("H4 and H5 should produce different outputs for the same input")
		}

		// H4 and H5 are aliases for H with a domain separator, not H itself
		plain := suite.Hash(input)
		if bytes.Equal(hash4, plain) || bytes.Equal(hash5, plain) {
			t.Error("H4 and H5 should differ from the undecorated hash H")
		}
	})

	t.Run("ScalarFieldMembership", func(t *testing.T) {
		// Section 3.2: H1, H2, and H3 map to Scalars, so each output encodes
		// to a value that DeserializeScalar accepts
		input := []byte("test input")
		for name, hash := range map[string]func([]byte) group.Scalar{"H1": suite.H1, "H2": suite.H2, "H3": suite.H3} {
			output := hash(input)
			decoded, err := grp.DeserializeScalar(grp.SerializeScalar(output))
			if err != nil {
				t.Errorf("%s output is not a valid scalar encoding: %v", name, err)
				continue
			}
			if output.IsZero() || !decoded.Equal(output) {
				t.Errorf("%s output should be a non-zero scalar that round-trips", name)
			}
		}
	})
}
