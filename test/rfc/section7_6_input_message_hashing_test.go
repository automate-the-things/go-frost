package rfc

import (
	"bytes"
	"crypto/sha512"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
)

// Section 7.6: FROST does not pre-hash the message. The challenge is computed
// over the message itself, so a signature of m is not a signature of H(m).
func TestSection7_6_MessageIsNotPreHashed(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	g := newSigningGroup(t, suite, 2, 3)
	message := []byte("RFC 9591 Section 7.6 message")

	signature := g.sign(t, message, 1, 2)
	g.requireVerifies(t, message, signature)
	g.requireRejected(t, suite.Hash(message), signature)

	// z*B == R + c*PK, with the challenge c over the full message.
	challenge := suite.H2(slices.Concat(
		serializeElement(t, grp, signature.R), serializeElement(t, grp, g.publicKey), message))
	if !grp.ScalarBaseMult(signature.Z).Equal(signature.R.Add(grp.ScalarMult(g.publicKey, challenge))) {
		t.Error("The signature does not match a challenge over the full message")
	}
}

// Section 7.6: the message must be known before the signing protocol is
// invoked. Shares made for different messages do not give a signature of either.
func TestSection7_6_FullMessageRequiredForSigning(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 3)
	message := []byte("the entire message")
	partial := message[:len(message)-1]

	nonces, commitments := g.roundOne(t, 1, 2)
	share1, err := g.participants[1].RoundTwo(nonces[1], message, commitments)
	if err != nil {
		t.Fatalf("RoundTwo failed for participant 1: %v", err)
	}
	share2, err := g.participants[2].RoundTwo(nonces[2], partial, commitments)
	if err != nil {
		t.Fatalf("RoundTwo failed for participant 2: %v", err)
	}

	for _, m := range [][]byte{message, partial} {
		g.requireRejected(t, m, g.aggregate(t, m, commitments, []frost.SignatureShare{share1, share2}))
	}
}

func TestSection7_6_SignatureIsBoundToItsMessage(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 3)
	message1, message2 := []byte("Message 1"), []byte("Message 2")

	signature1 := g.sign(t, message1, 1, 2)
	signature2 := g.sign(t, message2, 1, 2)

	g.requireVerifies(t, message1, signature1)
	g.requireVerifies(t, message2, signature2)
	g.requireRejected(t, message2, signature1)
	g.requireRejected(t, message1, signature2)
}

// Section 7.6: a pre-hash SHOULD use a prefix that differs from that of H4.
func TestSection7_6_PreHashDomainSeparation(t *testing.T) {
	suite := ristretto255_sha512.New()
	message := []byte("Large message that might require pre-hashing in constrained environments")

	preHash := suite.Hash(slices.Concat([]byte("FROST-PREHASH-V1"), message))

	for name, other := range map[string][]byte{
		"H4":                      suite.H4(message),
		"the unprefixed hash":     suite.Hash(message),
		"one with another prefix": suite.Hash(slices.Concat([]byte("DIFFERENT-DOMAIN"), message)),
	} {
		if bytes.Equal(preHash, other) {
			t.Errorf("The pre-hash is equal to %s", name)
		}
	}

	g := newSigningGroup(t, suite, 2, 3)
	signature := g.sign(t, preHash, 1, 3)
	g.requireVerifies(t, preHash, signature)
	g.requireRejected(t, message, signature)
	g.requireRejected(t, suite.H4(message), signature)
}

// Section 7.6: it is RECOMMENDED to pre-hash with the hash function H of the
// ciphersuite, in a manner similar to H4. Section 6.2 sets H to SHA-512 and H4 to
// H(contextString || "msg" || m).
func TestSection7_6_PreHashUsesCiphersuiteHash(t *testing.T) {
	suite := ristretto255_sha512.New()
	message := []byte("Test message")

	want := sha512.Sum512(message)
	if !bytes.Equal(suite.Hash(message), want[:]) {
		t.Error("Hash is not SHA-512")
	}

	want = sha512.Sum512(slices.Concat([]byte("FROST-RISTRETTO255-SHA512-v1msg"), message))
	if !bytes.Equal(suite.H4(message), want[:]) {
		t.Error("H4 is not H(contextString || \"msg\" || m)")
	}
}

// Section 7.6: the pre-hash MUST be collision-resistant. A test cannot show
// that; this one checks that Hash keeps its full output and that similar inputs
// have different outputs.
func TestSection7_6_HashOfSimilarMessagesDiffers(t *testing.T) {
	suite := ristretto255_sha512.New()
	messages := []string{"message1", "message2", "Message1", "message1 ", " message1", "", "a"}

	seen := make(map[string]string)
	for _, message := range messages {
		hash := suite.Hash([]byte(message))
		if len(hash) != sha512.Size {
			t.Fatalf("Hash returned %d bytes, want %d", len(hash), sha512.Size)
		}
		if other, exists := seen[string(hash)]; exists {
			t.Errorf("Messages %q and %q have the same hash", other, message)
		}
		seen[string(hash)] = message
	}
}

func TestSection7_6_ModifiedMessageIsRejected(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 3)
	message := []byte("Original message for integrity testing")
	signature := g.sign(t, message, 1, 2)
	g.requireVerifies(t, message, signature)

	bitFlipped := bytes.Clone(message)
	bitFlipped[0] ^= 1

	for name, modified := range map[string][]byte{
		"BitFlipped":          bitFlipped,
		"Truncated":           message[:len(message)-1],
		"Extended":            slices.Concat(message, []byte(" ")),
		"Empty":               {},
		"CompletelyDifferent": []byte("Completely different message"),
	} {
		t.Run(name, func(t *testing.T) {
			g.requireRejected(t, modified, signature)
		})
	}
}
