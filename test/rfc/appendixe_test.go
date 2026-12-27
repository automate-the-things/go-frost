package rfc

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ed25519_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ed448_shake256"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/p256_sha256"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/secp256k1_sha256"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
	"github.com/jeremyhahn/go-frost/test/testvectors"
)

// appendixEVector is a test vector of Appendix E with its ciphersuite.
type appendixEVector struct {
	*testvectors.TestVector
	section string
	suite   ciphersuite.Ciphersuite
	// participant2Share is "P2 participant_share". Participant 2 has a share of
	// the key but does not sign.
	participant2Share string
}

func appendixEVectors() []appendixEVector {
	return []appendixEVector{
		{testvectors.Ed25519SHA512Vector(), "E.1", ed25519_sha512.New(),
			"a91e66e012e4364ac9aaa405fcafd370402d9859f7b6685c07eed76bf409e80d"},
		{testvectors.Ed448SHAKE256Vector(), "E.2", ed448_shake256.New(),
			"2503d56c4f516444a45b080182b8a2ebbe4d9b2ab509f25308c88c0ea7ccdc44e2ef4fc4f63403a11b116372438a1e287265cadeff1fcb0700"},
		{testvectors.Ristretto255SHA512Vector(), "E.3", ristretto255_sha512.New(),
			"b06fc5eac20b4f6e1b271d9df2343d843e1e1fb03c4cbb673f2872d459ce6f01"},
		{testvectors.P256SHA256Vector(), "E.4", p256_sha256.New(),
			"8d8e787bef0ff6c2f494ca45f4dad198c6bee01212d6c84067159c52e1863ad5"},
		{testvectors.Secp256k1SHA256Vector(), "E.5", secp256k1_sha256.New(),
			"04f0feac2edcedc6ce1253b7fab8c86b856a797f44d83d82a385554e6e401984"},
	}
}

// forEachVector runs check as a subtest for each vector of Appendix E.
func forEachVector(t *testing.T, check func(t *testing.T, v appendixEVector)) {
	t.Helper()
	for _, v := range appendixEVectors() {
		t.Run(v.section, func(t *testing.T) { check(t, v) })
	}
}

func decodeHex(t testing.TB, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("Invalid hexadecimal string %q: %v", value, err)
	}
	return data
}

func decodeScalar(t testing.TB, grp group.Group, value string) group.Scalar {
	t.Helper()
	scalar, err := grp.DeserializeScalar(decodeHex(t, value))
	if err != nil {
		t.Fatalf("DeserializeScalar(%s) failed: %v", value, err)
	}
	return scalar
}

func decodeElement(t testing.TB, grp group.Group, value string) group.Element {
	t.Helper()
	element, err := grp.DeserializeElement(decodeHex(t, value))
	if err != nil {
		t.Fatalf("DeserializeElement(%s) failed: %v", value, err)
	}
	return element
}

// requireHex reports an error if got is not the value of the test vector.
func requireHex(t testing.TB, name string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Errorf("%s is %x, want %s", name, got, want)
	}
}

// commitments returns the round one commitments of the vector.
func (v appendixEVector) commitments(t testing.TB) frost.CommitmentList {
	t.Helper()
	list := make(frost.CommitmentList, len(v.ParticipantList))
	for i, id := range v.ParticipantList {
		p := v.Participants[id]
		list[i] = frost.SigningCommitments{
			Identifier:             frost.Identifier(id),
			HidingNonceCommitment:  decodeElement(t, v.suite.Group(), p.HidingNonceCommitment),
			BindingNonceCommitment: decodeElement(t, v.suite.Group(), p.BindingNonceCommitment),
		}
	}
	return list
}

// participant returns the signer with the key material of the vector.
func (v appendixEVector) participant(t testing.TB, id uint64) signing.Participant {
	t.Helper()
	grp := v.suite.Group()
	return signing.NewParticipant(frost.KeyPackage{
		Identifier:     frost.Identifier(id),
		SecretShare:    decodeScalar(t, grp, v.Participants[id].Share),
		GroupPublicKey: decodeElement(t, grp, v.GroupPublicKey),
		MinSigners:     uint32(v.MinParticipants),
		MaxSigners:     uint32(v.MaxParticipants),
	}, v.suite)
}

// signatureShares runs RoundTwo with the key shares and nonces of the vector.
func (v appendixEVector) signatureShares(t testing.TB) []frost.SignatureShare {
	t.Helper()
	grp := v.suite.Group()
	commitments := v.commitments(t)
	shares := make([]frost.SignatureShare, len(commitments))
	for i, c := range commitments {
		p := v.Participants[uint64(c.Identifier)]

		var err error
		shares[i], err = v.participant(t, uint64(c.Identifier)).RoundTwo(frost.SigningNonces{
			HidingNonce:  decodeScalar(t, grp, p.HidingNonce),
			BindingNonce: decodeScalar(t, grp, p.BindingNonce),
			Commitments:  c,
		}, decodeHex(t, v.Message), commitments)
		if err != nil {
			t.Fatalf("RoundTwo failed for participant %d: %v", c.Identifier, err)
		}
	}
	return shares
}

// Appendix E: every vector lists its configuration, the group and signer
// input, the values of both rounds and the signature.
func TestAppendixE_TestVectors(t *testing.T) {
	forEachVector(t, func(t *testing.T, v appendixEVector) {
		grp := v.suite.Group()

		if v.MaxParticipants != 3 || v.MinParticipants != 2 || v.NumParticipants != 2 {
			t.Errorf("Configuration is MAX=%d MIN=%d NUM=%d, want 3, 2 and 2",
				v.MaxParticipants, v.MinParticipants, v.NumParticipants)
		}
		if !slices.Equal(v.ParticipantList, []uint64{1, 3}) {
			t.Errorf("Participant list is %v, want [1 3]", v.ParticipantList)
		}
		if message := decodeHex(t, v.Message); string(message) != "test" {
			t.Errorf("Message is %q, want \"test\"", message)
		}

		decodeScalar(t, grp, v.GroupSecretKey)
		decodeElement(t, grp, v.GroupPublicKey)
		if size := len(decodeHex(t, v.FinalSignature)); size != grp.ElementLength()+grp.ScalarLength() {
			t.Errorf("Signature has %d bytes, want %d", size, grp.ElementLength()+grp.ScalarLength())
		}

		for _, id := range v.ParticipantList {
			p, ok := v.Participants[id]
			if !ok {
				t.Fatalf("Participant %d is missing", id)
			}
			for _, scalar := range []string{p.Share, p.HidingNonce, p.BindingNonce, p.BindingFactor, p.SignatureShare} {
				decodeScalar(t, grp, scalar)
			}
			for _, element := range []string{p.HidingNonceCommitment, p.BindingNonceCommitment} {
				decodeElement(t, grp, element)
			}
			for _, randomness := range []string{p.HidingNonceRandomness, p.BindingNonceRandomness} {
				if size := len(decodeHex(t, randomness)); size != 32 {
					t.Errorf("Nonce randomness of participant %d has %d bytes, want 32", id, size)
				}
			}
		}
	})
}

// Appendix E.3. The literals are those of the RFC, so that a change of the
// vector and the code together is found as well.
func TestAppendixE_3_Ristretto255SHA512(t *testing.T) {
	const (
		publicKey = "e2a62f39eede11269e3bd5a7d97554f5ca384f9f6d3dd9c3c0d05083c7254f57"
		signature = "fc45655fbc66bbffad654ea4ce5fdae253a49a64ace25d9adb62010dd9fb2555" +
			"2164141787162e5b4cab915b4aa45d94655dbb9ed7c378a53b980a0be220a802"
	)
	v := appendixEVector{
		TestVector: testvectors.Ristretto255SHA512Vector(),
		section:    "E.3",
		suite:      ristretto255_sha512.New(),
	}
	grp := v.suite.Group()

	if v.Name != "FROST(ristretto255, SHA-512)" {
		t.Errorf("Name is %q", v.Name)
	}
	requireHex(t, "group_public_key",
		serializeElement(t, grp, grp.ScalarBaseMult(decodeScalar(t, grp, v.GroupSecretKey))), publicKey)

	aggregator := signing.NewAggregator(v.suite, uint32(v.MinParticipants))
	sig, err := aggregator.Aggregate(decodeElement(t, grp, publicKey), v.commitments(t),
		decodeHex(t, v.Message), v.signatureShares(t))
	if err != nil {
		t.Fatalf("Aggregate failed: %v", err)
	}
	requireHex(t, "sig", slices.Concat(serializeElement(t, grp, sig.R), grp.SerializeScalar(sig.Z)), signature)
}

// TestAppendixE_IntermediateValues computes the values of each vector from
// its inputs.
func TestAppendixE_IntermediateValues(t *testing.T) {
	// share_polynomial_coefficients omits the 0-th coefficient, which is the
	// group secret key.
	t.Run("PolynomialCoefficients", func(t *testing.T) {
		forEachVector(t, func(t *testing.T, v appendixEVector) {
			grp := v.suite.Group()
			if len(v.SharePolynomialCoefficients) != v.MinParticipants-1 {
				t.Fatalf("The vector has %d coefficients, want %d",
					len(v.SharePolynomialCoefficients), v.MinParticipants-1)
			}
			secret := decodeScalar(t, grp, v.GroupSecretKey)
			requireHex(t, "group_public_key",
				serializeElement(t, grp, grp.ScalarBaseMult(secret)), v.GroupPublicKey)
		})
	})

	t.Run("ParticipantShares", func(t *testing.T) {
		forEachVector(t, func(t *testing.T, v appendixEVector) {
			grp := v.suite.Group()
			for _, id := range v.ParticipantList {
				if _, ok := v.Participants[id]; !ok {
					t.Errorf("Participant %d of the participant list has no values", id)
				}
			}
			polynomial := frost.Polynomial{Coefficients: []group.Scalar{decodeScalar(t, grp, v.GroupSecretKey)}}
			for _, coefficient := range v.SharePolynomialCoefficients {
				polynomial.Coefficients = append(polynomial.Coefficients, decodeScalar(t, grp, coefficient))
			}
			for id := uint64(1); id <= uint64(v.MaxParticipants); id++ {
				share := grp.SerializeScalar(
					helpers.NewPolynomialHelper(grp).Evaluate(polynomial, scalarFromUint64(grp, id)))
				name := fmt.Sprintf("P%d participant_share", id)
				if id == 2 {
					requireHex(t, name, share, v.participant2Share)
				}
				if p, ok := v.Participants[id]; ok {
					requireHex(t, name, share, p.Share)
				}
			}
		})
	})

	// Section 5.1: commit generates the hiding nonce and then the binding nonce,
	// each from its own random bytes and the key share, and the commitments of
	// both.
	t.Run("Round1Values", func(t *testing.T) {
		forEachVector(t, func(t *testing.T, v appendixEVector) {
			grp := v.suite.Group()
			for _, id := range v.ParticipantList {
				t.Run(fmt.Sprintf("P%d", id), func(t *testing.T) {
					p := v.Participants[id]
					participant := v.participant(t, id)
					replaceRandomness(t, decodeHex(t, p.HidingNonceRandomness), decodeHex(t, p.BindingNonceRandomness))

					nonces, commitments, err := participant.RoundOne()
					if err != nil {
						t.Fatalf("RoundOne failed: %v", err)
					}
					requireHex(t, "hiding_nonce", grp.SerializeScalar(nonces.HidingNonce), p.HidingNonce)
					requireHex(t, "binding_nonce", grp.SerializeScalar(nonces.BindingNonce), p.BindingNonce)
					requireHex(t, "hiding_nonce_commitment",
						serializeElement(t, grp, commitments.HidingNonceCommitment), p.HidingNonceCommitment)
					requireHex(t, "binding_nonce_commitment",
						serializeElement(t, grp, commitments.BindingNonceCommitment), p.BindingNonceCommitment)
				})
			}
		})
	})

	// Section 4.4: the binding factor is H1 of the group public key, H4 of the
	// message, H5 of the encoded commitment list and the identifier.
	t.Run("BindingFactors", func(t *testing.T) {
		forEachVector(t, func(t *testing.T, v appendixEVector) {
			grp := v.suite.Group()
			message, commitments := decodeHex(t, v.Message), v.commitments(t)
			computer := helpers.NewBindingFactorComputer(v.suite)
			factors, err := computer.Compute(decodeElement(t, grp, v.GroupPublicKey), commitments, message)
			if err != nil {
				t.Fatalf("Compute failed: %v", err)
			}
			for _, id := range v.ParticipantList {
				p := v.Participants[id]
				input := slices.Concat(decodeHex(t, v.GroupPublicKey), v.suite.H4(message),
					v.suite.H5(encodeCommitments(t, grp, commitments)), grp.SerializeScalar(scalarFromUint64(grp, id)))
				if !bytes.Equal(input, decodeHex(t, p.BindingFactorInput)) {
					t.Errorf("binding_factor_input of participant %d is %x, want %s", id, input, p.BindingFactorInput)
				}

				factor, err := computer.GetBindingFactor(factors, frost.Identifier(id))
				if err != nil {
					t.Fatalf("GetBindingFactor failed: %v", err)
				}
				requireHex(t, "binding_factor", grp.SerializeScalar(factor), p.BindingFactor)
			}
		})
	})

	// Section 5.2 for the shares and Section 5.3 for the signature.
	t.Run("SignatureShares", func(t *testing.T) {
		forEachVector(t, func(t *testing.T, v appendixEVector) {
			grp := v.suite.Group()
			shares := v.signatureShares(t)
			for _, share := range shares {
				requireHex(t, "sig_share", grp.SerializeScalar(share.SignatureShare),
					v.Participants[uint64(share.Identifier)].SignatureShare)
			}

			sig, err := signing.NewAggregator(v.suite, uint32(v.MinParticipants)).Aggregate(
				decodeElement(t, grp, v.GroupPublicKey), v.commitments(t), decodeHex(t, v.Message), shares)
			if err != nil {
				t.Fatalf("Aggregate failed: %v", err)
			}
			requireHex(t, "sig",
				slices.Concat(serializeElement(t, grp, sig.R), grp.SerializeScalar(sig.Z)), v.FinalSignature)
		})
	})
}
