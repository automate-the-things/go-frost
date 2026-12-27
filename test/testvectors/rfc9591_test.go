package testvectors

import (
	"bytes"
	"crypto/rand"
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
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// CiphersuiteTestCase holds the ciphersuite and its test vector
type CiphersuiteTestCase struct {
	Name       string
	Suite      ciphersuite.Ciphersuite
	TestVector *TestVector
}

// getAllCiphersuiteTestCases returns test cases for all 5 RFC 9591 ciphersuites
func getAllCiphersuiteTestCases() []CiphersuiteTestCase {
	return []CiphersuiteTestCase{
		{"Ed25519_SHA512", ed25519_sha512.New(), Ed25519SHA512Vector()},
		{"Ed448_SHAKE256", ed448_shake256.New(), Ed448SHAKE256Vector()},
		{"Ristretto255_SHA512", ristretto255_sha512.New(), Ristretto255SHA512Vector()},
		{"P256_SHA256", p256_sha256.New(), P256SHA256Vector()},
		{"Secp256k1_SHA256", secp256k1_sha256.New(), Secp256k1SHA256Vector()},
	}
}

// validator compares one part of a test vector with what the library computes.
type validator func(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector)

// forEachCiphersuite runs validate in one subtest per ciphersuite.
func forEachCiphersuite(t *testing.T, validate validator) {
	t.Helper()
	for _, tc := range getAllCiphersuiteTestCases() {
		t.Run(tc.Name, func(t *testing.T) {
			validate(t, tc.Suite, tc.TestVector)
		})
	}
}

// validateFullProtocol runs every validator in the order of the protocol.
func validateFullProtocol(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	steps := []struct {
		name     string
		validate validator
	}{
		{"Configuration", validateConfiguration},
		{"GroupKeys", validateGroupKeys},
		{"ParticipantShares", validateParticipantShares},
		{"NonceGeneration", validateNonceGeneration},
		{"NonceCommitments", validateNonceCommitments},
		{"BindingFactors", validateBindingFactors},
		{"SignatureShares", validateSignatureShares},
		{"FinalSignature", validateFinalSignature},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			step.validate(t, suite, tv)
		})
	}
}

func TestRFC9591_AllCiphersuites_Configuration(t *testing.T) {
	forEachCiphersuite(t, validateConfiguration)
}

func TestRFC9591_AllCiphersuites_GroupKeys(t *testing.T) {
	forEachCiphersuite(t, validateGroupKeys)
}

func TestRFC9591_AllCiphersuites_ParticipantShares(t *testing.T) {
	forEachCiphersuite(t, validateParticipantShares)
}

func TestRFC9591_AllCiphersuites_NonceCommitments(t *testing.T) {
	forEachCiphersuite(t, validateNonceCommitments)
}

func TestRFC9591_AllCiphersuites_BindingFactors(t *testing.T) {
	forEachCiphersuite(t, validateBindingFactors)
}

func TestRFC9591_AllCiphersuites_SignatureShares(t *testing.T) {
	forEachCiphersuite(t, validateSignatureShares)
}

func TestRFC9591_AllCiphersuites_FinalSignature(t *testing.T) {
	forEachCiphersuite(t, validateFinalSignature)
}

func TestRFC9591_AllCiphersuites_FullProtocol(t *testing.T) {
	forEachCiphersuite(t, validateFullProtocol)
}

func TestRFC9591_NonceGenerationValidation(t *testing.T) {
	validateNonceGeneration(t, ristretto255_sha512.New(), Ristretto255SHA512Vector())
}

func TestRFC9591_NonceGenerationValidation_AllCiphersuites(t *testing.T) {
	forEachCiphersuite(t, validateNonceGeneration)
}

func TestRFC9591_NonSignerShareValidation(t *testing.T) {
	forEachCiphersuite(t, validateNonSignerShares)
}

// The tests below run one ciphersuite each, so that it can be selected by name.

// TestRFC9591_Ed25519SHA512_FullProtocol covers RFC 9591 Appendix E.1.
func TestRFC9591_Ed25519SHA512_FullProtocol(t *testing.T) {
	validateFullProtocol(t, ed25519_sha512.New(), Ed25519SHA512Vector())
}

// TestRFC9591_Ed448SHAKE256_FullProtocol covers RFC 9591 Appendix E.2.
func TestRFC9591_Ed448SHAKE256_FullProtocol(t *testing.T) {
	validateFullProtocol(t, ed448_shake256.New(), Ed448SHAKE256Vector())
}

// TestRFC9591_Ristretto255SHA512_FullProtocol covers RFC 9591 Appendix E.3.
func TestRFC9591_Ristretto255SHA512_FullProtocol(t *testing.T) {
	validateFullProtocol(t, ristretto255_sha512.New(), Ristretto255SHA512Vector())
}

// TestRFC9591_P256SHA256_FullProtocol covers RFC 9591 Appendix E.4.
func TestRFC9591_P256SHA256_FullProtocol(t *testing.T) {
	validateFullProtocol(t, p256_sha256.New(), P256SHA256Vector())
}

// TestRFC9591_Secp256k1SHA256_FullProtocol covers RFC 9591 Appendix E.5.
func TestRFC9591_Secp256k1SHA256_FullProtocol(t *testing.T) {
	validateFullProtocol(t, secp256k1_sha256.New(), Secp256k1SHA256Vector())
}

// validateConfiguration compares the printed configuration with the number of
// values printed for it.
func validateConfiguration(t *testing.T, _ ciphersuite.Ciphersuite, tv *TestVector) {
	if got := len(tv.Participants) + len(tv.NonSignerShares); got != tv.MaxParticipants {
		t.Errorf("MAX_PARTICIPANTS is %d, the vector has %d shares", tv.MaxParticipants, got)
	}
	// A polynomial of degree MIN_PARTICIPANTS-1 has that many coefficients besides the secret.
	if got := len(tv.SharePolynomialCoefficients) + 1; got != tv.MinParticipants {
		t.Errorf("MIN_PARTICIPANTS is %d, the polynomial has %d coefficients", tv.MinParticipants, got)
	}
	if got := len(tv.ParticipantList); got != tv.NumParticipants {
		t.Errorf("NUM_PARTICIPANTS is %d, participant_list has %d entries", tv.NumParticipants, got)
	}

	var signers []uint64
	for id := uint64(1); id <= uint64(tv.MaxParticipants); id++ {
		signer, signs := tv.Participants[id]
		_, idle := tv.NonSignerShares[id]
		if signs == idle {
			t.Errorf("P%d: signer %t, non-signer %t, want exactly one", id, signs, idle)
		}
		if signs {
			signers = append(signers, id)
			if signer.Identifier != id {
				t.Errorf("P%d has identifier %d", id, signer.Identifier)
			}
		}
	}
	if !slices.Equal(tv.ParticipantList, signers) {
		t.Errorf("participant_list is %v, the signers are %v", tv.ParticipantList, signers)
	}
}

func validateGroupKeys(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()
	secret := decodeScalar(t, grp, tv.GroupSecretKey)

	compare(t, "group_secret_key", secret.Bytes(), tv.GroupSecretKey)
	compare(t, "group_public_key", grp.ScalarBaseMult(secret).Bytes(), tv.GroupPublicKey)
}

func validateParticipantShares(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()
	poly := sharePolynomial(t, grp, tv)
	vss := keygen.NewVSS(grp)
	commitments, err := vss.CreateCommitments(poly)
	if err != nil {
		t.Fatalf("Failed to commit to the polynomial: %v", err)
	}

	for id, printed := range printedShares(tv) {
		name := fmt.Sprintf("P%d participant_share", id)
		share := helpers.NewPolynomialHelper(grp).Evaluate(poly, identifierScalar(t, grp, id))
		compare(t, name, share.Bytes(), printed)

		if err := vss.VerifyShare(frost.Identifier(id), decodeScalar(t, grp, printed), commitments); err != nil {
			t.Errorf("%s does not match the polynomial commitments: %v", name, err)
		}
	}
}

// validateNonSignerShares checks that the printed share of a participant that
// does not sign gives the group secret key together with the share of a signer.
func validateNonSignerShares(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()
	poly := sharePolynomial(t, grp, tv)
	polyHelper := helpers.NewPolynomialHelper(grp)

	if len(tv.NonSignerShares) == 0 {
		t.Fatal("The vector has no share of a non-signer")
	}
	for id, printed := range tv.NonSignerShares {
		x := identifierScalar(t, grp, id)
		compare(t, fmt.Sprintf("P%d participant_share", id), polyHelper.Evaluate(poly, x).Bytes(), printed)

		for _, signerID := range tv.ParticipantList {
			signerX := identifierScalar(t, grp, signerID)
			xCoords := []group.Scalar{signerX, x}
			signerLambda, err := polyHelper.DeriveInterpolatingValue(xCoords, signerX)
			if err != nil {
				t.Fatalf("Failed to interpolate P%d: %v", signerID, err)
			}
			lambda, err := polyHelper.DeriveInterpolatingValue(xCoords, x)
			if err != nil {
				t.Fatalf("Failed to interpolate P%d: %v", id, err)
			}

			signerShare := decodeScalar(t, grp, tv.Participants[signerID].Share)
			secret := signerLambda.Mul(signerShare).Add(lambda.Mul(decodeScalar(t, grp, printed)))
			compare(t, fmt.Sprintf("group_secret_key from P%d and P%d", signerID, id), secret.Bytes(), tv.GroupSecretKey)
		}
	}
}

// validateNonceGeneration derives the nonces and commitments from the printed
// randomness: with H3, with the nonce generator and with round one.
func validateNonceGeneration(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()

	for _, id := range tv.ParticipantList {
		p := tv.Participants[id]
		share := decodeScalar(t, grp, p.Share)

		for _, n := range []struct{ name, randomness, nonce, commitment string }{
			{"hiding_nonce", p.HidingNonceRandomness, p.HidingNonce, p.HidingNonceCommitment},
			{"binding_nonce", p.BindingNonceRandomness, p.BindingNonce, p.BindingNonceCommitment},
		} {
			t.Run(fmt.Sprintf("P%d_%s", id, n.name), func(t *testing.T) {
				nonce := suite.H3(slices.Concat(decodeHex(t, n.randomness), share.Bytes()))
				compare(t, "H3 "+n.name, nonce.Bytes(), n.nonce)
				compare(t, n.name+"_commitment", grp.ScalarBaseMult(nonce).Bytes(), n.commitment)

				setRandomness(t, n.randomness)
				generated, err := helpers.NewNonceGenerator(suite).Generate(share)
				if err != nil {
					t.Fatalf("Failed to generate the nonce: %v", err)
				}
				compare(t, "generated "+n.name, generated.Bytes(), n.nonce)
			})
		}

		t.Run(fmt.Sprintf("P%d_round_one", id), func(t *testing.T) {
			participant := newParticipant(t, suite, tv, id)
			setRandomness(t, p.HidingNonceRandomness, p.BindingNonceRandomness)
			nonces, commitments, err := participant.RoundOne()
			if err != nil {
				t.Fatalf("Round one failed: %v", err)
			}
			compare(t, "hiding_nonce", nonces.HidingNonce.Bytes(), p.HidingNonce)
			compare(t, "binding_nonce", nonces.BindingNonce.Bytes(), p.BindingNonce)
			compare(t, "hiding_nonce_commitment", commitments.HidingNonceCommitment.Bytes(), p.HidingNonceCommitment)
			compare(t, "binding_nonce_commitment", commitments.BindingNonceCommitment.Bytes(), p.BindingNonceCommitment)
		})
	}
}

// validateNonceCommitments computes the commitments from the printed nonces.
func validateNonceCommitments(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()

	for _, id := range tv.ParticipantList {
		p := tv.Participants[id]
		hiding := grp.ScalarBaseMult(decodeScalar(t, grp, p.HidingNonce))
		binding := grp.ScalarBaseMult(decodeScalar(t, grp, p.BindingNonce))
		compare(t, fmt.Sprintf("P%d hiding_nonce_commitment", id), hiding.Bytes(), p.HidingNonceCommitment)
		compare(t, fmt.Sprintf("P%d binding_nonce_commitment", id), binding.Bytes(), p.BindingNonceCommitment)
	}
}

// h1Recorder keeps a copy of every input of H1, the binding factor hash.
type h1Recorder struct {
	ciphersuite.Ciphersuite
	inputs [][]byte
}

func (r *h1Recorder) H1(data []byte) group.Scalar {
	r.inputs = append(r.inputs, bytes.Clone(data))
	return r.Ciphersuite.H1(data)
}

func validateBindingFactors(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()
	recorder := &h1Recorder{Ciphersuite: suite}

	factors, err := helpers.NewBindingFactorComputer(recorder).Compute(
		decodeElement(t, grp, tv.GroupPublicKey), commitmentList(t, grp, tv), decodeHex(t, tv.Message))
	if err != nil {
		t.Fatalf("Failed to compute binding factors: %v", err)
	}
	if len(factors) != len(tv.ParticipantList) || len(recorder.inputs) != len(tv.ParticipantList) {
		t.Fatalf("Got %d binding factors from %d inputs, want %d",
			len(factors), len(recorder.inputs), len(tv.ParticipantList))
	}

	for i, id := range tv.ParticipantList {
		if factors[i].Identifier != frost.Identifier(id) {
			t.Errorf("Binding factor %d belongs to P%d, want P%d", i, factors[i].Identifier, id)
		}
		p := tv.Participants[id]
		compare(t, fmt.Sprintf("P%d binding_factor_input", id), recorder.inputs[i], p.BindingFactorInput)
		compare(t, fmt.Sprintf("P%d binding_factor", id), factors[i].BindingFactor.Bytes(), p.BindingFactor)
	}
}

// validateSignatureShares runs round two with the printed nonces and commitments.
func validateSignatureShares(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()
	commitments := commitmentList(t, grp, tv)

	for i, id := range tv.ParticipantList {
		p := tv.Participants[id]
		nonces := frost.SigningNonces{
			HidingNonce:  decodeScalar(t, grp, p.HidingNonce),
			BindingNonce: decodeScalar(t, grp, p.BindingNonce),
			Commitments:  commitments[i],
		}
		share, err := newParticipant(t, suite, tv, id).RoundTwo(nonces, decodeHex(t, tv.Message), commitments)
		if err != nil {
			t.Fatalf("P%d: round two failed: %v", id, err)
		}
		compare(t, fmt.Sprintf("P%d sig_share", id), share.SignatureShare.Bytes(), p.SignatureShare)
	}
}

// validateFinalSignature aggregates the printed signature shares.
func validateFinalSignature(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector) {
	grp := suite.Group()
	publicKey := decodeElement(t, grp, tv.GroupPublicKey)
	message := decodeHex(t, tv.Message)

	shares := make([]frost.SignatureShare, 0, len(tv.ParticipantList))
	for _, id := range tv.ParticipantList {
		shares = append(shares, frost.SignatureShare{
			Identifier:     frost.Identifier(id),
			SignatureShare: decodeScalar(t, grp, tv.Participants[id].SignatureShare),
		})
	}

	aggregator := signing.NewAggregator(suite, uint32(tv.MinParticipants))
	signature, err := aggregator.Aggregate(publicKey, commitmentList(t, grp, tv), message, shares)
	if err != nil {
		t.Fatalf("Failed to aggregate signature: %v", err)
	}
	compare(t, "sig", slices.Concat(signature.R.Bytes(), signature.Z.Bytes()), tv.FinalSignature)

	printed := decodeHex(t, tv.FinalSignature)
	if err := suite.VerifySignature(message, printed, publicKey); err != nil {
		t.Errorf("Signature verification failed: %v", err)
	}

	wrongScalar, err := grp.RandomScalar()
	if err != nil {
		t.Fatalf("Failed to generate random scalar: %v", err)
	}
	if err := suite.VerifySignature(message, printed, grp.ScalarBaseMult(wrongScalar)); err == nil {
		t.Error("Signature should not verify with a wrong public key")
	}
}

// compare reports a difference between computed bytes and the printed value.
func compare(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if gotHex := hex.EncodeToString(got); gotHex != want {
		t.Errorf("%s mismatch\nExpected: %s\nGot:      %s", name, want, gotHex)
	}
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("Failed to decode %q: %v", s, err)
	}
	return b
}

func decodeScalar(t *testing.T, grp group.Group, s string) group.Scalar {
	t.Helper()
	scalar, err := grp.DeserializeScalar(decodeHex(t, s))
	if err != nil {
		t.Fatalf("Failed to deserialize scalar %s: %v", s, err)
	}
	return scalar
}

func decodeElement(t *testing.T, grp group.Group, s string) group.Element {
	t.Helper()
	element, err := grp.DeserializeElement(decodeHex(t, s))
	if err != nil {
		t.Fatalf("Failed to deserialize element %s: %v", s, err)
	}
	return element
}

func identifierScalar(t *testing.T, grp group.Group, id uint64) group.Scalar {
	t.Helper()
	scalar, err := helpers.IdentifierToScalar(grp, frost.Identifier(id))
	if err != nil {
		t.Fatalf("Failed to convert identifier %d: %v", id, err)
	}
	return scalar
}

// sharePolynomial returns the dealer's polynomial, whose constant term is the group secret key.
func sharePolynomial(t *testing.T, grp group.Group, tv *TestVector) frost.Polynomial {
	t.Helper()
	coefficients := []group.Scalar{decodeScalar(t, grp, tv.GroupSecretKey)}
	for _, coefficient := range tv.SharePolynomialCoefficients {
		coefficients = append(coefficients, decodeScalar(t, grp, coefficient))
	}
	return frost.Polynomial{Coefficients: coefficients}
}

// printedShares returns the shares of the signers and the non-signers by identifier.
func printedShares(tv *TestVector) map[uint64]string {
	shares := make(map[uint64]string, tv.MaxParticipants)
	for id, p := range tv.Participants {
		shares[id] = p.Share
	}
	for id, share := range tv.NonSignerShares {
		shares[id] = share
	}
	return shares
}

// commitmentList returns the printed commitments in the order of participant_list.
func commitmentList(t *testing.T, grp group.Group, tv *TestVector) frost.CommitmentList {
	t.Helper()
	list := make(frost.CommitmentList, 0, len(tv.ParticipantList))
	for _, id := range tv.ParticipantList {
		p := tv.Participants[id]
		list = append(list, frost.SigningCommitments{
			Identifier:             frost.Identifier(id),
			HidingNonceCommitment:  decodeElement(t, grp, p.HidingNonceCommitment),
			BindingNonceCommitment: decodeElement(t, grp, p.BindingNonceCommitment),
		})
	}
	return list
}

func newParticipant(t *testing.T, suite ciphersuite.Ciphersuite, tv *TestVector, id uint64) signing.Participant {
	t.Helper()
	grp := suite.Group()
	return signing.NewParticipant(frost.KeyPackage{
		Identifier:     frost.Identifier(id),
		SecretShare:    decodeScalar(t, grp, tv.Participants[id].Share),
		GroupPublicKey: decodeElement(t, grp, tv.GroupPublicKey),
		MinSigners:     uint32(tv.MinParticipants),
		MaxSigners:     uint32(tv.MaxParticipants),
	}, suite)
}

// setRandomness makes crypto/rand return the given values, one after the other,
// until the test ends, and fails the test if a part of them is not read.
func setRandomness(t *testing.T, values ...string) {
	t.Helper()
	var stream []byte
	for _, value := range values {
		stream = append(stream, decodeHex(t, value)...)
	}
	reader := bytes.NewReader(stream)
	original := rand.Reader
	rand.Reader = reader
	t.Cleanup(func() {
		rand.Reader = original
		if reader.Len() != 0 {
			t.Errorf("%d bytes of the printed randomness were not used", reader.Len())
		}
	})
}
