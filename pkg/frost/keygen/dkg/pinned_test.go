package dkg

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	mathrand "math/rand/v2"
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
)

const pinnedMinSigners = uint32(3)

// pinnedIDs covers identifiers that fill one, two and four bytes.
var pinnedIDs = []frost.Identifier{1, 2, 0x0203, 0x01020304}

var errRandomSource = errors.New("random source failed")

// recordingReader is a fixed random source that records the size of each read.
// Read number failAt, counted from 1, returns errRandomSource; with failAt 0 no read fails.
type recordingReader struct {
	src    io.Reader
	reads  []int
	failAt int
}

func (r *recordingReader) Read(p []byte) (int, error) {
	r.reads = append(r.reads, len(p))
	if len(r.reads) == r.failAt {
		return 0, errRandomSource
	}
	return r.src.Read(p)
}

// useFixedRandom replaces rand.Reader with a fixed source until the test ends.
func useFixedRandom(t *testing.T) *recordingReader {
	t.Helper()
	fixed := &recordingReader{src: mathrand.NewChaCha8([32]byte{1, 2, 3})}
	previous := rand.Reader
	rand.Reader = fixed
	t.Cleanup(func() { rand.Reader = previous })
	return fixed
}

func addScalar(h hash.Hash, label string, id frost.Identifier, s group.Scalar) {
	fmt.Fprintf(h, "%s %d %x\n", label, id, s.Bytes())
}

func addElement(h hash.Hash, label string, id frost.Identifier, e group.Element) {
	fmt.Fprintf(h, "%s %d %x\n", label, id, e.Bytes())
}

func checkDigest(t *testing.T, name string, h hash.Hash, want string) {
	t.Helper()
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("%s digest = %s, want %s", name, got, want)
	}
}

func othersRound1(packages map[frost.Identifier]*Round1Package, self frost.Identifier) map[frost.Identifier]*Round1Package {
	others := make(map[frost.Identifier]*Round1Package)
	for id, pkg := range packages {
		if id != self {
			others[id] = pkg
		}
	}
	return others
}

// checkRound2Secret compares the public fields of a round-two secret package with the participant's inputs and the bytes of its round-one commitment.
func checkRound2Secret(t *testing.T, id frost.Identifier, secret *Round2SecretPackage, commitment []string) {
	t.Helper()
	if secret.Identifier != id {
		t.Errorf("round 2 secret package identifier = %d, want %d", secret.Identifier, id)
	}
	if secret.MinSigners != pinnedMinSigners || secret.MaxSigners != uint32(len(pinnedIDs)) {
		t.Errorf("round 2 secret package %d signers = %d of %d, want %d of %d", id, secret.MinSigners, secret.MaxSigners, pinnedMinSigners, len(pinnedIDs))
	}
	if len(secret.Commitment) != len(commitment) {
		t.Fatalf("round 2 secret package %d has %d commitment elements, want %d", id, len(secret.Commitment), len(commitment))
	}
	for k, c := range secret.Commitment {
		if string(c.Bytes()) != commitment[k] {
			t.Errorf("round 2 secret package %d commitment element %d differs from round 1", id, k)
		}
	}
}

// checkKeyPackage compares the public fields of a key package with the participant's inputs and the public key package.
func checkKeyPackage(t *testing.T, id frost.Identifier, key *frost.KeyPackage, public *PublicKeyPackage) {
	t.Helper()
	if key.Identifier != id {
		t.Errorf("key package identifier = %d, want %d", key.Identifier, id)
	}
	if key.MinSigners != pinnedMinSigners || key.MaxSigners != uint32(len(pinnedIDs)) {
		t.Errorf("key package %d signers = %d of %d, want %d of %d", id, key.MinSigners, key.MaxSigners, pinnedMinSigners, len(pinnedIDs))
	}
	if key.GroupPublicKey == nil || !key.GroupPublicKey.Equal(public.VerifyingKey) {
		t.Errorf("key package %d group key differs from the public key package", id)
	}

	if len(key.VerificationShares) != len(pinnedIDs) {
		t.Errorf("key package %d has %d verification shares, want %d", id, len(key.VerificationShares), len(pinnedIDs))
	}
	shares := make(map[frost.Identifier]group.Element)
	for _, share := range key.VerificationShares {
		shares[share.Identifier] = share.VerificationKey
	}
	for _, peer := range pinnedIDs {
		if got := shares[peer]; got == nil || !got.Equal(public.VerifyingShares[peer]) {
			t.Errorf("key package %d verification share for %d differs from the public key package", id, peer)
		}
	}
}

// TestDKG_PinnedOutputs pins the outputs of every round, and the reads from the random source, for a fixed random source.
func TestDKG_PinnedOutputs(t *testing.T) {
	testCases := []struct {
		suite                  ciphersuite.Ciphersuite
		readSize               int
		round1, round2, round3 string
	}{
		{
			suite:    ed25519_sha512.New(),
			readSize: 64,
			round1:   "2dd9fef4a3dbc0095f2337b47efc8e919d5e2eb2540d0797d64c07a34e5896f2",
			round2:   "30d17422a40d54c8da9c3dda3afcf4c352aab1d7139cd453366f4bb6ed1b8004",
			round3:   "64289a02445632071c4bc64c1a78d72905db2a858b49e2814acd74b9c7e73917",
		},
		{
			suite:    ed448_shake256.New(),
			readSize: 64,
			round1:   "66bedccd2247291d0013b92a4b1bb1aa05f20ef901c4ac3bb728de1ad1b22231",
			round2:   "a44637b8bb0ce59f3f1ab74f16b9b8bd04fd382e94622db5dd00dd622b47eab0",
			round3:   "26212ba8d925af255496852560f8b0c301a58085cc13b607914182df1e16bffc",
		},
		{
			suite:    p256_sha256.New(),
			readSize: 32,
			round1:   "61661e89397f5701a0787da73e8ec5342b4fa98a6f809bbac3047ea2e84844b8",
			round2:   "3e10f578fe48bddc2c24d4c47feadc9c65cb492555ec8eadc9c077b3fd132054",
			round3:   "b818c938f4bda5ec8a90512bfc8a2e761cbae739a4c6031bab5fcaeeac223050",
		},
		{
			suite:    ristretto255_sha512.New(),
			readSize: 64,
			round1:   "42c06003b11e48396df3619483434ca68c6e9150720b684063272736c7435b1d",
			round2:   "30d17422a40d54c8da9c3dda3afcf4c352aab1d7139cd453366f4bb6ed1b8004",
			round3:   "65e3b6cd431a133c7266587f112fc88c183163dbe26e595268e9447164168522",
		},
		{
			suite:    secp256k1_sha256.New(),
			readSize: 32,
			round1:   "81e40fdc8e6abd30d2d9d5811ccd569d2a744ecc5cb2f3bcaf2aa1eb6cfcb320",
			round2:   "47a92d95fc9827da3615e7360e81a13cf624c53e0992b3636a47d66b55bbbc09",
			round3:   "04edbf07663e00c5a8ba92ea94bddbf36f9b4c76e90252c79aa1dbb477f06d37",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.suite.ID(), func(t *testing.T) {
			random := useFixedRandom(t)
			maxSigners := uint32(len(pinnedIDs))

			round1 := sha256.New()
			secrets := make(map[frost.Identifier]*Round1SecretPackage)
			packages := make(map[frost.Identifier]*Round1Package)
			commitments := make(map[frost.Identifier][]string)
			for _, id := range pinnedIDs {
				secret, pkg, err := Part1(id, maxSigners, pinnedMinSigners, tc.suite)
				if err != nil {
					t.Fatalf("Part1(%d) error = %v", id, err)
				}
				if secret.Identifier != id || secret.MinSigners != pinnedMinSigners || secret.MaxSigners != maxSigners {
					t.Errorf("round 1 secret package is for %d with %d of %d signers, want %d with %d of %d",
						secret.Identifier, secret.MinSigners, secret.MaxSigners, id, pinnedMinSigners, maxSigners)
				}
				for _, c := range secret.Coefficients {
					addScalar(round1, "coefficient", id, c)
				}
				for _, c := range secret.Commitment {
					addElement(round1, "secret commitment", id, c)
				}
				for _, c := range pkg.Commitment {
					addElement(round1, "commitment", id, c)
					commitments[id] = append(commitments[id], string(c.Bytes()))
				}
				addElement(round1, "R", id, pkg.ProofOfKnowledge.R)
				addScalar(round1, "z", id, pkg.ProofOfKnowledge.Z)
				addScalar(round1, "challenge", id, computeChallenge(id, pkg.Commitment[0], pkg.ProofOfKnowledge.R, tc.suite))
				secrets[id], packages[id] = secret, pkg
			}
			checkDigest(t, "round 1", round1, tc.round1)
			// Each participant draws one scalar per coefficient and one nonce.
			wantReads := slices.Repeat([]int{tc.readSize}, len(pinnedIDs)*int(pinnedMinSigners+1))
			if !slices.Equal(random.reads, wantReads) {
				t.Errorf("round 1 reads = %v, want %v", random.reads, wantReads)
			}
			round1Reads := len(random.reads)

			round2 := sha256.New()
			round2Secrets := make(map[frost.Identifier]*Round2SecretPackage)
			received := make(map[frost.Identifier]map[frost.Identifier]*Round2Package)
			for _, id := range pinnedIDs {
				received[id] = make(map[frost.Identifier]*Round2Package)
			}
			for _, id := range pinnedIDs {
				secret, shares, err := Part2(secrets[id], othersRound1(packages, id), tc.suite)
				if err != nil {
					t.Fatalf("Part2(%d) error = %v", id, err)
				}
				if len(shares) != len(pinnedIDs)-1 {
					t.Errorf("Part2(%d) returned %d shares, want %d", id, len(shares), len(pinnedIDs)-1)
				}
				checkRound2Secret(t, id, secret, commitments[id])
				addScalar(round2, "own share", id, secret.SecretShare)
				for _, peer := range pinnedIDs {
					if peer == id {
						continue
					}
					share := shares[peer]
					if share == nil || share.SigningShare == nil {
						t.Fatalf("Part2(%d) returned no signing share for %d", id, peer)
					}
					addScalar(round2, "share for", peer, share.SigningShare)
					received[peer][id] = share
				}
				round2Secrets[id] = secret
			}
			checkDigest(t, "round 2", round2, tc.round2)

			round3 := sha256.New()
			for _, id := range pinnedIDs {
				key, public, err := Part3(round2Secrets[id], othersRound1(packages, id), received[id], tc.suite)
				if err != nil {
					t.Fatalf("Part3(%d) error = %v", id, err)
				}
				if len(public.VerifyingShares) != len(pinnedIDs) {
					t.Errorf("Part3(%d) returned %d verifying shares, want %d", id, len(public.VerifyingShares), len(pinnedIDs))
				}
				checkKeyPackage(t, id, key, public)
				addScalar(round3, "signing share", id, key.SecretShare)
				addElement(round3, "group key", id, public.VerifyingKey)
				for _, peer := range pinnedIDs {
					addElement(round3, "verifying share", peer, public.VerifyingShares[peer])
				}
			}
			checkDigest(t, "round 3", round3, tc.round3)
			if len(random.reads) != round1Reads {
				t.Errorf("rounds 2 and 3 read the random source %d times, want 0", len(random.reads)-round1Reads)
			}
		})
	}
}

type failingSuite struct {
	ciphersuite.Ciphersuite
	grp group.Group
}

func (s *failingSuite) Group() group.Group { return s.grp }

// TestPart1_PinnedRandomErrors pins the errors for a failure of each read Part1 makes from the random source.
func TestPart1_PinnedRandomErrors(t *testing.T) {
	coefficient := frost.ParameterError{Parameter: "coefficients", Reason: "failed to generate random coefficient"}
	nonce := frost.ParameterError{Parameter: "nonce", Reason: "failed to generate random nonce"}

	for i, want := range []frost.ParameterError{coefficient, coefficient, coefficient, nonce} {
		t.Run(fmt.Sprintf("read_%d", i+1), func(t *testing.T) {
			random := useFixedRandom(t)
			random.failAt = i + 1
			secret, pkg, err := Part1(1, 4, pinnedMinSigners, p256_sha256.New())
			if secret != nil || pkg != nil {
				t.Error("Part1 returned a package with an error")
			}
			if len(random.reads) != i+1 {
				t.Errorf("random source reads = %d, want %d", len(random.reads), i+1)
			}
			if !errors.Is(err, errRandomSource) {
				t.Errorf("Part1 error = %v, want one that wraps %v", err, errRandomSource)
			}
			var outer, inner *frost.ParameterError
			if !errors.As(err, &outer) {
				t.Fatalf("Part1 error = %#v, want a ParameterError", err)
			}
			if outer.Parameter != want.Parameter || outer.Reason != want.Reason {
				t.Errorf("Part1 error is for %q: %q, want %q: %q", outer.Parameter, outer.Reason, want.Parameter, want.Reason)
			}
			wantInner := frost.ParameterError{Parameter: "random", Reason: "failed to generate random bytes", Err: errRandomSource}
			if !errors.As(outer.Err, &inner) || *inner != wantInner {
				t.Errorf("Part1 inner error = %#v, want %#v", outer.Err, wantInner)
			}
		})
	}
}

// TestVerifyShare_PinnedErrors pins the error type, its fields, the error text and the order of the checks.
func TestVerifyShare_PinnedErrors(t *testing.T) {
	const recipient = frost.Identifier(0x01020304)
	suite := p256_sha256.New()
	grp := suite.Group()
	// With this suite, a check that runs after the identifier conversion is never reached.
	undecodable := &failingSuite{Ciphersuite: suite, grp: undecodableGroup{Group: grp}}
	secret, pkg, err := Part1(1, 4, pinnedMinSigners, suite)
	if err != nil {
		t.Fatalf("Part1 error = %v", err)
	}
	otherID, err := helpers.IdentifierToScalar(grp, recipient+1)
	if err != nil {
		t.Fatalf("IdentifierToScalar error = %v", err)
	}
	otherShare := evaluatePolynomial(secret.Coefficients, otherID, grp)

	emptyCommitment := frost.NewParameterError("commitment", "cannot be empty", frost.ErrInvalidCommitment)
	nilShare := frost.NewParameterError("share", "cannot be nil", frost.ErrInvalidParameters)
	invalidShare := frost.NewParticipantError(recipient, "invalid share", frost.ErrInvalidKeyShare)

	testCases := []struct {
		name       string
		suite      ciphersuite.Ciphersuite
		share      group.Scalar
		commitment []group.Element
		wrapped    error
		want       string
		typed      error
		culprits   []frost.Identifier
	}{
		{"empty commitment and nil share", undecodable, nil, nil, frost.ErrInvalidCommitment, "parameter commitment is invalid: cannot be empty: invalid commitment", emptyCommitment, nil},
		{"nil share", undecodable, nil, pkg.Commitment, frost.ErrInvalidParameters, "parameter share is invalid: cannot be nil: invalid parameters", nilShare, nil},
		{"wrong share", suite, grp.NewScalar(), pkg.Commitment, frost.ErrInvalidKeyShare, "participant 16909060: invalid share: invalid key share", invalidShare, []frost.Identifier{recipient}},
		{"share of another participant", suite, otherShare, pkg.Commitment, frost.ErrInvalidKeyShare, "participant 16909060: invalid share: invalid key share", invalidShare, []frost.Identifier{recipient}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyShare(recipient, tc.share, tc.commitment, tc.suite)
			if !errors.Is(err, tc.wrapped) {
				t.Fatalf("VerifyShare error = %v, want one that wraps %v", err, tc.wrapped)
			}
			if err.Error() != tc.want {
				t.Errorf("VerifyShare error text = %q, want %q", err.Error(), tc.want)
			}
			switch want := tc.typed.(type) {
			case *frost.ParameterError:
				var got *frost.ParameterError
				if !errors.As(err, &got) || *got != *want {
					t.Errorf("VerifyShare error = %#v, want %#v", err, want)
				}
			case *frost.ParticipantError:
				var got *frost.ParticipantError
				if !errors.As(err, &got) || *got != *want {
					t.Errorf("VerifyShare error = %#v, want %#v", err, want)
				}
			default:
				t.Fatalf("no check for the error type %T", want)
			}
			if got := frost.GetCulprits(err); !slices.Equal(got, tc.culprits) {
				t.Errorf("VerifyShare error culprits = %v, want %v", got, tc.culprits)
			}
		})
	}
}

var errDeserializeScalar = errors.New("deserialize scalar failed")

// undecodableGroup returns errDeserializeScalar from every DeserializeScalar call.
type undecodableGroup struct {
	group.Group
}

func (undecodableGroup) DeserializeScalar([]byte) (group.Scalar, error) {
	return nil, errDeserializeScalar
}

// TestVerifyShare_PinnedIdentifierError pins the error for an identifier the group cannot decode.
func TestVerifyShare_PinnedIdentifierError(t *testing.T) {
	base := p256_sha256.New()
	_, pkg, err := Part1(1, 4, pinnedMinSigners, base)
	if err != nil {
		t.Fatalf("Part1 error = %v", err)
	}

	suite := &failingSuite{Ciphersuite: base, grp: undecodableGroup{Group: base.Group()}}
	err = VerifyShare(1, base.Group().NewScalar(), pkg.Commitment, suite)
	if !errors.Is(err, errDeserializeScalar) {
		t.Errorf("VerifyShare error = %v, want one that wraps %v", err, errDeserializeScalar)
	}
	want := frost.ParameterError{Parameter: "identifier", Reason: "failed to convert to scalar", Err: errDeserializeScalar}
	var got *frost.ParameterError
	if !errors.As(err, &got) || *got != want {
		t.Errorf("VerifyShare error = %#v, want %#v", err, want)
	}
}

// TestEvaluateCommitmentPolynomial_MatchesScalarEvaluation compares the evaluation with g^f(x) for each length up to the threshold.
func TestEvaluateCommitmentPolynomial_MatchesScalarEvaluation(t *testing.T) {
	for _, suite := range []ciphersuite.Ciphersuite{
		ed25519_sha512.New(), ed448_shake256.New(), p256_sha256.New(), ristretto255_sha512.New(), secp256k1_sha256.New(),
	} {
		t.Run(suite.ID(), func(t *testing.T) {
			grp := suite.Group()
			secret, _, err := Part1(1, 4, pinnedMinSigners, suite)
			if err != nil {
				t.Fatalf("Part1 error = %v", err)
			}
			x, err := helpers.IdentifierToScalar(grp, 0x01020304)
			if err != nil {
				t.Fatalf("IdentifierToScalar error = %v", err)
			}
			if len(secret.Commitment) != int(pinnedMinSigners) {
				t.Fatalf("Part1 returned %d commitment elements, want %d", len(secret.Commitment), pinnedMinSigners)
			}

			if !evaluateCommitmentPolynomial(nil, x, grp).IsIdentity() {
				t.Error("an empty commitment does not evaluate to the identity")
			}
			for n := 1; n <= len(secret.Commitment); n++ {
				got := evaluateCommitmentPolynomial(secret.Commitment[:n], x, grp)
				want := grp.ScalarBaseMult(evaluatePolynomial(secret.Coefficients[:n], x, grp))
				if !got.Equal(want) {
					t.Errorf("%d coefficients: evaluation differs from g^f(x)", n)
				}
			}
		})
	}
}
