package rfc

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
)

// dealShares deals the secret to the identifiers 1 to maxSigners. A nil secret
// stands for a random one.
func dealShares(t testing.TB, dealer keygen.Dealer, secret group.Scalar, minSigners, maxSigners uint32) ([]frost.KeyPackage, group.Element) {
	t.Helper()
	packages, publicKey, err := dealer.GenerateShares(secret, minSigners, maxSigners, participantIDsSequential(int(maxSigners)))
	if err != nil {
		t.Fatalf("GenerateShares failed: %v", err)
	}
	return packages, publicKey
}

// secretShares returns the shares of the given key packages by identifier.
func secretShares(packages []frost.KeyPackage) map[frost.Identifier]group.Scalar {
	shares := make(map[frost.Identifier]group.Scalar, len(packages))
	for _, pkg := range packages {
		shares[pkg.Identifier] = pkg.SecretShare
	}
	return shares
}

// recoverSecret interpolates the shares of the key packages at zero and stops the
// test if that fails. RecoverSecret does not know MIN_PARTICIPANTS, so it accepts
// each number of shares that is not zero.
func recoverSecret(t testing.TB, dealer keygen.Dealer, packages ...frost.KeyPackage) group.Scalar {
	t.Helper()
	secret, err := dealer.RecoverSecret(secretShares(packages))
	if err != nil {
		t.Fatalf("RecoverSecret failed: %v", err)
	}
	return secret
}

// requireNotInterpolated checks that the interpolation of fewer than
// MIN_PARTICIPANTS shares does not give the group secret. Such a number of
// shares does not determine the polynomial.
func requireNotInterpolated(t testing.TB, grp group.Group, dealer keygen.Dealer, secret group.Scalar, packages ...frost.KeyPackage) {
	t.Helper()
	recovered := recoverSecret(t, dealer, packages...)
	if recovered.Equal(secret) {
		t.Errorf("%d shares give the secret", len(packages))
	}
	if keygen.VerifyReconstruction(recovered, packages[0].GroupPublicKey, grp) == nil {
		t.Errorf("The scalar from %d shares matches the group public key", len(packages))
	}
}

// commitmentAt is the right side of vss_verify in Appendix C.2: the sum of
// vss_commitment[j] * i^j.
func commitmentAt(grp group.Group, commitment []frost.VerificationShare, id frost.Identifier) group.Element {
	sum := grp.Identity()
	power := scalarFromUint64(grp, 1)
	for _, c := range commitment {
		sum = sum.Add(grp.ScalarMult(c.VerificationKey, power))
		power = power.Mul(scalarFromUint64(grp, uint64(id)))
	}
	return sum
}

// Appendix C: trusted_dealer_keygen.
func TestAppendixC_TrustedDealerKeyGeneration(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	dealer := keygen.NewDealer(suite)

	const minParticipants = 3
	const maxParticipants = 5
	secret := randomScalar(t, grp)
	packages, publicKey := dealShares(t, dealer, secret, minParticipants, maxParticipants)

	t.Run("BasicKeyGeneration", func(t *testing.T) {
		if len(packages) != maxParticipants {
			t.Errorf("GenerateShares returned %d key packages, want %d", len(packages), maxParticipants)
		}
		if !publicKey.Equal(grp.ScalarBaseMult(secret)) {
			t.Error("The group public key is not ScalarBaseMult(secret_key)")
		}
	})

	t.Run("ShareGeneration", func(t *testing.T) {
		for i, pkg := range packages {
			if pkg.Identifier != frost.Identifier(i+1) {
				t.Errorf("Key package %d has identifier %d, want %d", i, pkg.Identifier, i+1)
			}
			if !pkg.GroupPublicKey.Equal(publicKey) {
				t.Errorf("Participant %d has a different group public key", pkg.Identifier)
			}
		}
	})

	// The commitment has an element for each of the MIN_PARTICIPANTS
	// coefficients, and its first element is ScalarBaseMult(s). Participants must
	// have the same view of it.
	t.Run("VerificationShares", func(t *testing.T) {
		for _, pkg := range packages {
			if len(pkg.VerificationShares) != minParticipants {
				t.Fatalf("The commitment of participant %d has %d elements, want %d",
					pkg.Identifier, len(pkg.VerificationShares), minParticipants)
			}
			if !pkg.VerificationShares[0].VerificationKey.Equal(publicKey) {
				t.Errorf("The first commitment of participant %d is not the group public key", pkg.Identifier)
			}
			for j, c := range pkg.VerificationShares {
				if !c.VerificationKey.Equal(packages[0].VerificationShares[j].VerificationKey) {
					t.Errorf("Participant %d has a different commitment %d", pkg.Identifier, j)
				}
			}
			if !grp.ScalarBaseMult(pkg.SecretShare).Equal(commitmentAt(grp, pkg.VerificationShares, pkg.Identifier)) {
				t.Errorf("The share of participant %d does not match the commitment", pkg.Identifier)
			}
		}
	})

	t.Run("ThresholdProperty", func(t *testing.T) {
		if !recoverSecret(t, dealer, packages[:minParticipants]...).Equal(secret) {
			t.Error("MIN_PARTICIPANTS shares do not give the secret")
		}
	})

	// A polynomial of degree MIN_PARTICIPANTS-1 is not determined by
	// MIN_PARTICIPANTS-1 shares, so their interpolation does not give the group
	// secret.
	t.Run("PolynomialDegree", func(t *testing.T) {
		if packages[0].VerificationShares[minParticipants-1].VerificationKey.IsIdentity() {
			t.Error("The leading coefficient is zero")
		}
		requireNotInterpolated(t, grp, dealer, secret, packages[:minParticipants-1]...)
	})

	t.Run("FreshCoefficientsPerDeal", func(t *testing.T) {
		again, _ := dealShares(t, dealer, secret, minParticipants, maxParticipants)
		for i, pkg := range packages {
			if pkg.SecretShare.Equal(again[i].SecretShare) {
				t.Errorf("Participant %d has the same share in two deals of the same secret", pkg.Identifier)
			}
		}

		// Different shares do not show that each coefficient is new, but the
		// commitment has one element for each coefficient
		first, second := packages[0].VerificationShares, again[0].VerificationShares
		if len(first) != minParticipants || len(second) != minParticipants {
			t.Fatalf("The commitments have %d and %d elements, want %d", len(first), len(second), minParticipants)
		}
		if !first[0].VerificationKey.Equal(second[0].VerificationKey) {
			t.Error("The constant element differs in two deals of the same secret")
		}
		for j := 1; j < minParticipants; j++ {
			if first[j].VerificationKey.Equal(second[j].VerificationKey) {
				t.Errorf("Coefficient %d is the same in two deals", j)
			}
			if second[j].VerificationKey.Equal(second[j-1].VerificationKey) {
				t.Errorf("Coefficients %d and %d of one deal are the same", j-1, j)
			}
		}
	})

	t.Run("FreshSecretPerDeal", func(t *testing.T) {
		_, publicKey1 := dealShares(t, dealer, nil, minParticipants, maxParticipants)
		_, publicKey2 := dealShares(t, dealer, nil, minParticipants, maxParticipants)
		if publicKey1.Equal(publicKey2) {
			t.Error("Two deals without a given secret have the same group public key")
		}
	})
}

// Appendix C.1: secret_share_shard and secret_share_combine.
func TestAppendixC_1_ShamirSecretSharing(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	dealer := keygen.NewDealer(suite)

	// The share of participant i is f(i) and f(0) = s. For a polynomial of
	// degree 2, f(x+3) = 3*f(x+2) - 3*f(x+1) + f(x).
	t.Run("PolynomialEvaluationShares", func(t *testing.T) {
		secret := randomScalar(t, grp)
		packages, _ := dealShares(t, dealer, secret, 3, 5)

		three := scalarFromUint64(grp, 3)
		values := []group.Scalar{secret}
		for _, pkg := range packages {
			values = append(values, pkg.SecretShare)
		}
		for x := 0; x+3 < len(values); x++ {
			want := three.Mul(values[x+2]).Sub(three.Mul(values[x+1])).Add(values[x])
			if !values[x+3].Equal(want) {
				t.Errorf("The share of participant %d is not on the polynomial", x+3)
			}
		}
	})

	t.Run("IdentifierZeroIsRejected", func(t *testing.T) {
		_, _, err := dealer.GenerateShares(nil, 2, 3, []frost.Identifier{0, 1, 2})
		if !errors.Is(err, frost.ErrInvalidParticipant) {
			t.Errorf("GenerateShares returned %v, want ErrInvalidParticipant", err)
		}
	})

	// Any subset of at least MIN_PARTICIPANTS participants can recover the
	// secret. A smaller number of shares does not determine the polynomial, so
	// their interpolation does not give the group secret.
	t.Run("SecretReconstruction", func(t *testing.T) {
		const minParticipants = 2
		const maxParticipants = 4
		secret := randomScalar(t, grp)
		packages, _ := dealShares(t, dealer, secret, minParticipants, maxParticipants)

		for mask := 1; mask < 1<<maxParticipants; mask++ {
			var subset []frost.KeyPackage
			for i, pkg := range packages {
				if mask&(1<<i) != 0 {
					subset = append(subset, pkg)
				}
			}
			if len(subset) < minParticipants {
				requireNotInterpolated(t, grp, dealer, secret, subset...)
			} else if !recoverSecret(t, dealer, subset...).Equal(secret) {
				t.Errorf("Subset %04b with %d shares does not give the secret", mask, len(subset))
			}
		}
	})
}

// Appendix C.2: vss_commit, vss_verify and derive_group_info.
func TestAppendixC_2_VerifiableSecretSharing(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	dealer := keygen.NewDealer(suite)

	t.Run("VerificationCommitments", func(t *testing.T) {
		polynomial := frost.Polynomial{Coefficients: []group.Scalar{
			randomScalar(t, grp), randomScalar(t, grp), randomScalar(t, grp),
		}}
		commitment, err := keygen.NewVSS(grp).CreateCommitments(polynomial)
		if err != nil {
			t.Fatalf("CreateCommitments failed: %v", err)
		}
		if len(commitment) != len(polynomial.Coefficients) {
			t.Fatalf("The commitment has %d elements, want %d", len(commitment), len(polynomial.Coefficients))
		}
		for j, coefficient := range polynomial.Coefficients {
			if !commitment[j].VerificationKey.Equal(grp.ScalarBaseMult(coefficient)) {
				t.Errorf("Commitment %d is not ScalarBaseMult of coefficient %d", j, j)
			}
		}
	})

	t.Run("ShareValidation", func(t *testing.T) {
		packages, _ := dealShares(t, dealer, nil, 2, 3)
		other, _ := dealShares(t, dealer, nil, 2, 3)
		one := scalarFromUint64(grp, 1)

		for i, pkg := range packages {
			if err := dealer.VerifyShare(pkg.Identifier, pkg.SecretShare, pkg.VerificationShares); err != nil {
				t.Errorf("The share of participant %d was rejected: %v", pkg.Identifier, err)
			}

			next := packages[(i+1)%len(packages)]
			for name, err := range map[string]error{
				"changed share": dealer.VerifyShare(
					pkg.Identifier, pkg.SecretShare.Add(one), pkg.VerificationShares),
				"share of another participant": dealer.VerifyShare(
					pkg.Identifier, next.SecretShare, pkg.VerificationShares),
				"commitment of another deal": dealer.VerifyShare(
					pkg.Identifier, pkg.SecretShare, other[i].VerificationShares),
			} {
				if !errors.Is(err, frost.ErrInvalidKeyShare) {
					t.Errorf("Participant %d, %s: VerifyShare returned %v, want ErrInvalidKeyShare",
						pkg.Identifier, name, err)
				}
			}
		}
	})
}
