package rfc

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// scalarFromUint64 creates a Scalar from a uint64 value.
func scalarFromUint64(grp group.Group, value uint64) group.Scalar {
	bytes := make([]byte, grp.ScalarLength())
	if grp.ByteOrder() == group.BigEndian {
		binary.BigEndian.PutUint64(bytes[len(bytes)-8:], value)
	} else {
		binary.LittleEndian.PutUint64(bytes, value)
	}
	scalar, err := grp.DeserializeScalar(bytes)
	if err != nil {
		panic(err)
	}
	return scalar
}

// participantIDsSequential creates a sequential list of participant IDs from 1 to count.
func participantIDsSequential(count int) []frost.Identifier {
	ids := make([]frost.Identifier, count)
	for i := 0; i < count; i++ {
		ids[i] = frost.Identifier(i + 1)
	}
	return ids
}

// randomScalar returns grp.RandomScalar and stops the test if sampling fails.
func randomScalar(t testing.TB, grp group.Group) group.Scalar {
	t.Helper()
	scalar, err := grp.RandomScalar()
	if err != nil {
		t.Fatalf("RandomScalar failed: %v", err)
	}
	return scalar
}

// randomElement returns the generator multiplied by a random scalar.
func randomElement(t testing.TB, grp group.Group) group.Element {
	t.Helper()
	return grp.ScalarBaseMult(randomScalar(t, grp))
}

// replaceRandomness makes crypto/rand.Reader return the given byte strings one
// after the other. The end of the test restores the reader and checks that all
// bytes were read. The reader is global: a test that calls this function must
// not run in parallel with another one.
func replaceRandomness(t testing.TB, randomness ...[]byte) {
	t.Helper()
	source := bytes.NewReader(slices.Concat(randomness...))
	original := rand.Reader
	rand.Reader = source
	t.Cleanup(func() {
		rand.Reader = original
		if source.Len() != 0 {
			t.Errorf("%d of %d random bytes were not read", source.Len(), source.Size())
		}
	})
}

// randomCommitments returns one pair of random nonce commitments for each
// identifier, in the order of ids.
func randomCommitments(t testing.TB, grp group.Group, ids ...frost.Identifier) frost.CommitmentList {
	t.Helper()
	commitments := make(frost.CommitmentList, len(ids))
	for i, id := range ids {
		commitments[i] = frost.SigningCommitments{
			Identifier:             id,
			HidingNonceCommitment:  randomElement(t, grp),
			BindingNonceCommitment: randomElement(t, grp),
		}
	}
	return commitments
}

// serializeElement returns SerializeElement(element) and stops the test if it fails.
func serializeElement(t testing.TB, grp group.Group, element group.Element) []byte {
	t.Helper()
	data, err := grp.SerializeElement(element)
	if err != nil {
		t.Fatalf("SerializeElement failed: %v", err)
	}
	return data
}

// encodeCommitments is encode_group_commitment_list of RFC 9591 Section 4.3,
// written with the group's own serialization functions.
func encodeCommitments(t testing.TB, grp group.Group, commitments frost.CommitmentList) []byte {
	t.Helper()
	var encoded []byte
	for _, c := range commitments {
		encoded = slices.Concat(encoded,
			grp.SerializeScalar(scalarFromUint64(grp, uint64(c.Identifier))),
			serializeElement(t, grp, c.HidingNonceCommitment),
			serializeElement(t, grp, c.BindingNonceCommitment))
	}
	return encoded
}

// signingGroup is a trusted dealer key with a participant for each share.
type signingGroup struct {
	suite        ciphersuite.Ciphersuite
	keyPackages  map[frost.Identifier]frost.KeyPackage
	participants map[frost.Identifier]signing.Participant
	aggregator   signing.Aggregator
	publicKey    group.Element
}

// newSigningGroup deals a random key to the identifiers 1 to maxSigners.
func newSigningGroup(t testing.TB, suite ciphersuite.Ciphersuite, minSigners, maxSigners uint32) *signingGroup {
	t.Helper()
	keyPackages, publicKey, err := keygen.NewDealer(suite).GenerateShares(
		nil, minSigners, maxSigners, participantIDsSequential(int(maxSigners)))
	if err != nil {
		t.Fatalf("GenerateShares failed: %v", err)
	}
	g := &signingGroup{
		suite:        suite,
		keyPackages:  make(map[frost.Identifier]frost.KeyPackage),
		participants: make(map[frost.Identifier]signing.Participant),
		aggregator:   signing.NewAggregator(suite, minSigners),
		publicKey:    publicKey,
	}
	for _, pkg := range keyPackages {
		g.keyPackages[pkg.Identifier] = pkg
		g.participants[pkg.Identifier] = signing.NewParticipant(pkg, suite)
	}
	return g
}

// roundOne runs RoundOne for each identifier. The commitments are in the order of ids.
func (g *signingGroup) roundOne(t testing.TB, ids ...frost.Identifier) (map[frost.Identifier]frost.SigningNonces, frost.CommitmentList) {
	t.Helper()
	nonces := make(map[frost.Identifier]frost.SigningNonces, len(ids))
	commitments := make(frost.CommitmentList, len(ids))
	for i, id := range ids {
		var err error
		nonces[id], commitments[i], err = g.participants[id].RoundOne()
		if err != nil {
			t.Fatalf("RoundOne failed for participant %d: %v", id, err)
		}
	}
	return nonces, commitments
}

// errOwnCommitments reports a commitment list without the commitments of the signer.
var errOwnCommitments = errors.New("the commitment list does not have the commitments of this signer")

// checkOwnCommitments is the check of Section 5.2 that RoundTwo leaves to its
// caller: the list has the identifier of the signer and both commitments from the
// first round. It does the same as checkOwnEntry in docs/two-round-signing/user.md.
func checkOwnCommitments(own frost.SigningCommitments, commitments frost.CommitmentList) error {
	for _, c := range commitments {
		if c.Identifier != own.Identifier {
			continue
		}
		if c.HidingNonceCommitment == nil || c.BindingNonceCommitment == nil ||
			!c.HidingNonceCommitment.Equal(own.HidingNonceCommitment) ||
			!c.BindingNonceCommitment.Equal(own.BindingNonceCommitment) {
			return errOwnCommitments
		}
		return nil
	}
	return errOwnCommitments
}

// signShare is the second round of one signer. It checks the received list
// before it calls RoundTwo.
func signShare(participant signing.Participant, nonces frost.SigningNonces, msg []byte, commitments frost.CommitmentList) (frost.SignatureShare, error) {
	if err := checkOwnCommitments(nonces.Commitments, commitments); err != nil {
		return frost.SignatureShare{}, err
	}
	return participant.RoundTwo(nonces, msg, commitments)
}

// roundTwo runs signShare for each participant in the commitment list.
func (g *signingGroup) roundTwo(t testing.TB, nonces map[frost.Identifier]frost.SigningNonces, msg []byte, commitments frost.CommitmentList) []frost.SignatureShare {
	t.Helper()
	shares := make([]frost.SignatureShare, len(commitments))
	for i, c := range commitments {
		var err error
		shares[i], err = signShare(g.participants[c.Identifier], nonces[c.Identifier], msg, commitments)
		if err != nil {
			t.Fatalf("RoundTwo failed for participant %d: %v", c.Identifier, err)
		}
	}
	return shares
}

// aggregate returns the signature of the shares and stops the test if Aggregate fails.
func (g *signingGroup) aggregate(t testing.TB, msg []byte, commitments frost.CommitmentList, shares []frost.SignatureShare) frost.Signature {
	t.Helper()
	signature, err := g.aggregator.Aggregate(g.publicKey, commitments, msg, shares)
	if err != nil {
		t.Fatalf("Aggregate failed: %v", err)
	}
	return signature
}

// sign runs both rounds and the aggregation with the given participants.
func (g *signingGroup) sign(t testing.TB, msg []byte, ids ...frost.Identifier) frost.Signature {
	t.Helper()
	nonces, commitments := g.roundOne(t, ids...)
	return g.aggregate(t, msg, commitments, g.roundTwo(t, nonces, msg, commitments))
}

// requireVerifies stops the test if the signature does not verify under the group public key.
func (g *signingGroup) requireVerifies(t testing.TB, msg []byte, signature frost.Signature) {
	t.Helper()
	if err := g.aggregator.Verify(msg, signature, g.publicKey); err != nil {
		t.Fatalf("Signature verification failed: %v", err)
	}
}

// requireRejected stops the test if the signature verifies under the group public key.
func (g *signingGroup) requireRejected(t testing.TB, msg []byte, signature frost.Signature) {
	t.Helper()
	if err := g.aggregator.Verify(msg, signature, g.publicKey); !errors.Is(err, frost.ErrInvalidSignature) {
		t.Fatalf("Verify returned %v, want ErrInvalidSignature", err)
	}
}

// requireNoValidSignature checks that the shares do not give a valid signature:
// Aggregate returns inputErr, or a signature that does not verify.
func (g *signingGroup) requireNoValidSignature(t testing.TB, msg []byte, commitments frost.CommitmentList, shares []frost.SignatureShare, inputErr error) {
	t.Helper()
	signature, err := g.aggregator.Aggregate(g.publicKey, commitments, msg, shares)
	if err == nil {
		g.requireRejected(t, msg, signature)
	} else if !errors.Is(err, inputErr) {
		t.Fatalf("Aggregate returned %v, want %v or a signature that does not verify", err, inputErr)
	}
}
