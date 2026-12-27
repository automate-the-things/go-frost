package rfc

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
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
