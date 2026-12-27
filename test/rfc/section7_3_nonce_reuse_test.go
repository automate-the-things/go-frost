package rfc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// Section 7.3: the Coordinator MAY further hedge against nonce reuse attacks by
// tracking participant nonce commitments used for a given group key. The RFC
// does not define sessions, clearing or expiry; the tests of those check the
// tracker's own behavior.

// trackerCommitments returns the round one commitments of participants 1 and 2.
func trackerCommitments(t *testing.T) frost.CommitmentList {
	t.Helper()
	_, commitments := newSigningGroup(t, ristretto255_sha512.New(), 2, 2).roundOne(t, 1, 2)
	return commitments
}

func requireRecorded(t *testing.T, tracker *security.FrostNonceTracker, sessionID string, id frost.Identifier, commitments frost.SigningCommitments) {
	t.Helper()
	if err := tracker.RecordSigningCommitments(context.Background(), sessionID, id, commitments); err != nil {
		t.Fatalf("Recording for participant %d in %s failed: %v", id, sessionID, err)
	}
}

// requireReuse checks that both Check and Record report the commitments as reused.
func requireReuse(t *testing.T, tracker *security.FrostNonceTracker, sessionID string, id frost.Identifier, commitments frost.SigningCommitments) {
	t.Helper()
	ctx := context.Background()
	if err := tracker.CheckSigningCommitments(ctx, sessionID, id, commitments); !errors.Is(err, security.ErrCommitmentReused) {
		t.Errorf("CheckSigningCommitments returned %v, want ErrCommitmentReused", err)
	}
	if err := tracker.RecordSigningCommitments(ctx, sessionID, id, commitments); !errors.Is(err, security.ErrCommitmentReused) {
		t.Errorf("RecordSigningCommitments returned %v, want ErrCommitmentReused", err)
	}
}

func requireSessionCount(t *testing.T, tracker *security.FrostNonceTracker, sessionID string, want int) {
	t.Helper()
	count, err := tracker.SessionCommitmentCount(context.Background(), sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	if count != want {
		t.Errorf("Session %s has %d commitments, want %d", sessionID, count, want)
	}
}

func TestSection7_3_NonceCommitmentTracking(t *testing.T) {
	tracker := security.NewDefaultFrostNonceTracker()
	commitments := trackerCommitments(t)

	// The hiding and the binding commitment count separately
	requireRecorded(t, tracker, "session-1", 1, commitments[0])
	requireSessionCount(t, tracker, "session-1", 2)
	requireRecorded(t, tracker, "session-2", 2, commitments[1])
	requireSessionCount(t, tracker, "session-1", 2)

	total, err := tracker.TotalCommitmentCount(context.Background())
	if err != nil {
		t.Fatalf("TotalCommitmentCount failed: %v", err)
	}
	if total != 4 {
		t.Errorf("Expected total of 4 commitments, got %d", total)
	}
}

func TestSection7_3_NonceReuseDetection(t *testing.T) {
	// Two calls of RoundOne by participant 1
	_, commitments := newSigningGroup(t, ristretto255_sha512.New(), 2, 2).roundOne(t, 1, 1)
	recorded, fresh := commitments[0], commitments[1]

	// Reuse of one of the two nonces is enough
	for _, tc := range []struct {
		name            string
		hiding, binding group.Element
	}{
		{"BothReused", recorded.HidingNonceCommitment, recorded.BindingNonceCommitment},
		{"HidingReused", recorded.HidingNonceCommitment, fresh.BindingNonceCommitment},
		{"BindingReused", fresh.HidingNonceCommitment, recorded.BindingNonceCommitment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracker := security.NewDefaultFrostNonceTracker()
			requireRecorded(t, tracker, "session", 1, recorded)
			requireReuse(t, tracker, "session", 1, frost.SigningCommitments{
				Identifier:             1,
				HidingNonceCommitment:  tc.hiding,
				BindingNonceCommitment: tc.binding,
			})
			// A refused call records neither commitment
			requireSessionCount(t, tracker, "session", 2)
			requireRecorded(t, tracker, "session", 1, fresh)
			requireSessionCount(t, tracker, "session", 4)
		})
	}
}

// TestSection7_3_SessionIsolation checks that the tracker compares commitments
// within one session only.
func TestSection7_3_SessionIsolation(t *testing.T) {
	tracker := security.NewDefaultFrostNonceTracker()
	commitments := trackerCommitments(t)
	requireRecorded(t, tracker, "session-1", 1, commitments[0])
	requireRecorded(t, tracker, "session-2", 1, commitments[0])
	requireReuse(t, tracker, "session-1", 1, commitments[0])
	requireReuse(t, tracker, "session-2", 1, commitments[0])
}

// TestSection7_3_ParticipantIsolation checks that the records of one
// participant do not affect another one in the same session.
func TestSection7_3_ParticipantIsolation(t *testing.T) {
	tracker := security.NewDefaultFrostNonceTracker()
	// Both participants have the same two values, so only the participant differs
	first := trackerCommitments(t)[0]
	second := first
	second.Identifier = 2
	requireRecorded(t, tracker, "session", 1, first)
	requireRecorded(t, tracker, "session", 2, second)
	requireSessionCount(t, tracker, "session", 4)
	requireReuse(t, tracker, "session", 1, first)
	requireReuse(t, tracker, "session", 2, second)
	requireSessionCount(t, tracker, "session", 4)
}

func TestSection7_3_SessionClearing(t *testing.T) {
	tracker := security.NewDefaultFrostNonceTracker()
	commitments := trackerCommitments(t)
	requireRecorded(t, tracker, "session", 1, commitments[0])
	requireRecorded(t, tracker, "other-session", 2, commitments[1])
	requireSessionCount(t, tracker, "session", 2)

	if err := tracker.ClearSession(context.Background(), "session"); err != nil {
		t.Fatalf("ClearSession failed: %v", err)
	}
	requireSessionCount(t, tracker, "session", 0)
	requireSessionCount(t, tracker, "other-session", 2)

	// A cleared session has no record of its commitments
	requireRecorded(t, tracker, "session", 1, commitments[0])
}

func TestSection7_3_ExpiredCommitmentClearing(t *testing.T) {
	tracker := security.NewDefaultFrostNonceTracker()
	requireRecorded(t, tracker, "session", 1, trackerCommitments(t)[0])

	for _, step := range []struct {
		ttl                time.Duration
		removed, remaining int
	}{
		{ttl: 24 * time.Hour, removed: 0, remaining: 2},
		{ttl: 0, removed: 2, remaining: 0},
	} {
		removed, err := tracker.ClearExpired(context.Background(), step.ttl)
		if err != nil {
			t.Fatalf("ClearExpired(%v) failed: %v", step.ttl, err)
		}
		if removed != step.removed {
			t.Errorf("ClearExpired(%v) removed %d commitments, want %d", step.ttl, removed, step.removed)
		}
		requireSessionCount(t, tracker, "session", step.remaining)
	}
}

func TestSection7_3_CheckBeforeRecord(t *testing.T) {
	tracker := security.NewDefaultFrostNonceTracker()
	commitments := trackerCommitments(t)[0]

	if err := tracker.CheckSigningCommitments(context.Background(), "session", 1, commitments); err != nil {
		t.Errorf("Check for unused commitments failed: %v", err)
	}
	// Check does not record
	requireSessionCount(t, tracker, "session", 0)
	requireRecorded(t, tracker, "session", 1, commitments)
	requireReuse(t, tracker, "session", 1, commitments)
}
