// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// TestFrostNonceTracker_RecordSigningCommitments tests recording commitments.
func TestFrostNonceTracker_RecordSigningCommitments(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-1"
	participantID := frost.Identifier(1)

	// Create signing commitments
	hidingNonce := suite.Group().NewScalar()
	bindingNonce := suite.Group().NewScalar()
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	// First recording should succeed
	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Verify commitments were recorded
	count, err := tracker.SessionCommitmentCount(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	// Should have 2 commitments (hiding + binding)
	if count != 2 {
		t.Errorf("expected 2 commitments, got %d", count)
	}
}

// TestFrostNonceTracker_DetectHidingNonceReuse tests detection of hiding nonce reuse.
func TestFrostNonceTracker_DetectHidingNonceReuse(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-reuse"
	participantID := frost.Identifier(1)

	// Create commitments with same hiding nonce
	hidingNonce := suite.Group().NewScalar()

	commitments1 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: randomNonceCommitment(t),
	}

	commitments2 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce), // REUSED!
		BindingNonceCommitment: randomNonceCommitment(t),
	}

	// First recording should succeed
	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments1)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Second recording should fail due to hiding nonce reuse
	err = tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments2)
	if err == nil {
		t.Fatal("expected error for hiding nonce reuse, got nil")
	}

	if !errors.Is(err, ErrCommitmentReused) {
		t.Errorf("expected ErrCommitmentReused, got: %v", err)
	}
}

// TestFrostNonceTracker_DetectBindingNonceReuse tests detection of binding nonce reuse.
func TestFrostNonceTracker_DetectBindingNonceReuse(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-binding-reuse"
	participantID := frost.Identifier(1)

	// Create commitments with same binding nonce
	bindingNonce := suite.Group().NewScalar()

	commitments1 := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	commitments2 := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce), // REUSED!
	}

	// First recording should succeed
	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments1)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Second recording should fail due to binding nonce reuse
	err = tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments2)
	if err == nil {
		t.Fatal("expected error for binding nonce reuse, got nil")
	}

	if !errors.Is(err, ErrCommitmentReused) {
		t.Errorf("expected ErrCommitmentReused, got: %v", err)
	}
}

// randomNonceCommitment returns the commitment of a random nonce.
func randomNonceCommitment(t *testing.T) group.Element {
	t.Helper()
	grp := ristretto255_sha512.New().Group()
	nonce, err := grp.RandomScalar()
	if err != nil {
		t.Fatalf("RandomScalar failed: %v", err)
	}
	return grp.ScalarBaseMult(nonce)
}

// requireRefused checks that err names the refused commitment, "hiding" or
// "binding", and wraps the error of the store.
func requireRefused(t *testing.T, err error, refused string, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("expected %v, got: %v", want, err)
	} else if !strings.HasPrefix(err.Error(), refused+" commitment recording failed") {
		t.Errorf("expected the %s commitment to be refused, got: %v", refused, err)
	}
}

func requireSessionCount(t *testing.T, tracker *FrostNonceTracker, sessionID string, want int) {
	t.Helper()
	count, err := tracker.SessionCommitmentCount(context.Background(), sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	if count != want {
		t.Errorf("expected %d commitments, got %d", want, count)
	}
}

// TestFrostNonceTracker_RefusedCallRecordsNothing tests that a call with one
// reused commitment does not record the other one.
func TestFrostNonceTracker_RefusedCallRecordsNothing(t *testing.T) {
	const sessionID = "test-session-refused"
	const participantID = frost.Identifier(1)
	ctx := context.Background()
	recorded := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: randomNonceCommitment(t),
	}
	fresh := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: randomNonceCommitment(t),
	}

	for _, tc := range []struct {
		name, refused   string
		hiding, binding group.Element
	}{
		{"both reused", "hiding", recorded.HidingNonceCommitment, recorded.BindingNonceCommitment},
		{"hiding reused", "hiding", recorded.HidingNonceCommitment, fresh.BindingNonceCommitment},
		{"binding reused", "binding", fresh.HidingNonceCommitment, recorded.BindingNonceCommitment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracker := NewDefaultFrostNonceTracker()
			if err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, recorded); err != nil {
				t.Fatalf("RecordSigningCommitments failed: %v", err)
			}
			err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, frost.SigningCommitments{
				HidingNonceCommitment:  tc.hiding,
				BindingNonceCommitment: tc.binding,
			})
			requireRefused(t, err, tc.refused, ErrCommitmentReused)
			requireSessionCount(t, tracker, sessionID, 2)

			if err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, fresh); err != nil {
				t.Errorf("fresh commitments were refused: %v", err)
			}
			requireSessionCount(t, tracker, sessionID, 4)
		})
	}
}

// TestFrostNonceTracker_ConcurrentRecording tests that one of several
// concurrent calls with a common commitment succeeds, and that the other calls
// record nothing.
func TestFrostNonceTracker_ConcurrentRecording(t *testing.T) {
	const participantID = frost.Identifier(1)
	const callers = 8
	ctx := context.Background()

	same := make([]frost.SigningCommitments, callers)
	sameHiding := make([]frost.SigningCommitments, callers)
	sameBinding := make([]frost.SigningCommitments, callers)
	hiding, binding := randomNonceCommitment(t), randomNonceCommitment(t)
	for i := range callers {
		same[i] = frost.SigningCommitments{HidingNonceCommitment: hiding, BindingNonceCommitment: binding}
		sameHiding[i] = frost.SigningCommitments{
			HidingNonceCommitment: hiding, BindingNonceCommitment: randomNonceCommitment(t),
		}
		sameBinding[i] = frost.SigningCommitments{
			HidingNonceCommitment: randomNonceCommitment(t), BindingNonceCommitment: binding,
		}
	}

	config := DefaultProductionConfig()
	for trackersName, trackers := range map[string][]*FrostNonceTracker{
		"one tracker":                       {NewDefaultFrostNonceTracker()},
		"two trackers of one configuration": {config.GetOrCreateNonceTracker(), config.GetOrCreateNonceTracker()},
		// The struct has the methods of the interface only, so no pair write
		"one tracker of another store": {NewFrostNonceTracker(struct{ CommitmentTracker }{NewInMemoryCommitmentTracker()})},
	} {
		for _, tc := range []struct {
			name, refused string
			commitments   []frost.SigningCommitments
		}{
			{"same commitments", "hiding", same},
			{"same hiding commitment", "hiding", sameHiding},
			{"same binding commitment", "binding", sameBinding},
		} {
			// Two separate writes show only in some of the rounds of this case
			rounds := 50
			if len(trackers) > 1 && tc.refused == "binding" {
				rounds = 400
			}
			t.Run(trackersName+"/"+tc.name, func(t *testing.T) {
				for round := range rounds {
					sessionID := fmt.Sprintf("%s-%d", tc.name, round)
					errs := make([]error, callers)
					start := make(chan struct{})
					var wg sync.WaitGroup
					for i := range callers {
						wg.Go(func() {
							<-start
							errs[i] = trackers[i%len(trackers)].RecordSigningCommitments(ctx, sessionID, participantID, tc.commitments[i])
						})
					}
					close(start)
					wg.Wait()

					successes := 0
					for _, err := range errs {
						if err == nil {
							successes++
						} else {
							requireRefused(t, err, tc.refused, ErrCommitmentReused)
						}
					}
					if successes != 1 {
						t.Errorf("expected 1 successful call, got %d", successes)
					}
					requireSessionCount(t, trackers[0], sessionID, 2)
				}
			})
		}
	}
}

// failingStore is a store with a RecordCommitment of its own, which returns err
// at the write with the number failAt. It embeds the in-memory store.
type failingStore struct {
	*InMemoryCommitmentTracker
	failAt, writes int
	err            error
}

func (s *failingStore) RecordCommitment(ctx context.Context, commitment CommitmentIdentifier) error {
	s.writes++
	if s.writes == s.failAt {
		return s.err
	}
	return s.InMemoryCommitmentTracker.RecordCommitment(ctx, commitment)
}

// TestFrostNonceTracker_OtherStore tests the two separate writes to a store
// without a pair write.
func TestFrostNonceTracker_OtherStore(t *testing.T) {
	const sessionID = "test-session-other-store"
	const participantID = frost.Identifier(1)
	errStore := errors.New("store failed")
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: randomNonceCommitment(t),
	}

	for _, tc := range []struct {
		name          string
		failAt        int
		refused       string
		writes, count int
	}{
		{"no write fails", 0, "", 2, 2},
		{"first write fails", 1, "hiding", 1, 0},
		{"second write fails", 2, "binding", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &failingStore{
				InMemoryCommitmentTracker: NewInMemoryCommitmentTracker(), failAt: tc.failAt, err: errStore,
			}
			tracker := NewFrostNonceTracker(store)

			err := tracker.RecordSigningCommitments(context.Background(), sessionID, participantID, commitments)
			if tc.refused != "" {
				requireRefused(t, err, tc.refused, errStore)
			} else if err != nil {
				t.Errorf("RecordSigningCommitments failed: %v", err)
			}
			if store.writes != tc.writes {
				t.Errorf("expected %d writes to the store, got %d", tc.writes, store.writes)
			}
			requireSessionCount(t, tracker, sessionID, tc.count)

			// A commitment that stays recorded is refused in the next call
			if tc.count > 0 {
				err = tracker.RecordSigningCommitments(context.Background(), sessionID, participantID, commitments)
				requireRefused(t, err, "hiding", ErrCommitmentReused)
			}
		})
	}
}

// TestFrostNonceTracker_CheckSigningCommitments tests checking commitments.
func TestFrostNonceTracker_CheckSigningCommitments(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-check"
	participantID := frost.Identifier(1)

	// Create signing commitments
	hidingNonce := suite.Group().NewScalar()
	bindingNonce := suite.Group().NewScalar()
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	// Check should succeed before recording
	err := tracker.CheckSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("CheckSigningCommitments failed before recording: %v", err)
	}

	// Record commitments
	err = tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Check should fail after recording (reuse detected)
	err = tracker.CheckSigningCommitments(ctx, sessionID, participantID, commitments)
	if err == nil {
		t.Fatal("expected error for commitment reuse in Check, got nil")
	}

	if !errors.Is(err, ErrCommitmentReused) {
		t.Errorf("expected ErrCommitmentReused, got: %v", err)
	}
}

// TestFrostNonceTracker_MultipleParticipants tests tracking multiple participants.
func TestFrostNonceTracker_MultipleParticipants(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-multi"

	// Create commitments for 3 participants
	for i := 1; i <= 3; i++ {
		participantID := frost.Identifier(i)
		hidingNonce := suite.Group().NewScalar()
		bindingNonce := suite.Group().NewScalar()
		commitments := frost.SigningCommitments{
			HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
			BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
		}

		err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
		if err != nil {
			t.Fatalf("RecordSigningCommitments failed for participant %d: %v", i, err)
		}
	}

	// Should have 6 commitments (3 participants × 2 commitments each)
	count, err := tracker.SessionCommitmentCount(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	if count != 6 {
		t.Errorf("expected 6 commitments, got %d", count)
	}
}

// TestFrostNonceTracker_ClearSession tests session clearing.
func TestFrostNonceTracker_ClearSession(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-clear"
	participantID := frost.Identifier(1)

	// Create and record commitments
	hidingNonce := suite.Group().NewScalar()
	bindingNonce := suite.Group().NewScalar()
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Verify commitments exist
	count, err := tracker.SessionCommitmentCount(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 commitments before clear, got %d", count)
	}

	// Clear session
	err = tracker.ClearSession(ctx, sessionID)
	if err != nil {
		t.Fatalf("ClearSession failed: %v", err)
	}

	// Verify commitments were cleared
	count, err = tracker.SessionCommitmentCount(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed after clear: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 commitments after clear, got %d", count)
	}

	// Should be able to record same commitments again after clearing
	err = tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed after clear: %v", err)
	}
}

// TestFrostNonceTracker_MultipleSessions tests tracking multiple sessions.
func TestFrostNonceTracker_MultipleSessions(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	participantID := frost.Identifier(1)

	// Create commitments for 3 sessions
	for i := 1; i <= 3; i++ {
		sessionID := "test-session-" + string(rune('0'+i))
		hidingNonce := suite.Group().NewScalar()
		bindingNonce := suite.Group().NewScalar()
		commitments := frost.SigningCommitments{
			HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
			BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
		}

		err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
		if err != nil {
			t.Fatalf("RecordSigningCommitments failed for session %d: %v", i, err)
		}
	}

	// Total should be 6 commitments (3 sessions × 2 commitments each)
	total, err := tracker.TotalCommitmentCount(ctx)
	if err != nil {
		t.Fatalf("TotalCommitmentCount failed: %v", err)
	}
	if total != 6 {
		t.Errorf("expected 6 total commitments, got %d", total)
	}
}

// TestFrostNonceTracker_ClearExpired tests clearing expired commitments.
func TestFrostNonceTracker_ClearExpired(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-expire"
	participantID := frost.Identifier(1)

	// Create and record commitments
	hidingNonce := suite.Group().NewScalar()
	bindingNonce := suite.Group().NewScalar()
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Clear expired with 0 TTL (everything should be expired)
	removed, err := tracker.ClearExpired(ctx, 0)
	if err != nil {
		t.Fatalf("ClearExpired failed: %v", err)
	}
	if removed != 2 {
		t.Errorf("expected 2 commitments removed, got %d", removed)
	}

	// Verify commitments were cleared
	count, err := tracker.SessionCommitmentCount(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 commitments after expiration, got %d", count)
	}
}

// TestFrostNonceTracker_AtomicCommitmentRecording tests atomic recording of both commitments.
func TestFrostNonceTracker_AtomicCommitmentRecording(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session-atomic"
	participantID := frost.Identifier(1)

	// Create first set of commitments
	bindingNonce1 := suite.Group().NewScalar()
	commitments1 := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce1),
	}

	// Record first set
	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments1)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Create second set with same binding nonce (will fail)
	commitments2 := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce1), // REUSED!
	}

	// This should fail and NOT leave the hiding commitment in the tracker
	err = tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments2)
	if err == nil {
		t.Fatal("expected error for binding nonce reuse, got nil")
	}

	// Verify we still only have the first set of commitments (2 total)
	count, err := tracker.SessionCommitmentCount(ctx, sessionID)
	if err != nil {
		t.Fatalf("SessionCommitmentCount failed: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 commitments (atomic rollback), got %d", count)
	}
}

// TestFrostNonceTracker_ClearParticipant tests clearing participant commitments.
func TestFrostNonceTracker_ClearParticipant(t *testing.T) {
	suite := ristretto255_sha512.New()
	tracker := NewDefaultFrostNonceTracker()
	ctx := context.Background()

	sessionID := "test-session"
	participantID := frost.Identifier(1)

	// Record some commitments first
	hidingNonce := suite.Group().NewScalar()
	bindingNonce := suite.Group().NewScalar()
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Clear participant (currently a no-op)
	err = tracker.ClearParticipant(ctx, sessionID, participantID)
	if err != nil {
		t.Errorf("ClearParticipant failed: %v", err)
	}
}
