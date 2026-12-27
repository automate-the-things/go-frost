// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package security

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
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
	bindingNonce1 := suite.Group().NewScalar()
	bindingNonce2 := suite.Group().NewScalar()

	commitments1 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce1),
	}

	commitments2 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce), // REUSED!
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce2),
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
	hidingNonce1 := suite.Group().NewScalar()
	hidingNonce2 := suite.Group().NewScalar()
	bindingNonce := suite.Group().NewScalar()

	commitments1 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce1),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce),
	}

	commitments2 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce2),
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
	hidingNonce1 := suite.Group().NewScalar()
	bindingNonce1 := suite.Group().NewScalar()
	commitments1 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce1),
		BindingNonceCommitment: suite.Group().ScalarBaseMult(bindingNonce1),
	}

	// Record first set
	err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments1)
	if err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	// Create second set with same binding nonce (will fail)
	hidingNonce2 := suite.Group().NewScalar()
	commitments2 := frost.SigningCommitments{
		HidingNonceCommitment:  suite.Group().ScalarBaseMult(hidingNonce2),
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

// recordingCommitmentTracker keeps the identifiers it receives and fails the
// call with the number failAt, counted from one.
type recordingCommitmentTracker struct {
	CommitmentTracker
	recorded []CommitmentIdentifier
	checked  []CommitmentIdentifier
	failAt   int
	err      error
}

func (r *recordingCommitmentTracker) RecordCommitment(_ context.Context, c CommitmentIdentifier) error {
	r.recorded = append(r.recorded, c)
	if len(r.recorded) == r.failAt {
		return r.err
	}
	return nil
}

func (r *recordingCommitmentTracker) CheckCommitment(_ context.Context, c CommitmentIdentifier) error {
	r.checked = append(r.checked, c)
	if len(r.checked) == r.failAt {
		return r.err
	}
	return nil
}

// fixedCommitments returns commitments with fixed encodings.
func fixedCommitments() frost.SigningCommitments {
	return frost.SigningCommitments{
		HidingNonceCommitment:  fixedElement{encoding: []byte{0xa1, 0xa2}},
		BindingNonceCommitment: fixedElement{encoding: []byte{0xb1, 0xb2}},
	}
}

// takeTimestamps checks that every timestamp lies between before and now,
// clears it for a comparison with literal values, and returns them.
func takeTimestamps(t *testing.T, before time.Time, ids []CommitmentIdentifier) []time.Time {
	t.Helper()
	now := time.Now()
	timestamps := make([]time.Time, len(ids))
	for i := range ids {
		timestamps[i] = ids[i].Timestamp
		if timestamps[i].Before(before) || timestamps[i].After(now) {
			t.Errorf("timestamp %d = %v, want between %v and %v", i, timestamps[i], before, now)
		}
		ids[i].Timestamp = time.Time{}
	}
	return timestamps
}

// TestFrostNonceTracker_RecordedIdentifiers pins the recorded identifiers.
func TestFrostNonceTracker_RecordedIdentifiers(t *testing.T) {
	fake := &recordingCommitmentTracker{}
	before := time.Now()
	if err := NewFrostNonceTracker(fake).RecordSigningCommitments(context.Background(), "s-1", 7, fixedCommitments()); err != nil {
		t.Fatalf("RecordSigningCommitments failed: %v", err)
	}

	timestamps := takeTimestamps(t, before, fake.recorded)
	want := []CommitmentIdentifier{
		{
			SessionID:      "s-1",
			ParticipantID:  "7-hiding",
			CommitmentData: []byte{0xa1, 0xa2},
			Metadata: map[string]string{
				"type":          "hiding",
				"participant":   "7",
				"session":       "s-1",
				"commitment_id": "s-1-7-hiding",
			},
		},
		{
			SessionID:      "s-1",
			ParticipantID:  "7-binding",
			CommitmentData: []byte{0xb1, 0xb2},
			Metadata: map[string]string{
				"type":          "binding",
				"participant":   "7",
				"session":       "s-1",
				"commitment_id": "s-1-7-binding",
			},
		},
	}
	if !reflect.DeepEqual(fake.recorded, want) {
		t.Fatalf("recorded = %+v, want %+v", fake.recorded, want)
	}
	if !timestamps[0].Equal(timestamps[1]) {
		t.Errorf("timestamps = %v, want the same value twice", timestamps)
	}
	if len(fake.checked) != 0 {
		t.Errorf("checked = %+v, want none", fake.checked)
	}
}

// TestFrostNonceTracker_CheckedIdentifiers pins the checked identifiers, which
// carry no metadata.
func TestFrostNonceTracker_CheckedIdentifiers(t *testing.T) {
	fake := &recordingCommitmentTracker{}
	before := time.Now()
	if err := NewFrostNonceTracker(fake).CheckSigningCommitments(context.Background(), "s-1", 7, fixedCommitments()); err != nil {
		t.Fatalf("CheckSigningCommitments failed: %v", err)
	}

	takeTimestamps(t, before, fake.checked)
	want := []CommitmentIdentifier{
		{SessionID: "s-1", ParticipantID: "7-hiding", CommitmentData: []byte{0xa1, 0xa2}},
		{SessionID: "s-1", ParticipantID: "7-binding", CommitmentData: []byte{0xb1, 0xb2}},
	}
	if !reflect.DeepEqual(fake.checked, want) {
		t.Errorf("checked = %+v, want %+v", fake.checked, want)
	}
	if len(fake.recorded) != 0 {
		t.Errorf("recorded = %+v, want none", fake.recorded)
	}
}

// TestFrostNonceTracker_ErrorTexts pins the error texts and that a failed
// first call stops before the second.
func TestFrostNonceTracker_ErrorTexts(t *testing.T) {
	errTracker := errors.New("tracker unavailable")
	tests := []struct {
		name   string
		failAt int
		check  bool
		want   string
	}{
		{"record hiding", 1, false, "hiding commitment recording failed for participant 7 in session s-1: tracker unavailable"},
		{"record binding", 2, false, "binding commitment recording failed for participant 7 in session s-1: tracker unavailable"},
		{"check hiding", 1, true, "hiding commitment check failed for participant 7 in session s-1: tracker unavailable"},
		{"check binding", 2, true, "binding commitment check failed for participant 7 in session s-1: tracker unavailable"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &recordingCommitmentTracker{failAt: tc.failAt, err: errTracker}
			call := NewFrostNonceTracker(fake).RecordSigningCommitments
			if tc.check {
				call = NewFrostNonceTracker(fake).CheckSigningCommitments
			}

			err := call(context.Background(), "s-1", 7, fixedCommitments())
			if !errors.Is(err, errTracker) {
				t.Fatalf("error = %v, want it to wrap %v", err, errTracker)
			}
			if err.Error() != tc.want {
				t.Errorf("error = %q, want %q", err, tc.want)
			}
			if calls := len(fake.recorded) + len(fake.checked); calls != tc.failAt {
				t.Errorf("tracker calls = %d, want %d", calls, tc.failAt)
			}
		})
	}
}
