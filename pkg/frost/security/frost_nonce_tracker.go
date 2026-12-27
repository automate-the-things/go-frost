// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package security

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
)

// FrostNonceTracker wraps CommitmentTracker to provide FROST-specific nonce tracking.
// It tracks both hiding and binding nonce commitments per participant per session
// to prevent the catastrophic nonce reuse vulnerability.
//
// Security considerations:
//   - Each signing session gets a unique session ID
//   - Each participant's hiding and binding commitments are tracked separately
//   - Nonce reuse detection is CRITICAL - reuse leads to complete key recovery
//   - Sessions should be cleared after successful completion to free memory
type FrostNonceTracker struct {
	tracker CommitmentTracker

	// recordSlot makes the checks and records of RecordSigningCommitments one
	// step for the calls through this wrapper, if the store has no pair write.
	// The call that has its value in the channel has the slot. The first use
	// creates the channel, so a tracker without a constructor call has one too.
	recordSlot     chan struct{}
	recordSlotInit sync.Once
}

// commitmentPairRecorder is a store that records two commitments in one step.
type commitmentPairRecorder interface {
	recordCommitmentPair(first, second CommitmentIdentifier) (firstErr, secondErr error)
	recordsPairsOf(tracker CommitmentTracker) bool
}

// NewFrostNonceTracker creates a new FROST nonce tracker.
func NewFrostNonceTracker(tracker CommitmentTracker) *FrostNonceTracker {
	return &FrostNonceTracker{
		tracker: tracker,
	}
}

// NewDefaultFrostNonceTracker creates a FROST nonce tracker with in-memory storage.
// Suitable for development, testing, and short-lived processes.
// Production systems should use persistent storage.
func NewDefaultFrostNonceTracker() *FrostNonceTracker {
	return NewFrostNonceTracker(NewInMemoryCommitmentTracker())
}

// RecordSigningCommitments records both hiding and binding commitments for a participant.
// This is called when a participant generates commitments (Round 1).
// The in-memory store checks and records both commitments in one step, or records
// neither. Another store gets a separate write for each one, so the hiding
// commitment stays recorded when the write of the binding commitment fails. Calls
// with such a store run one after the other. A call whose context ends before its
// turn returns an error that wraps ctx.Err() and does not use the store.
// Returns error if any commitment was already recorded (nonce reuse detected).
func (t *FrostNonceTracker) RecordSigningCommitments(
	ctx context.Context,
	sessionID string,
	participantID frost.Identifier,
	commitments frost.SigningCommitments,
) error {
	now := time.Now()

	hidingCommitment := CommitmentIdentifier{
		SessionID:      sessionID,
		ParticipantID:  fmt.Sprintf("%d-hiding", participantID),
		CommitmentData: commitments.HidingNonceCommitment.Bytes(),
		Timestamp:      now,
		Metadata: map[string]string{
			"type":          "hiding",
			"participant":   fmt.Sprintf("%d", participantID),
			"session":       sessionID,
			"commitment_id": fmt.Sprintf("%s-%d-hiding", sessionID, participantID),
		},
	}

	bindingCommitment := CommitmentIdentifier{
		SessionID:      sessionID,
		ParticipantID:  fmt.Sprintf("%d-binding", participantID),
		CommitmentData: commitments.BindingNonceCommitment.Bytes(),
		Timestamp:      now,
		Metadata: map[string]string{
			"type":          "binding",
			"participant":   fmt.Sprintf("%d", participantID),
			"session":       sessionID,
			"commitment_id": fmt.Sprintf("%s-%d-binding", sessionID, participantID),
		},
	}

	hidingError := func(err error) error {
		return signingCommitmentError("hiding commitment recording", sessionID, participantID, err)
	}
	bindingError := func(err error) error {
		return signingCommitmentError("binding commitment recording", sessionID, participantID, err)
	}

	if store, ok := t.tracker.(commitmentPairRecorder); ok && store.recordsPairsOf(t.tracker) {
		hidingErr, bindingErr := store.recordCommitmentPair(hidingCommitment, bindingCommitment)
		if hidingErr != nil {
			return hidingError(hidingErr)
		}
		if bindingErr != nil {
			return bindingError(bindingErr)
		}
		return nil
	}

	if err := t.acquireRecordSlot(ctx); err != nil {
		return signingCommitmentError("commitment recording", sessionID, participantID, err)
	}
	defer t.releaseRecordSlot()

	// Check both commitments before the first one is recorded
	if err := t.tracker.CheckCommitment(ctx, hidingCommitment); err != nil {
		return hidingError(err)
	}
	if err := t.tracker.CheckCommitment(ctx, bindingCommitment); err != nil {
		return bindingError(err)
	}

	if err := t.tracker.RecordCommitment(ctx, hidingCommitment); err != nil {
		return hidingError(err)
	}
	if err := t.tracker.RecordCommitment(ctx, bindingCommitment); err != nil {
		return bindingError(err)
	}

	return nil
}

// CheckSigningCommitments verifies that commitments haven't been used before.
// This is called when validating received commitments from other participants.
// Returns error if reuse is detected.
func (t *FrostNonceTracker) CheckSigningCommitments(
	ctx context.Context,
	sessionID string,
	participantID frost.Identifier,
	commitments frost.SigningCommitments,
) error {
	// Check hiding commitment
	hidingCommitment := CommitmentIdentifier{
		SessionID:      sessionID,
		ParticipantID:  fmt.Sprintf("%d-hiding", participantID),
		CommitmentData: commitments.HidingNonceCommitment.Bytes(),
		Timestamp:      time.Now(),
	}

	if err := t.tracker.CheckCommitment(ctx, hidingCommitment); err != nil {
		return signingCommitmentError("hiding commitment check", sessionID, participantID, err)
	}

	// Check binding commitment
	bindingCommitment := CommitmentIdentifier{
		SessionID:      sessionID,
		ParticipantID:  fmt.Sprintf("%d-binding", participantID),
		CommitmentData: commitments.BindingNonceCommitment.Bytes(),
		Timestamp:      time.Now(),
	}

	if err := t.tracker.CheckCommitment(ctx, bindingCommitment); err != nil {
		return signingCommitmentError("binding commitment check", sessionID, participantID, err)
	}

	return nil
}

// acquireRecordSlot waits for the slot of recordSlot. It returns ctx.Err(), and
// does not keep the slot, if the context ends first.
func (t *FrostNonceTracker) acquireRecordSlot(ctx context.Context) error {
	t.recordSlotInit.Do(func() { t.recordSlot = make(chan struct{}, 1) })

	select {
	case t.recordSlot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	// With a free slot and an ended context, select takes either case
	if err := ctx.Err(); err != nil {
		t.releaseRecordSlot()
		return err
	}
	return nil
}

func (t *FrostNonceTracker) releaseRecordSlot() {
	<-t.recordSlot
}

// signingCommitmentError reports that a step failed and wraps err unchanged. The
// text names the participant and the session if the global sanitizer allows it.
func signingCommitmentError(step, sessionID string, participantID frost.Identifier, err error) error {
	config := globalSanitizer.config
	unsanitized := config.Mode == ErrorSanitizationDisabled

	msg := step + " failed"
	if unsanitized || config.AllowParticipantID {
		msg += fmt.Sprintf(" for participant %d", participantID)
	}
	if unsanitized || config.AllowSessionID {
		msg += " in session " + sessionID
	}
	return fmt.Errorf("%s: %w", msg, err)
}

// ClearSession removes all commitments for a completed session.
// This should be called after successful signature completion to free memory.
func (t *FrostNonceTracker) ClearSession(ctx context.Context, sessionID string) error {
	return t.tracker.ClearSession(ctx, sessionID)
}

// ClearParticipant removes all commitments for a specific participant in a session.
// Useful for cleaning up after failed commitment recording or participant removal.
func (t *FrostNonceTracker) ClearParticipant(
	_ context.Context,
	_ string,
	_ frost.Identifier,
) error {
	// CommitmentTracker has no per-participant clear, so participant commitments stay until the session is cleared.

	// For now, this is a no-op. The commitments will be cleared when the session
	// is cleared. If we need finer-grained control, we can extend CommitmentTracker
	// to support participant-level clearing.
	return nil
}

// ClearExpired removes commitments older than the specified TTL.
// This helps prevent unbounded memory growth in long-running systems.
// Returns the number of commitments removed.
func (t *FrostNonceTracker) ClearExpired(ctx context.Context, ttl time.Duration) (int, error) {
	return t.tracker.ClearExpired(ctx, ttl)
}

// SessionCommitmentCount returns the number of commitments for a session.
// Useful for monitoring and debugging.
func (t *FrostNonceTracker) SessionCommitmentCount(ctx context.Context, sessionID string) (int, error) {
	return t.tracker.CountSession(ctx, sessionID)
}

// TotalCommitmentCount returns the total number of tracked commitments.
// Useful for monitoring memory usage.
func (t *FrostNonceTracker) TotalCommitmentCount(ctx context.Context) (int, error) {
	return t.tracker.Count(ctx)
}
