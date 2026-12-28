// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package security

import (
	"context"
	"errors"
	"fmt"
	"reflect"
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
}

// recordingKey names a commitment that a call records in a store.
type recordingKey struct {
	// store is nil for a store that is not comparable, so all such stores share
	// the keys of a commitment.
	store CommitmentTracker
	// The key has no session or participant, because a store can also refuse a
	// commitment that another session or participant used.
	commitment string
}

// activeRecordings holds the commitments that calls of RecordSigningCommitments
// are recording, for all trackers of the process. Trackers over one store do not
// know each other, so the coordination is by store and not by tracker. The
// channel of a commitment is closed when its call ends.
var activeRecordings = struct {
	sync.Mutex
	ended map[recordingKey]chan struct{}
}{ended: make(map[recordingKey]chan struct{})}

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
// with such a store and a common commitment run one after the other, also if they
// use different trackers over the store. Other calls do not wait. This applies to
// one process and one store value: the store itself must handle calls from other
// processes. A call whose context ends before its turn returns an error that wraps
// ctx.Err() and does not use the store.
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

	endRecording, err := beginRecording(ctx, t.tracker, hidingCommitment, bindingCommitment)
	if err != nil {
		return signingCommitmentError("commitment recording", sessionID, participantID, err)
	}
	defer endRecording()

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

// beginRecording waits until no other call records one of the commitments in the
// store, and reserves all of them in one step. The caller must call the returned
// function when it is done. If the context ends first, beginRecording returns
// ctx.Err() and reserves nothing.
func beginRecording(ctx context.Context, store CommitmentTracker, commitments ...CommitmentIdentifier) (func(), error) {
	// A map key that is not comparable panics
	if !reflect.ValueOf(store).Comparable() {
		store = nil
	}
	keys := make([]recordingKey, len(commitments))
	for i, c := range commitments {
		keys[i] = recordingKey{store: store, commitment: string(c.CommitmentData)}
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		other, end := reserveRecording(keys)
		if other == nil {
			return end, nil
		}
		select {
		case <-other:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// reserveRecording reserves all keys and returns the function that frees them. If
// another call has one of the keys, it reserves none and returns the channel that
// is closed when that call ends.
func reserveRecording(keys []recordingKey) (other <-chan struct{}, end func()) {
	activeRecordings.Lock()
	defer activeRecordings.Unlock()

	for _, key := range keys {
		if ended, active := activeRecordings.ended[key]; active {
			return ended, nil
		}
	}
	ended := make(chan struct{})
	for _, key := range keys {
		activeRecordings.ended[key] = ended
	}

	return nil, func() {
		activeRecordings.Lock()
		defer activeRecordings.Unlock()
		for _, key := range keys {
			delete(activeRecordings.ended, key)
		}
		close(ended)
	}
}

// commitmentStepError has a text that is safe to show. The cause, which can have
// any text, is available to errors.Is and errors.As only.
type commitmentStepError struct {
	text  string
	cause error
}

func (e *commitmentStepError) Error() string { return e.text }

func (e *commitmentStepError) Unwrap() error { return e.cause }

// signingCommitmentError reports that a step failed and wraps err unchanged. The
// text names the participant and the session if the global sanitizer allows it.
func signingCommitmentError(step, sessionID string, participantID frost.Identifier, err error) error {
	sanitizer := globalSanitizer
	unsanitized := sanitizer.config.Mode == ErrorSanitizationDisabled

	text := step + " failed"
	if unsanitized || sanitizer.config.AllowParticipantID {
		text += fmt.Sprintf(" for participant %d", participantID)
	}
	if unsanitized || sanitizer.config.AllowSessionID {
		text += " in session " + sessionID
	}
	return &commitmentStepError{text: text + ": " + commitmentCauseText(sanitizer, err), cause: err}
}

// commitmentCauseText describes the error of a store. The store chooses the text
// of its error, so an identifier in it cannot be found reliably. The text is used
// only if the sanitizer allows all identifiers.
func commitmentCauseText(sanitizer *ErrorSanitizer, err error) string {
	config := sanitizer.config
	switch {
	case config.Mode == ErrorSanitizationDisabled:
		return err.Error()
	case config.AllowParticipantID && config.AllowSessionID:
		if config.Mode == ErrorSanitizationProduction {
			return sanitizer.sanitizeProduction(err.Error())
		}
		return sanitizer.sanitizeDevelopment(err.Error())
	}
	for _, known := range []error{ErrCommitmentReused, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "commitment store error"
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
