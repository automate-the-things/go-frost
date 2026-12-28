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
	"time"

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

// uncomparableStore is a store without a pair write that is not a valid map key.
type uncomparableStore struct {
	CommitmentTracker
	_ []int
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
	otherConfig := DefaultProductionConfig()
	otherConfig.NonceTracker = struct{ CommitmentTracker }{NewInMemoryCommitmentTracker()}
	uncomparable := uncomparableStore{CommitmentTracker: NewInMemoryCommitmentTracker()}
	for trackersName, trackers := range map[string][]*FrostNonceTracker{
		"one tracker":                       {NewDefaultFrostNonceTracker()},
		"two trackers of one configuration": {config.GetOrCreateNonceTracker(), config.GetOrCreateNonceTracker()},
		// The struct has the methods of the interface only, so no pair write
		"one tracker of another store": {NewFrostNonceTracker(struct{ CommitmentTracker }{NewInMemoryCommitmentTracker()})},
		"two trackers of another store": {
			otherConfig.GetOrCreateNonceTracker(), otherConfig.GetOrCreateNonceTracker(),
		},
		"two trackers of an uncomparable store": {
			NewFrostNonceTracker(uncomparable), NewFrostNonceTracker(uncomparable),
		},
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

// blockingStore is a store without a pair write that counts its calls for each
// session. The first call for the session blocked waits until release is closed.
type blockingStore struct {
	CommitmentTracker
	blocked          string
	entered, release chan struct{}

	mu    sync.Mutex
	calls map[string]int
}

func newBlockingStore(blocked string) *blockingStore {
	return &blockingStore{
		CommitmentTracker: NewInMemoryCommitmentTracker(),
		blocked:           blocked,
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
		calls:             make(map[string]int),
	}
}

func (s *blockingStore) called(sessionID string) {
	s.mu.Lock()
	s.calls[sessionID]++
	first := s.calls[sessionID] == 1
	s.mu.Unlock()

	if first && sessionID == s.blocked {
		close(s.entered)
		<-s.release
	}
}

func (s *blockingStore) callCount(sessionID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[sessionID]
}

func (s *blockingStore) CheckCommitment(ctx context.Context, commitment CommitmentIdentifier) error {
	s.called(commitment.SessionID)
	return s.CommitmentTracker.CheckCommitment(ctx, commitment)
}

func (s *blockingStore) RecordCommitment(ctx context.Context, commitment CommitmentIdentifier) error {
	s.called(commitment.SessionID)
	return s.CommitmentTracker.RecordCommitment(ctx, commitment)
}

// observedContext closes observed when Done is called for the first time.
type observedContext struct {
	context.Context
	once     sync.Once
	observed chan struct{}
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

// receive returns the next value of ch, or stops a test that would block for ever.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(30 * time.Second):
		t.Fatalf("no result: %s", what)
		panic("unreachable")
	}
}

// TestFrostNonceTracker_WaitEndsWithContext tests that a call which waits for
// another one returns when its context ends, and does not use the store.
func TestFrostNonceTracker_WaitEndsWithContext(t *testing.T) {
	const participantID = frost.Identifier(1)
	const blocked, waiting = "test-session-blocked", "test-session-waiting"
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: randomNonceCommitment(t),
	}

	for trackerName, newTracker := range map[string]func(CommitmentTracker) *FrostNonceTracker{
		"constructor": NewFrostNonceTracker,
		"literal":     func(store CommitmentTracker) *FrostNonceTracker { return &FrostNonceTracker{tracker: store} },
	} {
		for _, tc := range []struct {
			name    string
			timeout time.Duration
			// cancelBefore and cancelWaiting tell when the context is canceled
			cancelBefore, cancelWaiting bool
			want                        error
		}{
			{name: "canceled before the call", timeout: time.Hour, cancelBefore: true, want: context.Canceled},
			{name: "canceled during the wait", timeout: time.Hour, cancelWaiting: true, want: context.Canceled},
			{name: "deadline before the call", timeout: -time.Second, want: context.DeadlineExceeded},
			{name: "deadline during the wait", timeout: 50 * time.Millisecond, want: context.DeadlineExceeded},
		} {
			t.Run(trackerName+"/"+tc.name, func(t *testing.T) {
				store := newBlockingStore(blocked)
				release := sync.OnceFunc(func() { close(store.release) })
				t.Cleanup(release)
				tracker := newTracker(store)
				record := func(ctx context.Context, sessionID string) <-chan error {
					result := make(chan error, 1)
					go func() {
						result <- tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
					}()
					return result
				}

				first := record(context.Background(), blocked)
				receive(t, store.entered, "first call of the store")

				ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
				defer cancel()
				if tc.cancelBefore {
					cancel()
				}
				observed := &observedContext{Context: ctx, observed: make(chan struct{})}
				second := record(observed, waiting)
				if tc.cancelWaiting {
					receive(t, observed.observed, "wait of the second call")
					cancel()
				}

				// The first call is still in the store
				if err := receive(t, second, "second call"); !errors.Is(err, tc.want) {
					t.Errorf("expected %v, got: %v", tc.want, err)
				}
				if calls := store.callCount(waiting); calls != 0 {
					t.Errorf("the store got %d calls of the second call, want 0", calls)
				}

				release()
				if err := receive(t, first, "first call"); err != nil {
					t.Errorf("first call failed: %v", err)
				}
				if err := receive(t, record(context.Background(), waiting), "third call"); err != nil {
					t.Errorf("third call failed: %v", err)
				}
				requireSessionCount(t, tracker, blocked, 2)
				requireSessionCount(t, tracker, waiting, 2)
			})
		}
	}
}

// TestFrostNonceTracker_SharedStoreWaits tests that a call waits for a call of
// another tracker over the same store with a common binding commitment, and then
// records nothing.
func TestFrostNonceTracker_SharedStoreWaits(t *testing.T) {
	const sessionID = "test-session-shared"
	const participantID = frost.Identifier(1)
	binding := randomNonceCommitment(t)
	store := newBlockingStore(sessionID)
	release := sync.OnceFunc(func() { close(store.release) })
	t.Cleanup(release)
	config := DefaultProductionConfig()
	config.NonceTracker = store
	record := func(ctx context.Context) <-chan error {
		tracker := config.GetOrCreateNonceTracker()
		commitments := frost.SigningCommitments{
			HidingNonceCommitment: randomNonceCommitment(t), BindingNonceCommitment: binding,
		}
		result := make(chan error, 1)
		go func() { result <- tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments) }()
		return result
	}

	first := record(context.Background())
	receive(t, store.entered, "first call of the store")
	observed := &observedContext{Context: context.Background(), observed: make(chan struct{})}
	second := record(observed)
	receive(t, observed.observed, "wait of the second call")
	if calls := store.callCount(sessionID); calls != 1 {
		t.Errorf("the store got %d calls, want 1", calls)
	}

	release()
	if err := receive(t, first, "first call"); err != nil {
		t.Errorf("first call failed: %v", err)
	}
	requireRefused(t, receive(t, second, "second call"), "binding", ErrCommitmentReused)
	requireSessionCount(t, config.GetOrCreateNonceTracker(), sessionID, 2)
}

// TestFrostNonceTracker_UnrelatedCallsDoNotWait tests that a slow call of the
// store does not delay a call with other commitments, or a call with the same
// commitments for another store.
func TestFrostNonceTracker_UnrelatedCallsDoNotWait(t *testing.T) {
	const blocked, unrelated = "test-session-blocked", "test-session-unrelated"
	const participantID = frost.Identifier(1)
	newCommitments := func() frost.SigningCommitments {
		return frost.SigningCommitments{
			HidingNonceCommitment: randomNonceCommitment(t), BindingNonceCommitment: randomNonceCommitment(t),
		}
	}
	store := newBlockingStore(blocked)
	release := sync.OnceFunc(func() { close(store.release) })
	t.Cleanup(release)
	tracker := NewFrostNonceTracker(store)
	otherStore := NewFrostNonceTracker(newBlockingStore(""))
	record := func(tracker *FrostNonceTracker, sessionID string, commitments frost.SigningCommitments) <-chan error {
		result := make(chan error, 1)
		go func() {
			result <- tracker.RecordSigningCommitments(context.Background(), sessionID, participantID, commitments)
		}()
		return result
	}

	commitments := newCommitments()
	first := record(tracker, blocked, commitments)
	receive(t, store.entered, "first call of the store")

	// The first call is still in the store
	if err := receive(t, record(tracker, unrelated, newCommitments()), "call with other commitments"); err != nil {
		t.Errorf("call with other commitments failed: %v", err)
	}
	if err := receive(t, record(otherStore, blocked, commitments), "call for another store"); err != nil {
		t.Errorf("call for another store failed: %v", err)
	}

	release()
	if err := receive(t, first, "first call"); err != nil {
		t.Errorf("first call failed: %v", err)
	}
	requireSessionCount(t, tracker, blocked, 2)
	requireSessionCount(t, tracker, unrelated, 2)
}

// TestFrostNonceTracker_EndedContext tests that a call with an ended context
// does not use the store, also if no other call is active.
func TestFrostNonceTracker_EndedContext(t *testing.T) {
	const sessionID = "test-session-ended"
	const participantID = frost.Identifier(1)
	commitments := frost.SigningCommitments{
		HidingNonceCommitment:  randomNonceCommitment(t),
		BindingNonceCommitment: randomNonceCommitment(t),
	}
	store := newBlockingStore("")
	tracker := NewFrostNonceTracker(store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Each call finds the ended context, not only some of them
	for range 100 {
		err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got: %v", err)
		}
	}
	if calls := store.callCount(sessionID); calls != 0 {
		t.Errorf("the store got %d calls, want 0", calls)
	}

	// The refused calls do not keep a later one waiting
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments); err != nil {
		t.Errorf("RecordSigningCommitments failed: %v", err)
	}
	requireSessionCount(t, tracker, sessionID, 2)
}

// storeError is an error type of a store. Its text names the commitment.
type storeError struct {
	call       int
	commitment CommitmentIdentifier
}

func (e *storeError) Error() string {
	return fmt.Sprintf("store call %d failed for %s of %s", e.call, e.commitment.ParticipantID, e.commitment.SessionID)
}

// erroringStore is a store without a pair write. It returns a storeError at the
// check or write with the number failAt.
type erroringStore struct {
	CommitmentTracker
	failAt, calls int
}

func (s *erroringStore) next(commitment CommitmentIdentifier) error {
	s.calls++
	if s.calls == s.failAt {
		return &storeError{call: s.calls, commitment: commitment}
	}
	return nil
}

func (s *erroringStore) CheckCommitment(ctx context.Context, commitment CommitmentIdentifier) error {
	if err := s.next(commitment); err != nil {
		return err
	}
	return s.CommitmentTracker.CheckCommitment(ctx, commitment)
}

func (s *erroringStore) RecordCommitment(ctx context.Context, commitment CommitmentIdentifier) error {
	if err := s.next(commitment); err != nil {
		return err
	}
	return s.CommitmentTracker.RecordCommitment(ctx, commitment)
}

// TestFrostNonceTracker_ErrorText tests that the errors of the tracker name the
// session and the participant only as the global sanitizer allows it.
func TestFrostNonceTracker_ErrorText(t *testing.T) {
	const sessionID = "test-session-text"
	const participantID = frost.Identifier(4711)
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
		name                 string
		config               ErrorSanitizerConfig
		participant, session bool
		identifiers          string
	}{
		{"production", DefaultProductionErrorConfig(), true, false, " for participant 4711"},
		{"development", DefaultDevelopmentErrorConfig(), true, true, " for participant 4711 in session test-session-text"},
		{"no identifiers", ErrorSanitizerConfig{}, false, false, ""},
		{"session only", ErrorSanitizerConfig{AllowSessionID: true}, false, true, " in session test-session-text"},
		{"production with all identifiers", ErrorSanitizerConfig{AllowParticipantID: true, AllowSessionID: true}, true, true,
			" for participant 4711 in session test-session-text"},
		{"disabled", ErrorSanitizerConfig{Mode: ErrorSanitizationDisabled}, true, true,
			" for participant 4711 in session test-session-text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := globalSanitizer
			t.Cleanup(func() { SetGlobalSanitizer(original) })
			SetGlobalSanitizer(NewErrorSanitizer(tc.config))

			requireText := func(err error, step string) {
				t.Helper()
				cause := errors.Unwrap(err)
				if cause == nil {
					t.Errorf("%s: expected an error with a cause, got: %v", step, err)
					return
				}
				// The text of the cause is safe only if all identifiers are allowed
				causeText := "commitment store error"
				if tc.participant && tc.session {
					causeText = cause.Error()
				} else if errors.Is(cause, ErrCommitmentReused) {
					causeText = ErrCommitmentReused.Error()
				} else if errors.Is(cause, context.Canceled) {
					causeText = context.Canceled.Error()
				}
				if want := step + " failed" + tc.identifiers + ": " + causeText; err.Error() != want {
					t.Errorf("expected the text %q, got %q", want, err.Error())
				}
				if got := strings.Contains(err.Error(), sessionID); got != tc.session {
					t.Errorf("%s: session ID in the text: %t, want %t: %v", step, got, tc.session, err)
				}
				if got := strings.Contains(err.Error(), "4711"); got != tc.participant {
					t.Errorf("%s: participant ID in the text: %t, want %t: %v", step, got, tc.participant, err)
				}
			}

			// The in-memory store refuses the recorded commitment of the pair
			tracker := NewDefaultFrostNonceTracker()
			if err := tracker.RecordSigningCommitments(ctx, sessionID, participantID, recorded); err != nil {
				t.Fatalf("RecordSigningCommitments failed: %v", err)
			}
			for refused, commitments := range map[string]frost.SigningCommitments{
				"hiding": {
					HidingNonceCommitment: recorded.HidingNonceCommitment, BindingNonceCommitment: fresh.BindingNonceCommitment,
				},
				"binding": {
					HidingNonceCommitment: fresh.HidingNonceCommitment, BindingNonceCommitment: recorded.BindingNonceCommitment,
				},
			} {
				for step, err := range map[string]error{
					"check":     tracker.CheckSigningCommitments(ctx, sessionID, participantID, commitments),
					"recording": tracker.RecordSigningCommitments(ctx, sessionID, participantID, commitments),
				} {
					requireText(err, refused+" commitment "+step)
					if !errors.Is(err, ErrCommitmentReused) {
						t.Errorf("%s %s: expected ErrCommitmentReused, got: %v", refused, step, err)
					}
				}
			}

			// Another store fails in each of its calls
			for _, call := range []struct {
				step   string
				method func(*FrostNonceTracker, context.Context, string, frost.Identifier, frost.SigningCommitments) error
				failAt int
			}{
				{"hiding commitment check", (*FrostNonceTracker).CheckSigningCommitments, 1},
				{"binding commitment check", (*FrostNonceTracker).CheckSigningCommitments, 2},
				{"hiding commitment recording", (*FrostNonceTracker).RecordSigningCommitments, 1},
				{"binding commitment recording", (*FrostNonceTracker).RecordSigningCommitments, 2},
				{"hiding commitment recording", (*FrostNonceTracker).RecordSigningCommitments, 3},
				{"binding commitment recording", (*FrostNonceTracker).RecordSigningCommitments, 4},
			} {
				store := &erroringStore{CommitmentTracker: NewInMemoryCommitmentTracker(), failAt: call.failAt}
				err := call.method(NewFrostNonceTracker(store), ctx, sessionID, participantID, fresh)
				requireText(err, call.step)
				var cause *storeError
				if !errors.As(err, &cause) || cause.call != call.failAt {
					t.Errorf("%s: expected the error of store call %d, got: %v", call.step, call.failAt, err)
				}
			}

			// The context ends before the call uses the store
			ended, cancel := context.WithCancel(ctx)
			cancel()
			store := &erroringStore{CommitmentTracker: NewInMemoryCommitmentTracker()}
			err := NewFrostNonceTracker(store).RecordSigningCommitments(ended, sessionID, participantID, fresh)
			requireText(err, "commitment recording")
			if !errors.Is(err, context.Canceled) {
				t.Errorf("expected context.Canceled, got: %v", err)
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
