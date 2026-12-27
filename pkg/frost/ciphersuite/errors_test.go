package ciphersuite

import (
	"errors"
	"testing"
)

// TestErrorIdentity pins errors.Is and errors.As for every sentinel, on its own
// and through a LookupError.
func TestErrorIdentity(t *testing.T) {
	sentinels := []struct {
		name string
		err  error
	}{
		{"ErrUnknownCiphersuite", ErrUnknownCiphersuite},
		{"ErrNotFIPSSelectable", ErrNotFIPSSelectable},
	}

	for _, sentinel := range sentinels {
		t.Run(sentinel.name, func(t *testing.T) {
			lookup := NewLookupError("some-id", sentinel.err)
			for _, target := range sentinels {
				want := target.name == sentinel.name
				if got := errors.Is(sentinel.err, target.err); got != want {
					t.Errorf("errors.Is(err, %s) = %v, want %v", target.name, got, want)
				}
				if got := errors.Is(lookup, target.err); got != want {
					t.Errorf("errors.Is(lookup, %s) = %v, want %v", target.name, got, want)
				}
			}

			var lookupErr *LookupError
			if errors.As(sentinel.err, &lookupErr) {
				t.Error("errors.As(err, *LookupError) = true, want false")
			}
			if !errors.As(lookup, &lookupErr) {
				t.Fatal("errors.As(lookup, *LookupError) = false, want true")
			}
			if lookupErr.ID != "some-id" {
				t.Errorf("ID = %q, want %q", lookupErr.ID, "some-id")
			}
		})
	}
}
