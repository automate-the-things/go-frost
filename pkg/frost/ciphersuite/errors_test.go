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

// TestErrorText pins the text of every error value: the package name, a colon
// and the message.
func TestErrorText(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{ErrUnknownCiphersuite, "ciphersuite: unknown ciphersuite"},
		{ErrNotFIPSSelectable, "ciphersuite: ciphersuite is not selectable under FIPS 140-3 enforcement"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestLookupError_Error checks that the text names the package once, and that
// the text of a reason from elsewhere is kept as it is.
func TestLookupError_Error(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			"unknown",
			NewLookupError("some-id", ErrUnknownCiphersuite),
			`ciphersuite "some-id": unknown ciphersuite`,
		},
		{
			"not selectable",
			NewLookupError("some-id", ErrNotFIPSSelectable),
			`ciphersuite "some-id": ciphersuite is not selectable under FIPS 140-3 enforcement`,
		},
		{"other reason", NewLookupError("some-id", errors.New("other: reason")), `ciphersuite "some-id": other: reason`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
