package keystore

import (
	"errors"
	"testing"
)

// TestKeystoreError_Error tests the Error() method.
func TestKeystoreError_Error(t *testing.T) {
	tests := []struct {
		name     string
		err      *KeystoreError
		expected string
	}{
		{
			name: "with wrapped error",
			err: &KeystoreError{
				Op:  "get",
				Err: errors.New("file not found"),
			},
			expected: "keystore: get: file not found",
		},
		{
			name: "without wrapped error",
			err: &KeystoreError{
				Op:  "put",
				Err: nil,
			},
			expected: "keystore: put",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.err.Error()
			if result != tt.expected {
				t.Errorf("Error() = %q, want %q", result, tt.expected)
			}
		})
	}
}

// TestKeystoreError_Unwrap tests the Unwrap() method.
func TestKeystoreError_Unwrap(t *testing.T) {
	baseErr := errors.New("base error")

	tests := []struct {
		name     string
		err      *KeystoreError
		expected error
	}{
		{
			name: "with wrapped error",
			err: &KeystoreError{
				Op:  "delete",
				Err: baseErr,
			},
			expected: baseErr,
		},
		{
			name: "without wrapped error",
			err: &KeystoreError{
				Op:  "list",
				Err: nil,
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.err.Unwrap()
			if result != tt.expected {
				t.Errorf("Unwrap() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestKeystoreError_Wrap tests the Wrap() method.
func TestKeystoreError_Wrap(t *testing.T) {
	baseErr := errors.New("underlying error")
	originalErr := &KeystoreError{Op: "store"}

	wrappedErr := originalErr.Wrap(baseErr)

	// Verify it's a KeystoreError
	kErr, ok := wrappedErr.(*KeystoreError)
	if !ok {
		t.Fatal("Wrap() did not return *KeystoreError")
	}

	// Verify operation is preserved
	if kErr.Op != "store" {
		t.Errorf("Wrap() Op = %q, want %q", kErr.Op, "store")
	}

	// Verify error is wrapped
	if kErr.Err != baseErr {
		t.Errorf("Wrap() Err = %v, want %v", kErr.Err, baseErr)
	}

	// Verify unwrapping works
	if !errors.Is(wrappedErr, baseErr) {
		t.Error("Wrap() should allow errors.Is to find wrapped error")
	}
}

// TestErrorSentinels verifies all sentinel errors are defined correctly.
func TestErrorSentinels(t *testing.T) {
	sentinels := []*KeystoreError{
		ErrNotFound,
		ErrAlreadyExists,
		ErrInvalidIdentifier,
		ErrInvalidGroupID,
		ErrInvalidKeyID,
		ErrSerializeScalar,
		ErrDeserializeScalar,
		ErrSerializeElement,
		ErrDeserializeElement,
		ErrMarshalJSON,
		ErrUnmarshalJSON,
		ErrStorageBackend,
		ErrInvalidKeyPackage,
		ErrInvalidMetadata,
		ErrMissingSecretShare,
		ErrProtectedMemory,
	}

	for _, err := range sentinels {
		if err == nil {
			t.Error("sentinel error is nil")
			continue
		}
		if err.Op == "" {
			t.Errorf("sentinel error %v has empty Op", err)
		}
		if err.Error() == "" {
			t.Errorf("sentinel error %v has empty message", err)
		}
	}
}

// TestIsNotFoundError tests the IsNotFoundError helper function.
func TestIsNotFoundError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "not found error",
			err:      ErrNotFound,
			expected: true,
		},
		{
			name:     "wrapped not found error",
			err:      ErrNotFound.Wrap(errors.New("underlying")),
			expected: true,
		},
		{
			name:     "different error",
			err:      ErrAlreadyExists,
			expected: false,
		},
		{
			name:     "nil error",
			err:      nil,
			expected: false,
		},
		{
			name:     "standard error",
			err:      errors.New("random error"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsNotFoundError(tt.err)
			if result != tt.expected {
				t.Errorf("IsNotFoundError() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestIsAlreadyExistsError tests the IsAlreadyExistsError helper function.
func TestIsAlreadyExistsError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "already exists error",
			err:      ErrAlreadyExists,
			expected: true,
		},
		{
			name:     "wrapped already exists error",
			err:      ErrAlreadyExists.Wrap(errors.New("underlying")),
			expected: true,
		},
		{
			name:     "different error",
			err:      ErrNotFound,
			expected: false,
		},
		{
			name:     "nil error",
			err:      nil,
			expected: false,
		},
		{
			name:     "standard error",
			err:      errors.New("random error"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsAlreadyExistsError(tt.err)
			if result != tt.expected {
				t.Errorf("IsAlreadyExistsError() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestKeystoreError_ErrorsAs tests that errors.As works correctly.
func TestKeystoreError_ErrorsAs(t *testing.T) {
	baseErr := errors.New("base")
	wrappedErr := ErrStorageBackend.Wrap(baseErr)

	var kErr *KeystoreError
	if !errors.As(wrappedErr, &kErr) {
		t.Error("errors.As should succeed for KeystoreError")
	}

	if kErr.Op != ErrStorageBackend.Op {
		t.Errorf("errors.As extracted Op = %q, want %q", kErr.Op, ErrStorageBackend.Op)
	}
}

// TestKeystoreError_ErrorsIs tests that errors.Is works correctly.
func TestKeystoreError_ErrorsIs(t *testing.T) {
	baseErr := errors.New("base error")
	wrappedErr := ErrInvalidKeyPackage.Wrap(baseErr)

	if !errors.Is(wrappedErr, baseErr) {
		t.Error("errors.Is should find wrapped base error")
	}
}

// TestErrorIdentity pins errors.Is and errors.As for every error value of the
// package. A value matches itself and no other. Wrap returns a new
// KeystoreError, so its result matches the cause and not the receiver.
func TestErrorIdentity(t *testing.T) {
	operations := []struct {
		name string
		err  *KeystoreError
	}{
		{"ErrNotFound", ErrNotFound},
		{"ErrAlreadyExists", ErrAlreadyExists},
		{"ErrInvalidIdentifier", ErrInvalidIdentifier},
		{"ErrInvalidGroupID", ErrInvalidGroupID},
		{"ErrInvalidKeyID", ErrInvalidKeyID},
		{"ErrSerializeScalar", ErrSerializeScalar},
		{"ErrDeserializeScalar", ErrDeserializeScalar},
		{"ErrSerializeElement", ErrSerializeElement},
		{"ErrDeserializeElement", ErrDeserializeElement},
		{"ErrMarshalJSON", ErrMarshalJSON},
		{"ErrUnmarshalJSON", ErrUnmarshalJSON},
		{"ErrStorageBackend", ErrStorageBackend},
		{"ErrInvalidKeyPackage", ErrInvalidKeyPackage},
		{"ErrInvalidMetadata", ErrInvalidMetadata},
		{"ErrMissingSecretShare", ErrMissingSecretShare},
		{"ErrProtectedMemory", ErrProtectedMemory},
		{"ErrPlaintextSerialization", ErrPlaintextSerialization},
	}
	causes := []struct {
		name string
		err  error
	}{
		{"errEmptyPayload", errEmptyPayload},
		{"errMalformedDocument", errMalformedDocument},
		{"errShareSizeChanged", errShareSizeChanged},
		{"errShareNotBase64", errShareNotBase64},
		{"errJSONMalformed", errJSONMalformed},
		{"errJSONMemberMissing", errJSONMemberMissing},
		{"errJSONNotString", errJSONNotString},
		{"errJSONEscapedValue", errJSONEscapedValue},
		{"errJSONDuplicateMember", errJSONDuplicateMember},
		{"errJSONEscapedKey", errJSONEscapedKey},
	}

	for _, op := range operations {
		t.Run(op.name, func(t *testing.T) {
			for _, target := range operations {
				want := target.name == op.name
				if got := errors.Is(op.err, target.err); got != want {
					t.Errorf("errors.Is(err, %s) = %v, want %v", target.name, got, want)
				}
			}

			for _, cause := range causes {
				wrapped := op.err.Wrap(cause.err)
				if errors.Is(wrapped, op.err) {
					t.Errorf("wrapped %s: errors.Is matches the receiver", cause.name)
				}
				for _, target := range causes {
					want := target.name == cause.name
					if got := errors.Is(wrapped, target.err); got != want {
						t.Errorf("wrapped %s: errors.Is(err, %s) = %v, want %v", cause.name, target.name, got, want)
					}
				}
				var kErr *KeystoreError
				if !errors.As(wrapped, &kErr) {
					t.Fatalf("wrapped %s: errors.As(err, *KeystoreError) = false, want true", cause.name)
				}
				if kErr.Op != op.err.Op {
					t.Errorf("wrapped %s: Op = %q, want %q", cause.name, kErr.Op, op.err.Op)
				}
			}
		})
	}

	for _, cause := range causes {
		t.Run(cause.name, func(t *testing.T) {
			for _, target := range causes {
				want := target.name == cause.name
				if got := errors.Is(cause.err, target.err); got != want {
					t.Errorf("errors.Is(err, %s) = %v, want %v", target.name, got, want)
				}
			}
			var kErr *KeystoreError
			if errors.As(cause.err, &kErr) {
				t.Error("errors.As(err, *KeystoreError) = true, want false")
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
		{ErrNotFound, "keystore: not found"},
		{ErrAlreadyExists, "keystore: already exists"},
		{ErrInvalidIdentifier, "keystore: invalid identifier"},
		{ErrInvalidGroupID, "keystore: invalid group ID"},
		{ErrInvalidKeyID, "keystore: invalid key ID"},
		{ErrSerializeScalar, "keystore: serialize scalar"},
		{ErrDeserializeScalar, "keystore: deserialize scalar"},
		{ErrSerializeElement, "keystore: serialize element"},
		{ErrDeserializeElement, "keystore: deserialize element"},
		{ErrMarshalJSON, "keystore: marshal JSON"},
		{ErrUnmarshalJSON, "keystore: unmarshal JSON"},
		{ErrStorageBackend, "keystore: storage backend"},
		{ErrInvalidKeyPackage, "keystore: invalid key package"},
		{ErrInvalidMetadata, "keystore: invalid metadata"},
		{ErrMissingSecretShare, "keystore: missing secret share"},
		{ErrProtectedMemory, "keystore: protected memory"},
		{ErrPlaintextSerialization, "keystore: plaintext serialization"},
		{errEmptyPayload, "keystore: stored secret payload is empty"},
		{errMalformedDocument, "keystore: serialized key package is not a JSON object"},
		{errShareSizeChanged, "keystore: protected secret share changed size during serialization"},
		{errShareNotBase64, "keystore: secret share member is not valid base64"},
		{errJSONMalformed, "keystore: malformed JSON document"},
		{errJSONMemberMissing, "keystore: JSON member not found"},
		{errJSONNotString, "keystore: JSON member is not a string"},
		{errJSONEscapedValue, "keystore: JSON member value contains an escape"},
		{errJSONDuplicateMember, "keystore: JSON member appears more than once"},
		{errJSONEscapedKey, "keystore: JSON member name contains an escape"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestKeystoreError_PrefixOnce checks that a wrapped error of this package does
// not repeat the package prefix, and that other text is kept as it is.
func TestKeystoreError_PrefixOnce(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"cause", ErrUnmarshalJSON.Wrap(errJSONMalformed), "keystore: unmarshal JSON: malformed JSON document"},
		{"nested", ErrStorageBackend.Wrap(ErrNotFound), "keystore: storage backend: not found"},
		{
			"nested twice",
			ErrStorageBackend.Wrap(ErrProtectedMemory.Wrap(errEmptyPayload)),
			"keystore: storage backend: protected memory: stored secret payload is empty",
		},
		{"other package", ErrStorageBackend.Wrap(errors.New("disk: full")), "keystore: storage backend: disk: full"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
