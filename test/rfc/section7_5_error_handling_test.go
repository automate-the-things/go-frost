package rfc

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/security"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

// These tests cover the error sanitizer of pkg/frost/security. RFC 9591 does
// not say what an error message may contain, and Section 7.5 is about removing
// the Coordinator role. The nearest statement is in Section 5.1: the nonce value
// is secret and MUST NOT be shared. TestSection7_5_SigningWithoutCoordinator is
// the test of Section 7.5.

// Section 7.5: every participant receives all commitments and signature shares,
// verifies each share, and aggregates.
func TestSection7_5_SigningWithoutCoordinator(t *testing.T) {
	suite := ristretto255_sha512.New()
	g := newSigningGroup(t, suite, 2, 3)
	message := []byte("signed without a coordinator")

	nonces, commitments := g.roundOne(t, 1, 3)
	shares := g.roundTwo(t, nonces, message, commitments)

	var first frost.Signature
	for i, c := range commitments {
		self := g.participants[c.Identifier]
		for _, share := range shares {
			if err := self.VerifySignatureShare(share, message, commitments); err != nil {
				t.Fatalf("Participant %d rejects the share of participant %d: %v", c.Identifier, share.Identifier, err)
			}
		}

		signature, err := signing.NewAggregator(suite, 2).Aggregate(
			g.keyPackages[c.Identifier].GroupPublicKey, commitments, message, shares)
		if err != nil {
			t.Fatalf("Aggregate failed for participant %d: %v", c.Identifier, err)
		}
		g.requireVerifies(t, message, signature)
		if i == 0 {
			first = signature
		} else if !signature.R.Equal(first.R) || !signature.Z.Equal(first.Z) {
			t.Errorf("Participant %d has a different signature", c.Identifier)
		}
	}
}

// Section 7.5: the signature is invalid if a participant sends different
// commitments to different participants.
func TestSection7_5_SplitViewGivesInvalidSignature(t *testing.T) {
	g := newSigningGroup(t, ristretto255_sha512.New(), 2, 3)
	message := []byte("signed with a split view")

	nonces, commitments := g.roundOne(t, 1, 3)
	_, others := g.roundOne(t, 3)
	splitView := frost.CommitmentList{commitments[0], others[0]}

	share1, err := g.participants[1].RoundTwo(nonces[1], message, splitView)
	if err != nil {
		t.Fatalf("RoundTwo failed for participant 1: %v", err)
	}
	share3, err := g.participants[3].RoundTwo(nonces[3], message, commitments)
	if err != nil {
		t.Fatalf("RoundTwo failed for participant 3: %v", err)
	}
	shares := []frost.SignatureShare{share1, share3}

	for _, view := range []frost.CommitmentList{commitments, splitView} {
		g.requireRejected(t, message, g.aggregate(t, message, view, shares))
	}
}

func TestErrorSanitization_ProductionMode(t *testing.T) {
	sanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	testCases := []struct {
		name             string
		input            error
		shouldNotContain []string
	}{
		{
			name:             "Hex values removed",
			input:            errors.New("signature verification failed: scalar=0x1234567890abcdef1234"),
			shouldNotContain: []string{"0x1234567890abcdef1234", "1234567890abcdef1234"},
		},
		{
			name:             "Base64 values removed",
			input:            errors.New("commitment invalid: dGhpc2lzYWJhc2U2NGVuY29kZWRzdHJpbmc="),
			shouldNotContain: []string{"dGhpc2lzYWJhc2U2NGVuY29kZWRzdHJpbmc="},
		},
		{
			name:             "Scalar values redacted",
			input:            errors.New("nonce reuse detected: scalar=abc123def456"),
			shouldNotContain: []string{"abc123def456"},
		},
		{
			name:             "Commitment values redacted",
			input:            errors.New("invalid commitment: hiding=0xabcd1234, binding=0xef567890"),
			shouldNotContain: []string{"0xabcd1234", "0xef567890"},
		},
		{
			name:             "Signature values redacted",
			input:            errors.New("signature verification failed: signature=longbase64value123456"),
			shouldNotContain: []string{"longbase64value123456"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sanitized := sanitizer.Sanitize(tc.input)
			sanitizedMsg := sanitized.Error()

			for _, forbidden := range tc.shouldNotContain {
				if strings.Contains(sanitizedMsg, forbidden) {
					t.Errorf("Sanitized message contains forbidden value: %s\nOriginal: %s\nSanitized: %s",
						forbidden, tc.input.Error(), sanitizedMsg)
				}
			}

			if !strings.Contains(sanitizedMsg, "[REDACTED]") {
				t.Errorf("Sanitized message should contain [REDACTED] marker\nOriginal: %s\nSanitized: %s",
					tc.input.Error(), sanitizedMsg)
			}
		})
	}
}

func TestErrorSanitization_DevelopmentMode(t *testing.T) {
	config := security.DefaultDevelopmentErrorConfig()
	sanitizer := security.NewErrorSanitizer(config)

	testCases := []struct {
		name             string
		input            error
		shouldContain    []string
		shouldNotContain []string
	}{
		{
			name:             "Context preserved with redaction",
			input:            errors.New("signature verification failed: scalar=0x1234567890abcdef"),
			shouldContain:    []string{"signature verification failed"},
			shouldNotContain: []string{"0x1234567890abcdef"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sanitized := sanitizer.Sanitize(tc.input)
			sanitizedMsg := sanitized.Error()

			for _, required := range tc.shouldContain {
				if !strings.Contains(sanitizedMsg, required) {
					t.Errorf("Sanitized message missing required context: %s\nOriginal: %s\nSanitized: %s",
						required, tc.input.Error(), sanitizedMsg)
				}
			}

			for _, forbidden := range tc.shouldNotContain {
				if strings.Contains(sanitizedMsg, forbidden) {
					t.Errorf("Sanitized message contains forbidden value: %s\nOriginal: %s\nSanitized: %s",
						forbidden, tc.input.Error(), sanitizedMsg)
				}
			}
		})
	}
}

func TestErrorSanitization_DisabledMode(t *testing.T) {
	config := security.ErrorSanitizerConfig{
		Mode:               security.ErrorSanitizationDisabled,
		AllowParticipantID: true,
		AllowSessionID:     true,
	}
	sanitizer := security.NewErrorSanitizer(config)

	originalErr := errors.New("signature verification failed: scalar=0x1234567890abcdef1234")

	sanitized := sanitizer.Sanitize(originalErr)

	if sanitized.Error() != originalErr.Error() {
		t.Errorf("Disabled mode should return original error unchanged\nOriginal: %s\nSanitized: %s",
			originalErr.Error(), sanitized.Error())
	}
}

func TestErrorSanitization_NilError(t *testing.T) {
	sanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	sanitized := sanitizer.Sanitize(nil)
	if sanitized != nil {
		t.Error("Sanitizing nil error should return nil")
	}
}

func TestErrorSanitization_ErrorTypePreservation(t *testing.T) {
	sanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	testCases := []struct {
		name      string
		input     error
		checkType error
	}{
		{
			name:      "CommitmentReused error preserved",
			input:     fmt.Errorf("detailed context: %w", security.ErrCommitmentReused),
			checkType: security.ErrCommitmentReused,
		},
		{
			name:      "AuthenticationFailed error preserved",
			input:     fmt.Errorf("participant 5 failed auth: %w", security.ErrAuthenticationFailed),
			checkType: security.ErrAuthenticationFailed,
		},
		{
			name:      "MessageValidationFailed error preserved",
			input:     fmt.Errorf("message too large: %w", security.ErrMessageValidationFailed),
			checkType: security.ErrMessageValidationFailed,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sanitized := sanitizer.Sanitize(tc.input)

			if !errors.Is(sanitized, tc.checkType) {
				t.Errorf("Error type not preserved\nOriginal: %T\nSanitized: %T",
					tc.input, sanitized)
			}
		})
	}
}

func TestErrorSanitization_SessionID(t *testing.T) {
	prodSanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	sessionErr := errors.New("commitment failed for session: abc-123-def-456")
	sanitized := prodSanitizer.Sanitize(sessionErr)

	if strings.Contains(sanitized.Error(), "abc-123-def-456") {
		t.Error("Production mode should redact session IDs")
	}

	devSanitizer := security.NewErrorSanitizer(security.DefaultDevelopmentErrorConfig())
	sanitized = devSanitizer.Sanitize(sessionErr)

	if !strings.Contains(sanitized.Error(), "abc-123-def-456") {
		t.Errorf("Development mode should keep the session ID, got: %v", sanitized)
	}
}

func TestErrorSanitization_MultipleRedactions(t *testing.T) {
	sanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	complexErr := errors.New("verification failed: hiding=0xabc123def456, binding=0x789012345678, scalar=secret_value_here, signature=base64encodedvalue1234567890")

	sanitized := sanitizer.Sanitize(complexErr)
	sanitizedMsg := sanitized.Error()

	forbiddenValues := []string{
		"0xabc123def456",
		"0x789012345678",
		"secret_value_here",
		"base64encodedvalue1234567890",
	}

	for _, forbidden := range forbiddenValues {
		if strings.Contains(sanitizedMsg, forbidden) {
			t.Errorf("Multiple redaction failed: %s still present\nOriginal: %s\nSanitized: %s",
				forbidden, complexErr.Error(), sanitizedMsg)
		}
	}

	if !strings.Contains(sanitizedMsg, "[REDACTED]") {
		t.Errorf("Sanitized message should contain [REDACTED] markers\nOriginal: %s\nSanitized: %s",
			complexErr.Error(), sanitizedMsg)
	}
}

func TestErrorSanitization_ByteArrayRedaction(t *testing.T) {
	sanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	byteArrayErr := errors.New("commitment verification failed: bytes=[10, 20, 30, 40, 50, 60, 70, 80]")

	sanitized := sanitizer.Sanitize(byteArrayErr)
	sanitizedMsg := sanitized.Error()

	if strings.Contains(sanitizedMsg, "[10, 20, 30") {
		t.Errorf("Byte array not redacted\nOriginal: %s\nSanitized: %s",
			byteArrayErr.Error(), sanitizedMsg)
	}

	if !strings.Contains(sanitizedMsg, "[REDACTED]") {
		t.Errorf("Sanitized message should contain [REDACTED]\nOriginal: %s\nSanitized: %s",
			byteArrayErr.Error(), sanitizedMsg)
	}
}

func TestErrorSanitization_CommitmentError(t *testing.T) {
	config := security.DefaultProductionErrorConfig()
	sanitizer := security.NewErrorSanitizer(config)

	baseErr := security.ErrCommitmentReused

	sanitized := sanitizer.SanitizeCommitmentError("test-session", 42, baseErr)

	if !config.AllowParticipantID || config.AllowSessionID {
		t.Fatalf("Production config allows participant ID %t and session ID %t, want true and false",
			config.AllowParticipantID, config.AllowSessionID)
	}
	if !strings.Contains(sanitized.Error(), "42") {
		t.Error("Commitment error should include participant ID when allowed")
	}

	if strings.Contains(sanitized.Error(), "test-session") {
		t.Error("Commitment error should not include session ID when not allowed")
	}

	if !errors.Is(sanitized, security.ErrCommitmentReused) {
		t.Error("Commitment error type should be preserved")
	}
}

func TestErrorSanitization_VerificationError(t *testing.T) {
	sanitizer := security.NewErrorSanitizer(security.DefaultProductionErrorConfig())

	baseErr := errors.New("equation does not hold: z=0xdeadbeef")

	sanitized := sanitizer.SanitizeVerificationError("signature share verification", baseErr)

	if strings.Contains(sanitized.Error(), "0xdeadbeef") {
		t.Error("Verification error should not contain hex values")
	}

	if !strings.Contains(sanitized.Error(), "signature share verification") {
		t.Error("Verification error should preserve operation context")
	}
}

func TestErrorSanitization_ConfigurationModes(t *testing.T) {
	testErr := errors.New("operation failed: scalar=0x123456789abcdef0")

	testCases := []struct {
		name   string
		config security.ErrorSanitizerConfig
		check  func(t *testing.T, result string)
	}{
		{
			name:   "Production mode redacts aggressively",
			config: security.DefaultProductionErrorConfig(),
			check: func(t *testing.T, result string) {
				if strings.Contains(result, "0x123456789abcdef0") {
					t.Error("Production mode should redact hex values")
				}
				if !strings.Contains(result, "[REDACTED]") {
					t.Error("Production mode should add [REDACTED] markers")
				}
			},
		},
		{
			name:   "Development mode preserves context",
			config: security.DefaultDevelopmentErrorConfig(),
			check: func(t *testing.T, result string) {
				if strings.Contains(result, "0x123456789abcdef0") {
					t.Error("Development mode should still redact sensitive values")
				}
				if !strings.Contains(result, "operation failed") {
					t.Error("Development mode should preserve error context")
				}
			},
		},
		{
			name: "Disabled mode preserves everything",
			config: security.ErrorSanitizerConfig{
				Mode:               security.ErrorSanitizationDisabled,
				AllowParticipantID: true,
				AllowSessionID:     true,
			},
			check: func(t *testing.T, result string) {
				if result != testErr.Error() {
					t.Errorf("Disabled mode should preserve original error\nExpected: %s\nGot: %s",
						testErr.Error(), result)
				}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sanitizer := security.NewErrorSanitizer(tc.config)
			result := sanitizer.Sanitize(testErr)
			tc.check(t, result.Error())
		})
	}
}
