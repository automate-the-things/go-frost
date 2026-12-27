// Tests for the message validators an application can use for RFC 9591
// Section 7.7. The RFC leaves validation to the application and RECOMMENDS that
// inputs are validated; the size limit is a rule of this library.
package rfc

import (
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// TestSection7_7_SizeValidator verifies that messages up to the size limit
// pass and that longer ones fail.
func TestSection7_7_SizeValidator(t *testing.T) {
	maxSize := 100
	validator := security.NewSizeValidator(maxSize)

	// Test: Message under size limit should pass
	smallMsg := []byte("small message")
	err := validator.Validate(smallMsg)
	if err != nil {
		t.Errorf("Small message should pass size validation: %v", err)
	}

	// Test: Message at exact size limit should pass
	exactMsg := make([]byte, maxSize)
	err = validator.Validate(exactMsg)
	if err != nil {
		t.Errorf("Exact size message should pass: %v", err)
	}

	// Test: Message over size limit should fail
	largeMsg := make([]byte, maxSize+1)
	err = validator.Validate(largeMsg)
	if err == nil {
		t.Error("Oversized message should fail validation")
	}

	if !errors.Is(err, security.ErrMessageTooLarge) {
		t.Errorf("Expected ErrMessageTooLarge, got %v", err)
	}
}

// TestSection7_7_NoOpValidator verifies that the NoOp validator accepts all inputs.
func TestSection7_7_NoOpValidator(t *testing.T) {
	validator := security.NewNoOpValidator()

	testCases := [][]byte{
		[]byte("normal message"),
		[]byte(""),
		make([]byte, 1000),
		nil,
	}

	for _, msg := range testCases {
		err := validator.Validate(msg)
		if err != nil {
			t.Errorf("NoOp validator should accept all messages, rejected: %v", msg)
		}
	}
}

// TestSection7_7_CompositeValidator verifies that a composite validator
// applies the validator it wraps.
func TestSection7_7_CompositeValidator(t *testing.T) {
	sizeValidator := security.NewSizeValidator(50)
	composite := security.NewCompositeValidator(sizeValidator)

	// Test: Message passing all validators should succeed
	validMsg := []byte("valid message")
	err := composite.Validate(validMsg)
	if err != nil {
		t.Errorf("Valid message should pass composite validation: %v", err)
	}

	// Test: Message failing any validator should fail
	invalidMsg := make([]byte, 100)
	err = composite.Validate(invalidMsg)
	if err == nil {
		t.Error("Message failing size check should fail composite validation")
	}
}

// TestSection7_7_ValidatorStructureMethods verifies what each method of the
// size validator checks: only the size is limited.
func TestSection7_7_ValidatorStructureMethods(t *testing.T) {
	validator := security.NewSizeValidator(100)

	testMsg := []byte("test message")

	err := validator.ValidateStructure(testMsg)
	if err != nil {
		t.Errorf("ValidateStructure failed: %v", err)
	}

	err = validator.ValidateSize(testMsg)
	if err != nil {
		t.Errorf("ValidateSize on small message failed: %v", err)
	}

	err = validator.ValidatePolicy(testMsg)
	if err != nil {
		t.Errorf("ValidatePolicy failed: %v", err)
	}

	err = validator.Validate(testMsg)
	if err != nil {
		t.Errorf("Validate failed: %v", err)
	}

	largeMsg := make([]byte, 101)
	if err := validator.ValidateSize(largeMsg); !errors.Is(err, security.ErrMessageTooLarge) {
		t.Errorf("ValidateSize on large message: expected ErrMessageTooLarge, got %v", err)
	}
	if err := validator.ValidateStructure(largeMsg); err != nil {
		t.Errorf("ValidateStructure should not check the size: %v", err)
	}
	if err := validator.ValidatePolicy(largeMsg); err != nil {
		t.Errorf("ValidatePolicy should not check the size: %v", err)
	}
}

// TestSection7_7_EmptyCompositeValidator verifies that a composite without
// validators accepts a message.
func TestSection7_7_EmptyCompositeValidator(t *testing.T) {
	composite := security.NewCompositeValidator()

	// Test: Should accept all messages when no validators present
	testMsg := []byte("any message")
	err := composite.Validate(testMsg)
	if err != nil {
		t.Errorf("Empty composite should accept all messages: %v", err)
	}
}

// TestSection7_7_MultipleValidators verifies that a message must pass every
// validator, whatever their order.
func TestSection7_7_MultipleValidators(t *testing.T) {
	size1 := security.NewSizeValidator(100)
	size2 := security.NewSizeValidator(50)

	for name, composite := range map[string]security.MessageValidator{
		"restrictive last":  security.NewCompositeValidator(size1, size2),
		"restrictive first": security.NewCompositeValidator(size2, size1),
	} {
		if err := composite.Validate(make([]byte, 40)); err != nil {
			t.Errorf("%s: message under 50 bytes should pass both validators: %v", name, err)
		}
		if err := composite.Validate(make([]byte, 60)); err == nil {
			t.Errorf("%s: message over 50 bytes should fail composite validation", name)
		}
	}
}

// TestSection7_7_ValidationErrorMessages verifies that the error names the
// actual size and the limit.
func TestSection7_7_ValidationErrorMessages(t *testing.T) {
	validator := security.NewSizeValidator(10)

	largeMsg := make([]byte, 100)
	err := validator.Validate(largeMsg)

	if err == nil {
		t.Fatal("Oversized message should produce error")
	}

	for _, want := range []string{"size 100", "size 10:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Error %q should contain %q", err, want)
		}
	}
}

// TestSection7_7_ZeroSizeValidator verifies that a limit of zero accepts only
// the empty message.
func TestSection7_7_ZeroSizeValidator(t *testing.T) {
	validator := security.NewSizeValidator(0)

	// Test: Empty message should pass
	emptyMsg := []byte{}
	err := validator.Validate(emptyMsg)
	if err != nil {
		t.Errorf("Empty message should pass zero-size validator: %v", err)
	}

	// Test: Any non-empty message should fail
	nonEmptyMsg := []byte("x")
	err = validator.Validate(nonEmptyMsg)
	if err == nil {
		t.Error("Non-empty message should fail zero-size validator")
	}
}
