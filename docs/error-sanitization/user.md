# Error sanitization

> **Status: NORMATIVE** · Scope: go-frost error sanitization and message validation · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The `security` package can redact key material from error text and can check a message before it is signed. The library does neither for you: signing, key generation and the `frost` command do not call `security.SanitizeError` or any `MessageValidator`. Call them where an error leaves your process and where a message enters it.

## Sanitize an error

`security.SanitizeError` returns a new error with redacted text. It returns nil for nil.

```go
package main

import (
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

func main() {
	err := errors.New("signature verification failed: scalar=0x1234567890abcdef1234567890abcdef")
	fmt.Println(security.SanitizeError(err))
	// signature verification failed: scalar=[REDACTED]
}
```

### Read the original error first

The result does not wrap the original. `errors.As`, `frost.GetCulprits` and most `errors.Is` checks no longer work on it. Only a few sentinels stay matchable, among them `security.ErrAuthenticationFailed` and `security.ErrMessageValidationFailed`. Make every decision on the original error, then sanitize it for output:

```go
package api

import (
	"errors"
	"net/http"

	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

// WriteError picks the status from the original error and sends sanitized text.
func WriteError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, security.ErrMessageTooLarge):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, security.ErrAuthenticationFailed):
		status = http.StatusUnauthorized
	}
	http.Error(w, security.SanitizeError(err).Error(), status)
}
```

`WriteError` must be called with a non-nil error.

### Modes

| Mode | Text | Use |
|---|---|---|
| `ErrorSanitizationProduction` | Replaces matches with `[REDACTED]` | Default |
| `ErrorSanitizationDevelopment` | Shows the length of a bare value, for example `[HEX:34]`; a value after a sensitive field name still becomes `[REDACTED]`; keeps session identifiers | Development |
| `ErrorSanitizationDisabled` | Returns the error unchanged | Tests |

Both redacting modes match text patterns:

- hexadecimal values: `0x` and at least 8 digits, or at least 16 digits without a prefix
- runs of 16 or more Base64 characters
- byte slices printed as numbers in brackets, with at least 16 characters between the brackets
- values after a sensitive field name and `=` or `:`, such as `scalar=`, `key=` or `share:`

Patterns have limits. A secret in another format passes through, and a long ordinary word or file path can be redacted. Do not put secrets in error text in the first place. Participant identifiers are not removed.

### Configure

`SanitizeError` uses a package-wide sanitizer. Replace it once at start-up, before other goroutines run, because `SetGlobalSanitizer` takes no lock (fragment):

```go
security.SetGlobalSanitizer(security.NewErrorSanitizer(security.DefaultDevelopmentErrorConfig()))
```

To avoid the global, create a sanitizer with `security.NewErrorSanitizer` and call its methods:

| Method | Result |
|---|---|
| `Sanitize(err)` | As `SanitizeError` |
| `SanitizeCommitmentError(sessionID, participantID, err)` | Adds a "commitment validation failed" prefix. `AllowParticipantID` adds the participant; the session appears only when `AllowSessionID` is set as well |
| `SanitizeVerificationError(operation, err)` | Adds a "verification failed for" prefix with the operation name |

`DefaultProductionErrorConfig` allows participant identifiers and not session identifiers. `DefaultDevelopmentErrorConfig` allows both.

## Validate a message before signing

RFC 9591 [Section 7.7](../reference/rfc9591.txt) recommends that each participant validates the message, so that it does not sign whatever it is sent. What is valid depends on your application. Every participant must run the check itself before `RoundTwo` or `signing.Sign`; a check on the coordinator alone does not protect against a corrupted coordinator.

`security.MessageValidator` has the methods `ValidateStructure`, `ValidateSize`, `ValidatePolicy` and `Validate`. Call `Validate`. The package supplies:

| Constructor | Checks |
|---|---|
| `NewSizeValidator(maxSize)` | Length only. The error wraps `security.ErrMessageTooLarge` |
| `NewCompositeValidator(validators...)` | Each validator in order, stopping at the first error |
| `NewNoOpValidator()` | Nothing. Tests only |

Write your own validator for structure and policy:

```go
package policy

import (
	"encoding/json"
	"fmt"

	"github.com/jeremyhahn/go-frost/pkg/frost/security"
)

type payment struct {
	Amount   uint64 `json:"amount"`
	Currency string `json:"currency"`
}

// PaymentValidator accepts JSON payments up to a limit in one currency.
type PaymentValidator struct {
	MaxAmount uint64
	Currency  string
}

func (v PaymentValidator) ValidateStructure(msg []byte) error {
	var p payment
	if err := json.Unmarshal(msg, &p); err != nil {
		return fmt.Errorf("%w: not a payment", security.ErrMessageValidationFailed)
	}
	return nil
}

func (v PaymentValidator) ValidateSize([]byte) error { return nil }

func (v PaymentValidator) ValidatePolicy(msg []byte) error {
	var p payment
	if err := json.Unmarshal(msg, &p); err != nil {
		return fmt.Errorf("%w: not a payment", security.ErrMessageValidationFailed)
	}
	if p.Currency != v.Currency || p.Amount > v.MaxAmount {
		return fmt.Errorf("%w: payment not allowed", security.ErrMessageValidationFailed)
	}
	return nil
}

func (v PaymentValidator) Validate(msg []byte) error {
	if err := v.ValidateStructure(msg); err != nil {
		return err
	}
	return v.ValidatePolicy(msg)
}

// New returns a validator that checks the size first.
func New() security.MessageValidator {
	return security.NewCompositeValidator(
		security.NewSizeValidator(64*1024),
		PaymentValidator{MaxAmount: 10_000, Currency: "EUR"},
	)
}
```

Validate the exact bytes you sign. If you parse a message, validate it and encode it again, you may sign something else. `CompositeValidator.Add` is not safe while another goroutine validates; build the validator before you share it.

If you sign a digest instead of the message, validate the message before you hash it. See [Pre-hashing](../pre-hashing/user.md).

## Related

- [Participant authentication](../participant-authentication/user.md)
- [Misbehavior tracking](../misbehavior-tracking/user.md)
- [RFC 9591](../reference/rfc9591.txt)
