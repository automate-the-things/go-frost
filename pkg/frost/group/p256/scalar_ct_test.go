// Package p256 provides tests for constant-time P-256 scalar field arithmetic.
package p256

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// Reference implementation using math/big for verification
var p256N = new(big.Int).SetBytes([]byte{
	0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
	0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
})

// bigIntToCtScalar converts a big.Int to ctScalar (for testing)
func bigIntToCtScalar(x *big.Int) *ctScalar {
	// Ensure x is reduced modulo n
	x = new(big.Int).Mod(x, p256N)

	// Convert to 32-byte big-endian
	b := make([]byte, 32)
	xBytes := x.Bytes()
	copy(b[32-len(xBytes):], xBytes)

	return newCTScalarFromBytesWide(b)
}

// ctScalarToBigInt converts a ctScalar to big.Int (for testing)
func ctScalarToBigInt(s *ctScalar) *big.Int {
	return new(big.Int).SetBytes(s.Bytes())
}

// randomBigInt generates a random big.Int < n
func randomBigInt() *big.Int {
	for {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		x := new(big.Int).SetBytes(b)
		if x.Cmp(p256N) < 0 && x.Sign() > 0 {
			return x
		}
	}
}

// TestSimpleMul tests a simple multiplication case
func TestSimpleMul(t *testing.T) {
	// Test 3 * 5 = 15
	three := bigIntToCtScalar(big.NewInt(3))
	five := bigIntToCtScalar(big.NewInt(5))
	result := three.Mul(five)
	expected := big.NewInt(15)
	got := ctScalarToBigInt(result)
	if got.Cmp(expected) != 0 {
		t.Errorf("3 * 5 = %v, want 15", got)
	}

	// Test (n-1) * 2 = n - 2 (mod n)
	nMinus1 := new(big.Int).Sub(p256N, big.NewInt(1))
	snMinus1 := bigIntToCtScalar(nMinus1)
	two := bigIntToCtScalar(big.NewInt(2))
	result = snMinus1.Mul(two)

	expectedBig := new(big.Int).Mul(nMinus1, big.NewInt(2))
	expectedBig.Mod(expectedBig, p256N)
	got = ctScalarToBigInt(result)
	if got.Cmp(expectedBig) != 0 {
		t.Errorf("(n-1) * 2 = %v, want %v", got, expectedBig)
	}

	// Test large * large
	a := new(big.Int).SetBytes([]byte{
		0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
		0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
		0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
		0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
	})
	b := new(big.Int).SetBytes([]byte{
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	})
	a.Mod(a, p256N)
	b.Mod(b, p256N)

	sa := bigIntToCtScalar(a)
	sb := bigIntToCtScalar(b)
	result = sa.Mul(sb)

	expectedBig = new(big.Int).Mul(a, b)
	expectedBig.Mod(expectedBig, p256N)
	got = ctScalarToBigInt(result)
	if got.Cmp(expectedBig) != 0 {
		t.Errorf("large * large failed")
		t.Errorf("a = %x", a)
		t.Errorf("b = %x", b)
		t.Errorf("got = %x", got)
		t.Errorf("want = %x", expectedBig)
	}
}

// TestCTScalarFromBytes tests scalar creation from bytes
func TestCTScalarFromBytes(t *testing.T) {
	tests := []struct {
		name    string
		bytes   []byte
		wantNil bool
	}{
		{
			name:    "zero",
			bytes:   make([]byte, 32),
			wantNil: false, // zero is valid (0 < n)
		},
		{
			name:    "one",
			bytes:   append(make([]byte, 31), 1),
			wantNil: false,
		},
		{
			name:    "max valid (n-1)",
			bytes:   new(big.Int).Sub(p256N, big.NewInt(1)).FillBytes(make([]byte, 32)),
			wantNil: false,
		},
		{
			name:    "equal to n (invalid)",
			bytes:   p256N.FillBytes(make([]byte, 32)),
			wantNil: true, // n itself is >= n, so invalid
		},
		{
			name:    "wrong length",
			bytes:   make([]byte, 16),
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newCTScalarFromBytes(tt.bytes)
			if (s == nil) != tt.wantNil {
				t.Errorf("newCTScalarFromBytes() nil = %v, want nil = %v", s == nil, tt.wantNil)
			}
		})
	}
}

// TestCTScalarBytes tests scalar serialization roundtrip
func TestCTScalarBytes(t *testing.T) {
	for i := 0; i < 100; i++ {
		x := randomBigInt()
		s := bigIntToCtScalar(x)
		if s == nil {
			t.Fatal("bigIntToCtScalar returned nil")
		}

		got := ctScalarToBigInt(s)
		if got.Cmp(x) != 0 {
			t.Errorf("roundtrip failed: got %v, want %v", got, x)
		}
	}
}

// TestCTScalarAdd tests constant-time addition
func TestCTScalarAdd(t *testing.T) {
	for i := 0; i < 100; i++ {
		a := randomBigInt()
		b := randomBigInt()

		// Compute using big.Int
		expected := new(big.Int).Add(a, b)
		expected.Mod(expected, p256N)

		// Compute using ctScalar
		sa := bigIntToCtScalar(a)
		sb := bigIntToCtScalar(b)
		result := sa.Add(sb)

		got := ctScalarToBigInt(result)
		if got.Cmp(expected) != 0 {
			t.Errorf("Add(%v, %v) = %v, want %v", a, b, got, expected)
		}
	}
}

// TestCTScalarSub tests constant-time subtraction
func TestCTScalarSub(t *testing.T) {
	for i := 0; i < 100; i++ {
		a := randomBigInt()
		b := randomBigInt()

		// Compute using big.Int
		expected := new(big.Int).Sub(a, b)
		expected.Mod(expected, p256N)

		// Compute using ctScalar
		sa := bigIntToCtScalar(a)
		sb := bigIntToCtScalar(b)
		result := sa.Sub(sb)

		got := ctScalarToBigInt(result)
		if got.Cmp(expected) != 0 {
			t.Errorf("Sub(%v, %v) = %v, want %v", a, b, got, expected)
		}
	}
}

// TestCTScalarNegate tests constant-time negation
func TestCTScalarNegate(t *testing.T) {
	for i := 0; i < 100; i++ {
		a := randomBigInt()

		// Compute using big.Int
		expected := new(big.Int).Neg(a)
		expected.Mod(expected, p256N)

		// Compute using ctScalar
		sa := bigIntToCtScalar(a)
		result := sa.Negate()

		got := ctScalarToBigInt(result)
		if got.Cmp(expected) != 0 {
			t.Errorf("Negate(%v) = %v, want %v", a, got, expected)
		}
	}

	// Test negate zero
	t.Run("negate zero", func(t *testing.T) {
		zero := newCTScalar()
		result := zero.Negate()
		if result.IsZero() != 1 {
			t.Error("Negate(0) should be 0")
		}
	})
}

// TestCTScalarMul tests constant-time multiplication
func TestCTScalarMul(t *testing.T) {
	for i := 0; i < 100; i++ {
		a := randomBigInt()
		b := randomBigInt()

		// Compute using big.Int
		expected := new(big.Int).Mul(a, b)
		expected.Mod(expected, p256N)

		// Compute using ctScalar
		sa := bigIntToCtScalar(a)
		sb := bigIntToCtScalar(b)
		result := sa.Mul(sb)

		got := ctScalarToBigInt(result)
		if got.Cmp(expected) != 0 {
			t.Errorf("Mul(%v, %v) = %v, want %v", a, b, got, expected)
		}
	}
}

// TestCTScalarMulEdgeCases tests multiplication with edge cases
func TestCTScalarMulEdgeCases(t *testing.T) {
	one := bigIntToCtScalar(big.NewInt(1))
	two := bigIntToCtScalar(big.NewInt(2))

	// n-1 * n-1 should reduce correctly
	nMinus1 := new(big.Int).Sub(p256N, big.NewInt(1))
	snMinus1 := bigIntToCtScalar(nMinus1)

	result := snMinus1.Mul(snMinus1)
	expected := new(big.Int).Mul(nMinus1, nMinus1)
	expected.Mod(expected, p256N)

	got := ctScalarToBigInt(result)
	if got.Cmp(expected) != 0 {
		t.Errorf("Mul(n-1, n-1) = %v, want %v", got, expected)
	}

	// 1 * x = x
	for i := 0; i < 10; i++ {
		x := randomBigInt()
		sx := bigIntToCtScalar(x)
		result := one.Mul(sx)
		got := ctScalarToBigInt(result)
		if got.Cmp(x) != 0 {
			t.Errorf("Mul(1, %v) = %v, want %v", x, got, x)
		}
	}

	// 2 * x = x + x
	for i := 0; i < 10; i++ {
		x := randomBigInt()
		sx := bigIntToCtScalar(x)

		mul2 := two.Mul(sx)
		addX := sx.Add(sx)

		if mul2.Equal(addX) != 1 {
			t.Errorf("2*x != x+x for x=%v", x)
		}
	}
}

// TestCTScalarInv tests constant-time inversion
func TestCTScalarInv(t *testing.T) {
	// Test with a few random values (inversion is slow due to Fermat's method)
	for i := 0; i < 5; i++ {
		a := randomBigInt()

		// Compute using big.Int
		expected := new(big.Int).ModInverse(a, p256N)

		// Compute using ctScalar
		sa := bigIntToCtScalar(a)
		result := sa.Inv()

		got := ctScalarToBigInt(result)
		if got.Cmp(expected) != 0 {
			t.Errorf("Inv(%v) = %v, want %v", a, got, expected)
		}

		// Verify a * a^(-1) = 1
		product := sa.Mul(result)
		if ctScalarToBigInt(product).Cmp(big.NewInt(1)) != 0 {
			t.Errorf("a * a^(-1) != 1 for a=%v", a)
		}
	}
}

// TestCTScalarEqual tests constant-time equality
func TestCTScalarEqual(t *testing.T) {
	for i := 0; i < 50; i++ {
		a := randomBigInt()
		b := randomBigInt()

		sa := bigIntToCtScalar(a)
		sb := bigIntToCtScalar(b)
		saCopy := bigIntToCtScalar(a)

		// Same values should be equal
		if sa.Equal(saCopy) != 1 {
			t.Errorf("Equal(%v, %v) = 0, want 1", a, a)
		}

		// Different values should not be equal
		if a.Cmp(b) != 0 && sa.Equal(sb) != 0 {
			t.Errorf("Equal(%v, %v) = 1, want 0", a, b)
		}
	}
}

// TestCTScalarIsZero tests constant-time zero check
func TestCTScalarIsZero(t *testing.T) {
	zero := newCTScalar()
	if zero.IsZero() != 1 {
		t.Error("IsZero(0) should be 1")
	}

	one := bigIntToCtScalar(big.NewInt(1))
	if one.IsZero() != 0 {
		t.Error("IsZero(1) should be 0")
	}

	for i := 0; i < 50; i++ {
		x := randomBigInt()
		sx := bigIntToCtScalar(x)
		if sx.IsZero() != 0 {
			t.Errorf("IsZero(%v) should be 0", x)
		}
	}
}

// TestCTScalarCopy tests scalar copying
func TestCTScalarCopy(t *testing.T) {
	for i := 0; i < 10; i++ {
		a := randomBigInt()
		sa := bigIntToCtScalar(a)
		saCopy := sa.copy()

		if sa.Equal(saCopy) != 1 {
			t.Error("copy should produce equal scalar")
		}

		// Modify original, copy should be unchanged
		one := bigIntToCtScalar(big.NewInt(1))
		sa.Set(one)

		if sa.Equal(saCopy) == 1 && ctScalarToBigInt(sa).Cmp(big.NewInt(1)) == 0 {
			t.Error("copy should be independent of original")
		}
	}
}

// TestTimingConstancy performs basic timing analysis on scalar operations.
// This is a statistical test that may occasionally fail due to system variance.
func TestTimingConstancy(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timing test in short mode")
	}

	const iterations = 1000
	const threshold = 5.0 // t-statistic threshold

	// Generate test values: some with many 1 bits, some with few
	highWeight := make([]*ctScalar, iterations)
	lowWeight := make([]*ctScalar, iterations)

	for i := 0; i < iterations; i++ {
		// High Hamming weight: all 0xFF bytes
		highBytes := bytes.Repeat([]byte{0xFF}, 32)
		// Reduce to be < n
		highInt := new(big.Int).SetBytes(highBytes)
		highInt.Mod(highInt, p256N)
		if highInt.Sign() == 0 {
			highInt = big.NewInt(1)
		}
		highWeight[i] = bigIntToCtScalar(highInt)

		// Low Hamming weight: only a few bits set
		lowBytes := make([]byte, 32)
		lowBytes[31] = byte(i%255 + 1) // Ensure non-zero
		lowWeight[i] = bigIntToCtScalar(new(big.Int).SetBytes(lowBytes))
	}

	// Test multiplication timing
	t.Run("Mul timing", func(t *testing.T) {
		var highTimes, lowTimes []int64

		for i := 0; i < iterations; i++ {
			// High weight * high weight
			start := time.Now()
			_ = highWeight[i].Mul(highWeight[(i+1)%iterations])
			highTimes = append(highTimes, time.Since(start).Nanoseconds())

			// Low weight * low weight
			start = time.Now()
			_ = lowWeight[i].Mul(lowWeight[(i+1)%iterations])
			lowTimes = append(lowTimes, time.Since(start).Nanoseconds())
		}

		tStat := calculateTStatistic(highTimes, lowTimes)
		if tStat > threshold {
			t.Logf("WARNING: Mul timing may not be constant (t=%.2f)", tStat)
		} else {
			t.Logf("Mul timing appears constant (t=%.2f)", tStat)
		}
	})

	// Test addition timing
	t.Run("Add timing", func(t *testing.T) {
		var highTimes, lowTimes []int64

		for i := 0; i < iterations; i++ {
			start := time.Now()
			_ = highWeight[i].Add(highWeight[(i+1)%iterations])
			highTimes = append(highTimes, time.Since(start).Nanoseconds())

			start = time.Now()
			_ = lowWeight[i].Add(lowWeight[(i+1)%iterations])
			lowTimes = append(lowTimes, time.Since(start).Nanoseconds())
		}

		tStat := calculateTStatistic(highTimes, lowTimes)
		if tStat > threshold {
			t.Logf("WARNING: Add timing may not be constant (t=%.2f)", tStat)
		} else {
			t.Logf("Add timing appears constant (t=%.2f)", tStat)
		}
	})

	// Test equal timing
	t.Run("Equal timing", func(t *testing.T) {
		var equalTimes, notEqualTimes []int64

		for i := 0; i < iterations; i++ {
			// Equal values
			copy1 := highWeight[i].copy()
			start := time.Now()
			_ = highWeight[i].Equal(copy1)
			equalTimes = append(equalTimes, time.Since(start).Nanoseconds())

			// Different values
			start = time.Now()
			_ = highWeight[i].Equal(lowWeight[i])
			notEqualTimes = append(notEqualTimes, time.Since(start).Nanoseconds())
		}

		tStat := calculateTStatistic(equalTimes, notEqualTimes)
		if tStat > threshold {
			t.Logf("WARNING: Equal timing may not be constant (t=%.2f)", tStat)
		} else {
			t.Logf("Equal timing appears constant (t=%.2f)", tStat)
		}
	})
}

// calculateTStatistic computes the t-statistic for two samples.
func calculateTStatistic(a, b []int64) float64 {
	meanA := mean(a)
	meanB := mean(b)
	varA := variance(a, meanA)
	varB := variance(b, meanB)

	n := float64(len(a))
	pooledStdErr := (varA/n + varB/n)
	if pooledStdErr <= 0 {
		return 0
	}

	return abs(meanA-meanB) / sqrt(pooledStdErr)
}

func mean(samples []int64) float64 {
	sum := int64(0)
	for _, s := range samples {
		sum += s
	}
	return float64(sum) / float64(len(samples))
}

func variance(samples []int64, mean float64) float64 {
	sumSq := float64(0)
	for _, s := range samples {
		diff := float64(s) - mean
		sumSq += diff * diff
	}
	return sumSq / float64(len(samples)-1)
}

func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

func sqrt(x float64) float64 {
	if x <= 0 {
		return 0
	}
	// Newton's method
	z := x
	for i := 0; i < 100; i++ {
		z = 0.5 * (z + x/z)
	}
	return z
}

// BenchmarkCTScalarMul benchmarks constant-time multiplication
func BenchmarkCTScalarMul(b *testing.B) {
	x := randomBigInt()
	y := randomBigInt()
	sx := bigIntToCtScalar(x)
	sy := bigIntToCtScalar(y)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sx.Mul(sy)
	}
}

// BenchmarkCTScalarInv benchmarks constant-time inversion
func BenchmarkCTScalarInv(b *testing.B) {
	x := randomBigInt()
	sx := bigIntToCtScalar(x)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sx.Inv()
	}
}

// BenchmarkCTScalarAdd benchmarks constant-time addition
func BenchmarkCTScalarAdd(b *testing.B) {
	x := randomBigInt()
	y := randomBigInt()
	sx := bigIntToCtScalar(x)
	sy := bigIntToCtScalar(y)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sx.Add(sy)
	}
}

// TestCTScalarSetOne tests the SetOne method
func TestCTScalarSetOne(t *testing.T) {
	s := newCTScalar()
	if s.IsZero() != 1 {
		t.Fatal("new scalar should be zero")
	}

	s.SetOne()

	// Verify scalar is now 1
	got := ctScalarToBigInt(s)
	if got.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("SetOne: got %v, want 1", got)
	}

	// Verify by multiplication: 1 * x = x
	x := randomBigInt()
	sx := bigIntToCtScalar(x)
	result := s.Mul(sx)
	if result.Equal(sx) != 1 {
		t.Error("1 * x should equal x")
	}
}

// TestCTScalarSetZero tests the SetZero method
func TestCTScalarSetZero(t *testing.T) {
	// Start with non-zero scalar
	s := bigIntToCtScalar(big.NewInt(42))
	if s.IsZero() != 0 {
		t.Fatal("scalar 42 should not be zero")
	}

	s.SetZero()

	// Verify scalar is now 0
	if s.IsZero() != 1 {
		t.Error("SetZero: scalar should be zero after SetZero")
	}

	got := ctScalarToBigInt(s)
	if got.Cmp(big.NewInt(0)) != 0 {
		t.Errorf("SetZero: got %v, want 0", got)
	}
}

// TestCTScalarSelectConditional tests the selectConditional method
func TestCTScalarSelectConditional(t *testing.T) {
	a := bigIntToCtScalar(big.NewInt(42))
	b := bigIntToCtScalar(big.NewInt(100))

	// Test with cond = 0 (should leave a unchanged)
	aCopy := a.copy()
	aCopy.selectConditional(b, 0)
	if aCopy.Equal(a) != 1 {
		t.Error("selectConditional with cond=0 should leave scalar unchanged")
	}

	// Test with cond = 1 (should set to b)
	aCopy2 := a.copy()
	aCopy2.selectConditional(b, 1)
	if aCopy2.Equal(b) != 1 {
		t.Error("selectConditional with cond=1 should set scalar to new value")
	}
}

// TestCTScalarIsLessThanOrder tests the isLessThanOrder method
func TestCTScalarIsLessThanOrder(t *testing.T) {
	// All valid scalars are < order (they're always reduced)
	for i := 0; i < 10; i++ {
		x := randomBigInt()
		sx := bigIntToCtScalar(x)
		if !sx.isLessThanOrder() {
			t.Errorf("scalar %v should be less than order", x)
		}
	}

	// Zero is < order
	zero := newCTScalar()
	if !zero.isLessThanOrder() {
		t.Error("zero should be less than order")
	}

	// n-1 is < order
	nMinus1 := new(big.Int).Sub(p256N, big.NewInt(1))
	snMinus1 := bigIntToCtScalar(nMinus1)
	if !snMinus1.isLessThanOrder() {
		t.Error("n-1 should be less than order")
	}
}

// TestCTScalarFromBytesWide tests newCTScalarFromBytesWide
func TestCTScalarFromBytesWide(t *testing.T) {
	// Test with value that's exactly n (should reduce to 0)
	nBytes := p256N.FillBytes(make([]byte, 32))
	s := newCTScalarFromBytesWide(nBytes)
	if s == nil {
		t.Fatal("newCTScalarFromBytesWide returned nil")
	}
	if s.IsZero() != 1 {
		t.Error("n mod n should be 0")
	}

	// Test with value > n (should reduce)
	nPlus1 := new(big.Int).Add(p256N, big.NewInt(1))
	nPlus1Bytes := nPlus1.FillBytes(make([]byte, 32))
	s = newCTScalarFromBytesWide(nPlus1Bytes)
	if s == nil {
		t.Fatal("newCTScalarFromBytesWide returned nil")
	}
	got := ctScalarToBigInt(s)
	if got.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("(n+1) mod n = %v, want 1", got)
	}

	// Test with wrong length
	s = newCTScalarFromBytesWide(make([]byte, 16))
	if s != nil {
		t.Error("newCTScalarFromBytesWide with wrong length should return nil")
	}
}

// Literal 32-byte encodings used to pin the scalar arithmetic.
const (
	hexZero          = "0000000000000000000000000000000000000000000000000000000000000000"
	hexOne           = "0000000000000000000000000000000000000000000000000000000000000001"
	hexTwo           = "0000000000000000000000000000000000000000000000000000000000000002"
	hexOrderMinusTwo = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f"
	hexOrderMinusOne = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"
	hexOrder         = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
	hexOrderPlusOne  = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552"
	hexMax           = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	hexA             = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hexB             = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

// mustDecodeHex decodes a hexadecimal literal.
func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex literal %q: %v", s, err)
	}
	return b
}

// scalarFromHex deserializes a scalar from a hexadecimal literal below the order.
func scalarFromHex(t *testing.T, s string) group.Scalar {
	t.Helper()
	scalar, err := NewGroup().DeserializeScalar(mustDecodeHex(t, s))
	if err != nil {
		t.Fatalf("DeserializeScalar(%s) failed: %v", s, err)
	}
	return scalar
}

// checkScalarHex compares the encoding of a scalar with a hexadecimal literal.
func checkScalarHex(t *testing.T, op string, got group.Scalar, want string) {
	t.Helper()
	if enc := hex.EncodeToString(got.Bytes()); enc != want {
		t.Errorf("%s = %s, want %s", op, enc, want)
	}
}

// TestScalarBinaryLiterals pins Add, Sub, Mul, Equal and Compare to literal values.
func TestScalarBinaryLiterals(t *testing.T) {
	tests := []struct {
		name          string
		a, b          string
		add, sub, mul string
		compare       int
	}{
		{"0,0", hexZero, hexZero, hexZero, hexZero, hexZero, 0},
		{"0,1", hexZero, hexOne, hexOne, hexOrderMinusOne, hexZero, -1},
		{"1,0", hexOne, hexZero, hexOne, hexOne, hexZero, 1},
		{"1,1", hexOne, hexOne, hexTwo, hexZero, hexOne, 0},
		{"0,order-1", hexZero, hexOrderMinusOne, hexOrderMinusOne, hexOne, hexZero, -1},
		{"order-1,0", hexOrderMinusOne, hexZero, hexOrderMinusOne, hexOrderMinusOne, hexZero, 1},
		{"1,order-1", hexOne, hexOrderMinusOne, hexZero, hexTwo, hexOrderMinusOne, -1},
		{"order-1,1", hexOrderMinusOne, hexOne, hexZero, hexOrderMinusTwo, hexOrderMinusOne, 1},
		{"order-1,2", hexOrderMinusOne, hexTwo, hexOne, "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254e", hexOrderMinusTwo, 1},
		{"order-1,order-1", hexOrderMinusOne, hexOrderMinusOne, hexOrderMinusTwo, hexZero, hexOne, 0},
		{
			"a,b", hexA, hexB,
			"00000000ffffffff00000000000000004319055258e8617b0c46353d039cdaae",
			"02468ace13579bdf02468acf13579bddbf2d857cba6f3a62f60055920fbac130",
			"8533a1d491863c17e969adb91a2e056e9cbee1672e03cce3bf9bbd9f3d39f048",
			-1,
		},
		{
			"b,a", hexB, hexA,
			"00000000ffffffff00000000000000004319055258e8617b0c46353d039cdaae",
			"fdb97530eca86421fdb97530eca86421fdb97530eca86421fdb97530eca86421",
			"8533a1d491863c17e969adb91a2e056e9cbee1672e03cce3bf9bbd9f3d39f048",
			1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := scalarFromHex(t, tt.a)
			b := scalarFromHex(t, tt.b)

			checkScalarHex(t, "a + b", a.Add(b), tt.add)
			checkScalarHex(t, "a - b", a.Sub(b), tt.sub)
			checkScalarHex(t, "a * b", a.Mul(b), tt.mul)
			if got := a.Compare(b); got != tt.compare {
				t.Errorf("Compare = %d, want %d", got, tt.compare)
			}
			if got, want := a.Equal(b), tt.compare == 0; got != want {
				t.Errorf("Equal = %v, want %v", got, want)
			}

			// The operands keep their values.
			checkScalarHex(t, "a", a, tt.a)
			checkScalarHex(t, "b", b, tt.b)
		})
	}
}

// TestScalarUnaryLiterals pins Negate, Inv, IsZero, Copy and Bytes to literal values.
func TestScalarUnaryLiterals(t *testing.T) {
	tests := []struct {
		name string
		in   string
		neg  string
		inv  string // empty: Inv returns ErrZeroScalar
	}{
		{"0", hexZero, hexZero, ""},
		{"1", hexOne, hexOrderMinusOne, hexOne},
		{"2", hexTwo, hexOrderMinusTwo, "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9"},
		{"order-1", hexOrderMinusOne, hexOne, hexOrderMinusOne},
		{
			"a", hexA,
			"fedcba9776543211fedcba9876543210bbc3b5461d6bd095f296855b72b75762",
			"1359162ede91207ccaea1de94afc63c1db5a967c1e6e21f91ef9f077f20a46b6",
		},
		{
			"b", hexB,
			"0123456689abcdf00123456789abcdeebe0a401530c36c73f4dd102a860ef341",
			"c717401eed71414295fdc96e723a11f7ab38804a3871cfbffd75e612dd56ea95",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := scalarFromHex(t, tt.in)

			checkScalarHex(t, "a", a, tt.in)
			checkScalarHex(t, "-a", a.Negate(), tt.neg)
			checkScalarHex(t, "copy of a", a.Copy(), tt.in)
			if got, want := a.IsZero(), tt.in == hexZero; got != want {
				t.Errorf("IsZero = %v, want %v", got, want)
			}

			inv, err := a.Inv()
			if tt.inv == "" {
				if inv != nil || err != frost.ErrZeroScalar {
					t.Errorf("Inv = (%v, %v), want (nil, %v)", inv, err, frost.ErrZeroScalar)
				}
			} else if err != nil {
				t.Errorf("Inv failed: %v", err)
			} else {
				checkScalarHex(t, "a^-1", inv, tt.inv)
			}

			// The operand keeps its value.
			checkScalarHex(t, "a after the operations", a, tt.in)
		})
	}
}

// TestScalarResultsAreIndependent checks that a result shares no storage with
// its operands, also when both operands are the same scalar.
func TestScalarResultsAreIndependent(t *testing.T) {
	a := scalarFromHex(t, hexOne)
	sum, diff, product, neg, dup := a.Add(a), a.Sub(a), a.Mul(a), a.Negate(), a.Copy()

	a.(*Scalar).Zeroize()

	checkScalarHex(t, "a after Zeroize", a, hexZero)
	checkScalarHex(t, "a + a", sum, hexTwo)
	checkScalarHex(t, "a - a", diff, hexZero)
	checkScalarHex(t, "a * a", product, hexOne)
	checkScalarHex(t, "-a", neg, hexOrderMinusOne)
	checkScalarHex(t, "copy of a", dup, hexOne)
}

// TestDeserializeScalarLiterals pins the accepted range and the error of DeserializeScalar.
func TestDeserializeScalarLiterals(t *testing.T) {
	const (
		rangeError  = "parameter data is invalid: scalar value exceeds group order: deserialization failed"
		lengthError = "parameter data is invalid: invalid scalar encoding length: deserialization failed"
	)
	tests := []struct {
		name    string
		in      string
		wantErr string
	}{
		{"0", hexZero, ""},
		{"1", hexOne, ""},
		{"order-1", hexOrderMinusOne, ""},
		{"order", hexOrder, rangeError},
		{"order+1", hexOrderPlusOne, rangeError},
		{"2^256-1", hexMax, rangeError},
		{"empty", "", lengthError},
		{"31 bytes", hexOne[2:], lengthError},
		{"33 bytes", "00" + hexOne, lengthError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewGroup().DeserializeScalar(mustDecodeHex(t, tt.in))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("DeserializeScalar failed: %v", err)
				}
				checkScalarHex(t, "DeserializeScalar", got, tt.in)
				return
			}
			if got != nil {
				t.Errorf("DeserializeScalar returned %v with an error", got)
			}
			if !errors.Is(err, frost.ErrDeserializationFailed) || err.Error() != tt.wantErr {
				t.Errorf("error = %v, want %s", err, tt.wantErr)
			}
		})
	}
}

// TestNewScalarFromBigIntLiterals pins the reduction of NewScalarFromBigInt.
func TestNewScalarFromBigIntLiterals(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"0", hexZero, hexZero},
		{"1", hexOne, hexOne},
		{"order-1", hexOrderMinusOne, hexOrderMinusOne},
		{"order", hexOrder, hexZero},
		{"order+1", hexOrderPlusOne, hexOne},
		{"2^256-1", hexMax, "00000000ffffffff00000000000000004319055258e8617b0c46353d039cdaae"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value := new(big.Int).SetBytes(mustDecodeHex(t, tt.in))
			checkScalarHex(t, "NewScalarFromBigInt", NewScalarFromBigInt(value), tt.want)
		})
	}
}
