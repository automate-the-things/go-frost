package rfc_test

import (
	"bytes"
	"crypto/sha512"
	"math"
	"slices"
	"testing"
	"time"
)

// timedClass is one input class of a timing test: the sample it fills and the operation timed for iteration i.
type timedClass struct {
	sample *timingSample
	op     func(i int)
}

// measureAlternating adds minSampleSize measurements to every class. Each iteration
// calls read once, untimed, to load the operands, then times every class once. The
// class timed first moves on by one per iteration.
func measureAlternating(read func(i int), classes ...timedClass) {
	for i := 0; i < minSampleSize; i++ {
		read(i)
		for k := range classes {
			class := classes[(i+k)%len(classes)]
			start := time.Now()
			class.op(i)
			elapsed := time.Since(start)
			class.sample.measurements = append(class.sample.measurements, elapsed)
		}
	}
}

// earlyExitEqual compares the SHA-512 digests of a and b block by block and returns at
// the first difference, so its run time depends on the input.
func earlyExitEqual(a, b []byte) bool {
	const blockSize = 4096
	for len(a) >= blockSize && len(b) >= blockSize {
		if sha512.Sum512(a[:blockSize]) != sha512.Sum512(b[:blockSize]) {
			return false
		}
		a, b = a[blockSize:], b[blockSize:]
	}
	return bytes.Equal(a, b)
}

// TestAlternatingTimingOrder checks that every class is timed in every position and that read runs first.
func TestAlternatingTimingOrder(t *testing.T) {
	var calls []string
	record := func(name string) func(int) {
		return func(i int) {
			if i < 3 {
				calls = append(calls, name)
			}
		}
	}
	a, b, c := &timingSample{name: "a"}, &timingSample{name: "b"}, &timingSample{name: "c"}

	measureAlternating(record("read"),
		timedClass{a, record("a")}, timedClass{b, record("b")}, timedClass{c, record("c")})

	want := []string{"read", "a", "b", "c", "read", "b", "c", "a", "read", "c", "a", "b"}
	if !slices.Equal(calls, want) {
		t.Errorf("call order = %v, want %v", calls, want)
	}
	for _, s := range []*timingSample{a, b, c} {
		if len(s.measurements) != minSampleSize {
			t.Errorf("class %s has %d measurements, want %d", s.name, len(s.measurements), minSampleSize)
		}
	}
}

// TestAlternatingTimingDetectsEarlyExit checks that a comparison with an early exit exceeds tTestThreshold.
func TestAlternatingTimingDetectsEarlyExit(t *testing.T) {
	const inputSize = 64 * 1024

	base := make([]byte, inputSize)
	equal := make([]byte, inputSize)
	unequal := make([]byte, inputSize)
	unequal[0] = 1

	for i := 0; i < warmupIterations; i++ {
		earlyExitEqual(base, equal)
		earlyExitEqual(base, unequal)
	}

	equalSample := &timingSample{name: "equal bytes"}
	unequalSample := &timingSample{name: "unequal bytes"}
	wrong := 0

	measureAlternating(
		func(int) {
			if !earlyExitEqual(base, equal) || earlyExitEqual(base, unequal) {
				wrong++
			}
		},
		timedClass{equalSample, func(int) {
			if !earlyExitEqual(base, equal) {
				wrong++
			}
		}},
		timedClass{unequalSample, func(int) {
			if earlyExitEqual(base, unequal) {
				wrong++
			}
		}},
	)
	if wrong != 0 {
		t.Fatalf("%d comparisons returned the wrong result", wrong)
	}

	tStat := welchTTest(equalSample, unequalSample)
	t.Logf("Early-exit comparison: equal mean=%.2fns, unequal mean=%.2fns, t-statistic: %.4f (threshold: %.1f)",
		equalSample.mean(), unequalSample.mean(), tStat, tTestThreshold)

	if math.Abs(tStat) <= tTestThreshold {
		t.Errorf("early exit not detected: |t|=%.4f <= %.1f", math.Abs(tStat), tTestThreshold)
	}
}
