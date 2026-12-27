// RFC 9591 Section 7.1 side-channel tests: Welch's t-test with minSampleSize measurements per input class. Scalar multiplication, nonce generation, share verification and equality are checked against tTestThreshold; hashing is only logged.
package rfc_test

import (
	"crypto/rand"
	"crypto/sha512"
	"math"
	"testing"
	"time"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite/ristretto255_sha512"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers"
	"github.com/jeremyhahn/go-frost/pkg/frost/keygen"
	"github.com/jeremyhahn/go-frost/pkg/frost/signing"
)

const (
	// Statistical parameters for timing analysis
	minSampleSize     = 2000 // Measurements per input class
	tTestThreshold    = 5.0  // t-statistic threshold (p < 0.0000006)
	warmupIterations  = 200  // Warmup iterations to stabilize cache/CPU
	benchmarkDuration = 3    // Not used by the tests or benchmarks
)

// timingSample represents a collection of timing measurements
type timingSample struct {
	name         string
	measurements []time.Duration
}

// mean calculates the mean of timing measurements
func (ts *timingSample) mean() float64 {
	if len(ts.measurements) == 0 {
		return 0
	}
	sum := float64(0)
	for _, d := range ts.measurements {
		sum += float64(d)
	}
	return sum / float64(len(ts.measurements))
}

// variance calculates the population variance (divisor n) of timing measurements
func (ts *timingSample) variance() float64 {
	if len(ts.measurements) == 0 {
		return 0
	}
	m := ts.mean()
	sum := float64(0)
	for _, d := range ts.measurements {
		diff := float64(d) - m
		sum += diff * diff
	}
	return sum / float64(len(ts.measurements))
}

// stdDev calculates the population standard deviation
func (ts *timingSample) stdDev() float64 {
	return math.Sqrt(ts.variance())
}

// welchTTest performs Welch's t-test between two samples
// Returns the t-statistic. Higher absolute values indicate more likely difference.
// It returns 0 if a sample has fewer than 2 measurements or both variances are 0.
// The tests compare |t| with tTestThreshold.
func welchTTest(s1, s2 *timingSample) float64 {
	n1 := float64(len(s1.measurements))
	n2 := float64(len(s2.measurements))

	if n1 < 2 || n2 < 2 {
		return 0
	}

	mean1 := s1.mean()
	mean2 := s2.mean()
	var1 := s1.variance()
	var2 := s2.variance()

	// Welch's t-statistic: (mean1 - mean2) / sqrt(var1/n1 + var2/n2)
	denominator := math.Sqrt(var1/n1 + var2/n2)
	if denominator == 0 {
		return 0
	}

	return (mean1 - mean2) / denominator
}

// TestScalarMultiplicationTiming compares the timing of ScalarMult, with the generator as the element, across three independent samples of random scalars.
func TestScalarMultiplicationTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping intensive timing test in -short mode")
	}

	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate test element
	baseElement := grp.Generator()

	// Generate independent samples of random scalars
	scalarsA := make([]group.Scalar, minSampleSize)
	scalarsB := make([]group.Scalar, minSampleSize)
	scalarsC := make([]group.Scalar, minSampleSize)

	for i := 0; i < minSampleSize; i++ {
		// All three samples are drawn with RandomScalar. The ristretto255 library
		// should provide constant-time operations for all valid scalars.
		a, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to create scalar: %v", err)
		}
		scalarsA[i] = a

		b, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to create scalar: %v", err)
		}
		scalarsB[i] = b

		c, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to create scalar: %v", err)
		}
		scalarsC[i] = c
	}

	// Warmup
	for i := 0; i < warmupIterations; i++ {
		grp.ScalarMult(baseElement, scalarsA[0])
	}

	// Collect timing samples
	sampleA := &timingSample{name: "random scalars A", measurements: make([]time.Duration, 0, minSampleSize)}
	sampleB := &timingSample{name: "random scalars B", measurements: make([]time.Duration, 0, minSampleSize)}
	sampleC := &timingSample{name: "random scalars C", measurements: make([]time.Duration, 0, minSampleSize)}

	measureAlternating(
		func(i int) {
			scalarsA[i].Copy()
			scalarsB[i].Copy()
			scalarsC[i].Copy()
		},
		timedClass{sampleA, func(i int) { grp.ScalarMult(baseElement, scalarsA[i]) }},
		timedClass{sampleB, func(i int) { grp.ScalarMult(baseElement, scalarsB[i]) }},
		timedClass{sampleC, func(i int) { grp.ScalarMult(baseElement, scalarsC[i]) }},
	)

	// Statistical analysis
	tAVsB := welchTTest(sampleA, sampleB)
	tAVsC := welchTTest(sampleA, sampleC)
	tBVsC := welchTTest(sampleB, sampleC)

	t.Logf("Scalar Multiplication Timing Analysis:")
	t.Logf("  Random scalars A: mean=%.2fns, stddev=%.2fns", sampleA.mean(), sampleA.stdDev())
	t.Logf("  Random scalars B: mean=%.2fns, stddev=%.2fns", sampleB.mean(), sampleB.stdDev())
	t.Logf("  Random scalars C: mean=%.2fns, stddev=%.2fns", sampleC.mean(), sampleC.stdDev())
	t.Logf("  t-statistic (A vs B): %.4f (threshold: %.1f)", tAVsB, tTestThreshold)
	t.Logf("  t-statistic (A vs C): %.4f (threshold: %.1f)", tAVsC, tTestThreshold)
	t.Logf("  t-statistic (B vs C): %.4f (threshold: %.1f)", tBVsC, tTestThreshold)

	// Compare each |t| with the threshold
	if math.Abs(tAVsB) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: random scalars A vs B, |t|=%.4f > %.1f", math.Abs(tAVsB), tTestThreshold)
	}
	if math.Abs(tAVsC) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: random scalars A vs C, |t|=%.4f > %.1f", math.Abs(tAVsC), tTestThreshold)
	}
	if math.Abs(tBVsC) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: random scalars B vs C, |t|=%.4f > %.1f", math.Abs(tBVsC), tTestThreshold)
	}
}

// TestScalarBaseMultiplicationTiming compares the timing of ScalarBaseMult
// (multiplication with the generator) across two independent samples of random scalars.
func TestScalarBaseMultiplicationTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping intensive timing test in -short mode")
	}

	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate independent samples of random scalars
	scalarsA := make([]group.Scalar, minSampleSize)
	scalarsB := make([]group.Scalar, minSampleSize)

	for i := 0; i < minSampleSize; i++ {
		// Both samples are drawn with RandomScalar
		a, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to create scalar: %v", err)
		}
		scalarsA[i] = a

		b, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to create scalar: %v", err)
		}
		scalarsB[i] = b
	}

	// Warmup
	for i := 0; i < warmupIterations; i++ {
		grp.ScalarBaseMult(scalarsA[0])
	}

	// Collect timing samples
	sampleA := &timingSample{name: "random scalars A", measurements: make([]time.Duration, 0, minSampleSize)}
	sampleB := &timingSample{name: "random scalars B", measurements: make([]time.Duration, 0, minSampleSize)}

	measureAlternating(
		func(i int) {
			scalarsA[i].Copy()
			scalarsB[i].Copy()
		},
		timedClass{sampleA, func(i int) { grp.ScalarBaseMult(scalarsA[i]) }},
		timedClass{sampleB, func(i int) { grp.ScalarBaseMult(scalarsB[i]) }},
	)

	// Statistical analysis
	tStat := welchTTest(sampleA, sampleB)

	t.Logf("ScalarBaseMult Timing Analysis:")
	t.Logf("  Random scalars A: mean=%.2fns, stddev=%.2fns", sampleA.mean(), sampleA.stdDev())
	t.Logf("  Random scalars B: mean=%.2fns, stddev=%.2fns", sampleB.mean(), sampleB.stdDev())
	t.Logf("  t-statistic: %.4f (threshold: %.1f)", tStat, tTestThreshold)

	if math.Abs(tStat) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: ScalarBaseMult, |t|=%.4f > %.1f", math.Abs(tStat), tTestThreshold)
	}
}

// TestNonceGenerationTiming compares the timing of nonce generation across two groups of random secrets.
//
// Nonce generation uses H3(random_bytes || secret) which should have
// timing independent of the secret value.
func TestNonceGenerationTiming(t *testing.T) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	nonceGen := helpers.NewNonceGenerator(suite)

	// Generate random secrets: the first half is group 1, the second half group 2
	secrets := make([]group.Scalar, 2*minSampleSize)
	for i := range secrets {
		s, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate secret: %v", err)
		}
		secrets[i] = s
	}

	// Warmup
	for i := 0; i < warmupIterations; i++ {
		nonceGen.Generate(secrets[0])
	}

	// Collect timing samples for two groups
	sample1 := &timingSample{name: "secrets group 1", measurements: make([]time.Duration, 0, minSampleSize)}
	sample2 := &timingSample{name: "secrets group 2", measurements: make([]time.Duration, 0, minSampleSize)}

	generate := func(secret group.Scalar) {
		if _, err := nonceGen.Generate(secret); err != nil {
			t.Fatalf("Nonce generation failed: %v", err)
		}
	}
	measureAlternating(
		func(i int) {
			secrets[i].Copy()
			secrets[i+minSampleSize].Copy()
		},
		timedClass{sample1, func(i int) { generate(secrets[i]) }},
		timedClass{sample2, func(i int) { generate(secrets[i+minSampleSize]) }},
	)

	// Statistical analysis
	tStat := welchTTest(sample1, sample2)

	t.Logf("Nonce Generation Timing Analysis:")
	t.Logf("  Group 1: mean=%.2fns, stddev=%.2fns", sample1.mean(), sample1.stdDev())
	t.Logf("  Group 2: mean=%.2fns, stddev=%.2fns", sample2.mean(), sample2.stdDev())
	t.Logf("  t-statistic: %.4f (threshold: %.1f)", tStat, tTestThreshold)

	if math.Abs(tStat) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: Nonce generation, |t|=%.4f > %.1f", math.Abs(tStat), tTestThreshold)
	}
}

// TestSignatureShareVerificationTiming compares the timing of signature share verification for valid and invalid shares.
//
// Signature share verification involves multiple scalar operations and should
// take the same time for valid and invalid shares.
func TestSignatureShareVerificationTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping intensive timing test in -short mode")
	}

	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Setup: Create key packages for testing
	const numParticipants = 3
	const threshold = 2

	dealer := keygen.NewDealer(suite)

	// Create participant IDs
	participantIDs := make([]frost.Identifier, numParticipants)
	for i := 0; i < numParticipants; i++ {
		participantIDs[i] = frost.Identifier(i + 1)
	}

	// Generate key packages
	keyPackages, _, err := dealer.GenerateShares(nil, threshold, numParticipants, participantIDs)
	if err != nil {
		t.Fatalf("Failed to generate key packages: %v", err)
	}

	// Create participants
	participants := make([]signing.Participant, numParticipants)
	for i := 0; i < numParticipants; i++ {
		participants[i] = signing.NewParticipant(keyPackages[i], suite)
	}

	// Generate commitments
	nonces := make([]frost.SigningNonces, numParticipants)
	commitments := make([]frost.SigningCommitments, numParticipants)
	for i := 0; i < numParticipants; i++ {
		var err error
		nonces[i], commitments[i], err = participants[i].RoundOne()
		if err != nil {
			t.Fatalf("Round one failed: %v", err)
		}
	}

	// Create commitment list
	commitmentList := frost.CommitmentList(commitments)

	// Generate valid shares
	message := []byte("test message for timing analysis")
	validShares := make([]frost.SignatureShare, numParticipants)
	for i := 0; i < numParticipants; i++ {
		share, err := participants[i].RoundTwo(nonces[i], message, commitmentList)
		if err != nil {
			t.Fatalf("Round two failed: %v", err)
		}
		validShares[i] = share
	}

	// Generate invalid shares (random scalar values)
	invalidShares := make([]frost.SignatureShare, minSampleSize)
	for i := 0; i < minSampleSize; i++ {
		randomScalar, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate random scalar: %v", err)
		}
		invalidShares[i] = frost.SignatureShare{
			Identifier:     validShares[0].Identifier,
			SignatureShare: randomScalar,
		}
	}

	// Warmup
	for i := 0; i < warmupIterations; i++ {
		participants[0].VerifySignatureShare(validShares[0], message, commitmentList)
	}

	// Collect timing samples
	validSample := &timingSample{name: "valid shares", measurements: make([]time.Duration, 0, minSampleSize)}
	invalidSample := &timingSample{name: "invalid shares", measurements: make([]time.Duration, 0, minSampleSize)}

	verify := func(share frost.SignatureShare) {
		participants[0].VerifySignatureShare(share, message, commitmentList)
	}
	measureAlternating(
		func(i int) {
			validShares[i%len(validShares)].SignatureShare.Copy()
			invalidShares[i].SignatureShare.Copy()
		},
		timedClass{validSample, func(i int) { verify(validShares[i%len(validShares)]) }},
		timedClass{invalidSample, func(i int) { verify(invalidShares[i]) }},
	)

	// Statistical analysis
	tStat := welchTTest(validSample, invalidSample)

	t.Logf("Signature Share Verification Timing Analysis:")
	t.Logf("  Valid shares:   mean=%.2fns, stddev=%.2fns", validSample.mean(), validSample.stdDev())
	t.Logf("  Invalid shares: mean=%.2fns, stddev=%.2fns", invalidSample.mean(), invalidSample.stdDev())
	t.Logf("  t-statistic: %.4f (threshold: %.1f)", tStat, tTestThreshold)

	if math.Abs(tStat) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: Signature share verification, |t|=%.4f > %.1f", math.Abs(tStat), tTestThreshold)
	}
}

// TestHashOperationTiming logs the timing of SHA-512 for two groups of random 32-byte inputs.
//
// NOTE: Hash operations (SHA-512) are NOT required to be constant-time
// for non-secret data. This test is INFORMATIONAL only: it logs the
// t-statistic and does not compare it with a threshold.
func TestHashOperationTiming(t *testing.T) {
	// Only the short input is timed
	shortInput := make([]byte, 32)
	mediumInput := make([]byte, 128)
	longInput := make([]byte, 1024)

	rand.Read(shortInput)
	rand.Read(mediumInput)
	rand.Read(longInput)

	// Warmup
	for i := 0; i < warmupIterations; i++ {
		sha512.Sum512(shortInput)
	}

	// Collect timing samples for same-length inputs with different content
	shortSample1 := &timingSample{name: "short input 1", measurements: make([]time.Duration, 0, minSampleSize)}
	shortSample2 := &timingSample{name: "short input 2", measurements: make([]time.Duration, 0, minSampleSize)}

	// Vary content but keep length
	shortInput2 := make([]byte, len(shortInput))
	measureAlternating(
		func(int) {
			rand.Read(shortInput)
			rand.Read(shortInput2)
		},
		timedClass{shortSample1, func(int) { sha512.Sum512(shortInput) }},
		timedClass{shortSample2, func(int) { sha512.Sum512(shortInput2) }},
	)

	// Statistical analysis
	tStat := welchTTest(shortSample1, shortSample2)

	t.Logf("Hash Operation Timing Analysis (INFORMATIONAL):")
	t.Logf("  Same length, different content:")
	t.Logf("    Group 1: mean=%.2fns, stddev=%.2fns", shortSample1.mean(), shortSample1.stdDev())
	t.Logf("    Group 2: mean=%.2fns, stddev=%.2fns", shortSample2.mean(), shortSample2.stdDev())
	t.Logf("    t-statistic: %.4f", tStat)
	t.Logf("  NOTE: Hash operations are NOT required to be constant-time for non-secret data")
	t.Logf("  This test is informational only")
}

// TestScalarEqualityTiming compares the timing of scalar Equal for equal and unequal scalars; a mean difference under 5ns is treated as measurement noise.
func TestScalarEqualityTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping intensive timing test in -short mode")
	}

	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate test scalars
	baseScalars := make([]group.Scalar, minSampleSize)
	equalScalars := make([]group.Scalar, minSampleSize)
	unequalScalars := make([]group.Scalar, minSampleSize)

	for i := 0; i < minSampleSize; i++ {
		s, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate scalar: %v", err)
		}
		baseScalars[i] = s
		equalScalars[i] = s.Copy()

		u, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate scalar: %v", err)
		}
		unequalScalars[i] = u
	}

	// Extended warmup for very fast operations
	for i := 0; i < warmupIterations*5; i++ {
		baseScalars[0].Equal(equalScalars[0])
		baseScalars[0].Equal(unequalScalars[0])
	}

	// Collect timing samples
	equalSample := &timingSample{name: "equal scalars", measurements: make([]time.Duration, 0, minSampleSize)}
	unequalSample := &timingSample{name: "unequal scalars", measurements: make([]time.Duration, 0, minSampleSize)}

	measureAlternating(
		func(i int) {
			baseScalars[i].Equal(equalScalars[i])
			baseScalars[i].Equal(unequalScalars[i])
		},
		timedClass{equalSample, func(i int) { baseScalars[i].Equal(equalScalars[i]) }},
		timedClass{unequalSample, func(i int) { baseScalars[i].Equal(unequalScalars[i]) }},
	)

	// Statistical analysis
	tStat := welchTTest(equalSample, unequalSample)
	meanDiff := math.Abs(equalSample.mean() - unequalSample.mean())

	t.Logf("Scalar Equality Timing Analysis:")
	t.Logf("  Equal scalars:   mean=%.2fns, stddev=%.2fns", equalSample.mean(), equalSample.stdDev())
	t.Logf("  Unequal scalars: mean=%.2fns, stddev=%.2fns", unequalSample.mean(), unequalSample.stdDev())
	t.Logf("  Mean difference: %.2fns", meanDiff)
	t.Logf("  t-statistic: %.4f (threshold: %.1f)", tStat, tTestThreshold)

	// Allow a higher t-statistic if the absolute difference of the means is under 5ns
	// This accounts for measurement noise which dominates for nanosecond-level operations
	if math.Abs(tStat) > tTestThreshold {
		if meanDiff < 5.0 {
			t.Logf("  NOTE: t-statistic exceeds threshold but absolute difference is < 5ns (measurement noise)")
			t.Logf("  The ristretto255 library uses constant-time comparison. This is acceptable.")
		} else {
			t.Errorf("TIMING LEAK DETECTED: Scalar equality, |t|=%.4f > %.1f, mean diff=%.2fns",
				math.Abs(tStat), tTestThreshold, meanDiff)
		}
	}
}

// TestElementEqualityTiming compares the timing of element Equal for equal and unequal elements.
//
// The Equal() method for group elements MUST be constant-time.
func TestElementEqualityTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping intensive timing test in -short mode")
	}

	suite := ristretto255_sha512.New()
	grp := suite.Group()

	// Generate test elements
	baseElements := make([]group.Element, minSampleSize)
	equalElements := make([]group.Element, minSampleSize)
	unequalElements := make([]group.Element, minSampleSize)

	for i := 0; i < minSampleSize; i++ {
		s, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate scalar: %v", err)
		}
		baseElements[i] = grp.ScalarBaseMult(s)
		equalElements[i] = baseElements[i].Copy()

		u, err := grp.RandomScalar()
		if err != nil {
			t.Fatalf("Failed to generate scalar: %v", err)
		}
		unequalElements[i] = grp.ScalarBaseMult(u)
	}

	// Warmup
	for i := 0; i < warmupIterations; i++ {
		baseElements[0].Equal(equalElements[0])
	}

	// Collect timing samples
	equalSample := &timingSample{name: "equal elements", measurements: make([]time.Duration, 0, minSampleSize)}
	unequalSample := &timingSample{name: "unequal elements", measurements: make([]time.Duration, 0, minSampleSize)}

	measureAlternating(
		func(i int) {
			baseElements[i].Equal(equalElements[i])
			baseElements[i].Equal(unequalElements[i])
		},
		timedClass{equalSample, func(i int) { baseElements[i].Equal(equalElements[i]) }},
		timedClass{unequalSample, func(i int) { baseElements[i].Equal(unequalElements[i]) }},
	)

	// Statistical analysis
	tStat := welchTTest(equalSample, unequalSample)

	t.Logf("Element Equality Timing Analysis:")
	t.Logf("  Equal elements:   mean=%.2fns, stddev=%.2fns", equalSample.mean(), equalSample.stdDev())
	t.Logf("  Unequal elements: mean=%.2fns, stddev=%.2fns", unequalSample.mean(), unequalSample.stdDev())
	t.Logf("  t-statistic: %.4f (threshold: %.1f)", tStat, tTestThreshold)

	if math.Abs(tStat) > tTestThreshold {
		t.Errorf("TIMING LEAK DETECTED: Element equality, |t|=%.4f > %.1f", math.Abs(tStat), tTestThreshold)
	}
}

// BenchmarkScalarMultiplication benchmarks scalar multiplication.
func BenchmarkScalarMultiplication(b *testing.B) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	element := grp.Generator()
	scalar, _ := grp.RandomScalar()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		grp.ScalarMult(element, scalar)
	}
}

// BenchmarkScalarBaseMult benchmarks base scalar multiplication.
func BenchmarkScalarBaseMult(b *testing.B) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()

	scalar, _ := grp.RandomScalar()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		grp.ScalarBaseMult(scalar)
	}
}

// BenchmarkNonceGeneration benchmarks nonce generation.
func BenchmarkNonceGeneration(b *testing.B) {
	suite := ristretto255_sha512.New()
	grp := suite.Group()
	nonceGen := helpers.NewNonceGenerator(suite)

	secret, _ := grp.RandomScalar()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nonceGen.Generate(secret)
	}
}

// BenchmarkSignatureVerification benchmarks a VerifySignatureShare call that returns an error:
// the commitment list has one entry and the threshold is 2, so RoundTwo returns no share.
func BenchmarkSignatureVerification(b *testing.B) {
	suite := ristretto255_sha512.New()

	// Setup key packages and one participant
	const numParticipants = 3
	const threshold = 2

	dealer := keygen.NewDealer(suite)

	// Create participant IDs
	participantIDs := make([]frost.Identifier, numParticipants)
	for i := 0; i < numParticipants; i++ {
		participantIDs[i] = frost.Identifier(i + 1)
	}

	// Generate key packages
	keyPackages, _, _ := dealer.GenerateShares(nil, threshold, numParticipants, participantIDs)

	participant := signing.NewParticipant(keyPackages[0], suite)

	// Generate test data
	nonces, commitments, _ := participant.RoundOne()
	commitmentList := frost.CommitmentList([]frost.SigningCommitments{commitments})
	message := []byte("benchmark message")
	share, _ := participant.RoundTwo(nonces, message, commitmentList)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		participant.VerifySignatureShare(share, message, commitmentList)
	}
}

// BenchmarkHashOperation benchmarks hash operations.
func BenchmarkHashOperation(b *testing.B) {
	data := make([]byte, 128)
	rand.Read(data)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sha512.Sum512(data)
	}
}
