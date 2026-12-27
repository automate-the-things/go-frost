package keygen

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
)

// mockScalar implements group.Scalar for testing
type mockScalar struct {
	value *big.Int
	order *big.Int
}

func newMockScalar(value int64, order *big.Int) *mockScalar {
	v := big.NewInt(value)
	v.Mod(v, order)
	return &mockScalar{value: v, order: order}
}

func newMockScalarFromBig(value *big.Int, order *big.Int) *mockScalar {
	v := new(big.Int).Set(value)
	v.Mod(v, order)
	return &mockScalar{value: v, order: order}
}

func (s *mockScalar) Add(other group.Scalar) group.Scalar {
	o := other.(*mockScalar)
	result := new(big.Int).Add(s.value, o.value)
	result.Mod(result, s.order)
	return &mockScalar{value: result, order: s.order}
}

func (s *mockScalar) Sub(other group.Scalar) group.Scalar {
	o := other.(*mockScalar)
	result := new(big.Int).Sub(s.value, o.value)
	result.Mod(result, s.order)
	return &mockScalar{value: result, order: s.order}
}

func (s *mockScalar) Mul(other group.Scalar) group.Scalar {
	o := other.(*mockScalar)
	result := new(big.Int).Mul(s.value, o.value)
	result.Mod(result, s.order)
	return &mockScalar{value: result, order: s.order}
}

func (s *mockScalar) Inv() (group.Scalar, error) {
	if s.IsZero() {
		return nil, fmt.Errorf("cannot invert zero scalar")
	}
	result := new(big.Int).ModInverse(s.value, s.order)
	if result == nil {
		return nil, fmt.Errorf("inverse does not exist")
	}
	return &mockScalar{value: result, order: s.order}, nil
}

func (s *mockScalar) Negate() group.Scalar {
	result := new(big.Int).Neg(s.value)
	result.Mod(result, s.order)
	return &mockScalar{value: result, order: s.order}
}

func (s *mockScalar) IsZero() bool {
	return s.value.Sign() == 0
}

func (s *mockScalar) Equal(other group.Scalar) bool {
	o := other.(*mockScalar)
	return s.value.Cmp(o.value) == 0
}

func (s *mockScalar) Bytes() []byte {
	bytes := s.value.Bytes()
	// Pad to 32 bytes (big-endian from big.Int)
	padded := make([]byte, 32)
	if len(bytes) < 32 {
		copy(padded[32-len(bytes):], bytes)
	} else {
		copy(padded, bytes)
	}
	// Reverse to little-endian to match ristretto255
	for i := 0; i < 16; i++ {
		padded[i], padded[31-i] = padded[31-i], padded[i]
	}
	return padded
}

func (s *mockScalar) Copy() group.Scalar {
	return &mockScalar{
		value: new(big.Int).Set(s.value),
		order: s.order,
	}
}

func (s *mockScalar) Compare(other group.Scalar) int {
	o := other.(*mockScalar)
	return s.value.Cmp(o.value)
}

func (s *mockScalar) Zeroize() {
	s.value.SetInt64(0)
}

// mockElement implements group.Element for testing
type mockElement struct {
	x     *big.Int
	y     *big.Int
	order *big.Int
}

func newMockElement(x, y int64, order *big.Int) *mockElement {
	return &mockElement{
		x:     big.NewInt(x),
		y:     big.NewInt(y),
		order: order,
	}
}

func (e *mockElement) Add(other group.Element) group.Element {
	o := other.(*mockElement)
	return &mockElement{
		x:     new(big.Int).Add(e.x, o.x),
		y:     new(big.Int).Add(e.y, o.y),
		order: e.order,
	}
}

func (e *mockElement) Negate() group.Element {
	return &mockElement{
		x:     new(big.Int).Neg(e.x),
		y:     new(big.Int).Neg(e.y),
		order: e.order,
	}
}

func (e *mockElement) IsIdentity() bool {
	return e.x.Sign() == 0 && e.y.Sign() == 0
}

func (e *mockElement) Equal(other group.Element) bool {
	o := other.(*mockElement)
	return e.x.Cmp(o.x) == 0 && e.y.Cmp(o.y) == 0
}

func (e *mockElement) Bytes() []byte {
	xBytes := e.x.Bytes()
	yBytes := e.y.Bytes()
	result := make([]byte, 64)
	copy(result[32-len(xBytes):32], xBytes)
	copy(result[64-len(yBytes):64], yBytes)
	return result
}

func (e *mockElement) Copy() group.Element {
	return &mockElement{
		x:     new(big.Int).Set(e.x),
		y:     new(big.Int).Set(e.y),
		order: e.order,
	}
}

// mockGroup implements group.Group for testing
type mockGroup struct {
	order     *big.Int
	generator *mockElement
}

func newMockGroup() *mockGroup {
	// Use a larger prime to avoid probabilistic test failures
	// when polynomial evaluations happen to equal zero modulo order
	order := big.NewInt(104729) // Larger prime (10000th prime)
	return &mockGroup{
		order:     order,
		generator: newMockElement(3, 5, order),
	}
}

func (g *mockGroup) Order() []byte {
	return g.order.Bytes()
}

func (g *mockGroup) Cofactor() group.Scalar {
	return newMockScalar(1, g.order)
}

func (g *mockGroup) Identity() group.Element {
	return newMockElement(0, 0, g.order)
}

func (g *mockGroup) Generator() group.Element {
	return g.generator.Copy()
}

func (g *mockGroup) NewScalar() group.Scalar {
	return newMockScalar(0, g.order)
}

func (g *mockGroup) NewElement() group.Element {
	return g.Identity()
}

func (g *mockGroup) RandomScalar() (group.Scalar, error) {
	maxVal := new(big.Int).Sub(g.order, big.NewInt(1))
	n, err := rand.Int(rand.Reader, maxVal)
	if err != nil {
		return nil, err
	}
	n.Add(n, big.NewInt(1)) // Ensure non-zero
	return newMockScalarFromBig(n, g.order), nil
}

func (g *mockGroup) ScalarMult(element group.Element, scalar group.Scalar) group.Element {
	s := scalar.(*mockScalar)

	// Implement scalar multiplication as repeated addition
	// This is a simplified implementation for testing
	result := g.Identity()
	temp := element.Copy()

	// Get the scalar value
	scalarVal := new(big.Int).Set(s.value)

	for scalarVal.Sign() > 0 {
		if new(big.Int).And(scalarVal, big.NewInt(1)).Sign() > 0 {
			result = result.Add(temp)
		}
		temp = temp.Add(temp)
		scalarVal.Rsh(scalarVal, 1)
	}

	return result
}

func (g *mockGroup) ScalarBaseMult(scalar group.Scalar) group.Element {
	return g.ScalarMult(g.generator, scalar)
}

func (g *mockGroup) SerializeElement(element group.Element) ([]byte, error) {
	if element.IsIdentity() {
		return nil, fmt.Errorf("cannot serialize identity element")
	}
	return element.Bytes(), nil
}

func (g *mockGroup) DeserializeElement(data []byte) (group.Element, error) {
	if len(data) != 64 {
		return nil, fmt.Errorf("invalid element encoding length")
	}
	x := new(big.Int).SetBytes(data[:32])
	y := new(big.Int).SetBytes(data[32:])
	elem := &mockElement{x: x, y: y, order: g.order}
	if elem.IsIdentity() {
		return nil, fmt.Errorf("deserialized identity element")
	}
	return elem, nil
}

func (g *mockGroup) SerializeScalar(scalar group.Scalar) []byte {
	return scalar.Bytes()
}

func (g *mockGroup) DeserializeScalar(data []byte) (group.Scalar, error) {
	if len(data) != 32 {
		return nil, fmt.Errorf("invalid scalar encoding length")
	}
	// Interpret bytes as little-endian to match ristretto255
	reversed := make([]byte, len(data))
	for i := 0; i < len(data); i++ {
		reversed[i] = data[len(data)-1-i]
	}
	value := new(big.Int).SetBytes(reversed)
	// Reduce modulo order instead of rejecting (mocks use small orders for testing)
	value.Mod(value, g.order)
	return newMockScalarFromBig(value, g.order), nil
}

func (g *mockGroup) ElementLength() int {
	return 64
}

func (g *mockGroup) ScalarLength() int {
	return 32
}

func (g *mockGroup) Name() string {
	return "mock-group"
}

func (g *mockGroup) ByteOrder() group.ByteOrder {
	return group.LittleEndian
}

// Helper function to create participant identifiers
func createParticipantIDs(count int) []frost.Identifier {
	ids := make([]frost.Identifier, count)
	for i := 0; i < count; i++ {
		ids[i] = frost.Identifier(i + 1)
	}
	return ids
}

// TestMockScalar_Inv tests the Inv method of mockScalar
func TestMockScalar_Inv(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value       int64
		expectError bool
		description string
	}{
		{
			name:        "invert non-zero scalar",
			value:       5,
			expectError: false,
			description: "non-zero scalar should have an inverse",
		},
		{
			name:        "invert zero scalar",
			value:       0,
			expectError: true,
			description: "zero scalar should return error",
		},
		{
			name:        "invert one",
			value:       1,
			expectError: false,
			description: "inverse of 1 should be 1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newMockScalar(tt.value, grp.order)
			inv, err := s.Inv()

			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, inv)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, inv)

				// Verify s * s^-1 = 1
				product := s.Mul(inv)
				assert.True(t, product.Equal(newMockScalar(1, grp.order)))
			}
		})
	}
}

// TestMockScalar_Negate tests the Negate method of mockScalar
func TestMockScalar_Negate(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value       int64
		description string
	}{
		{
			name:        "negate positive scalar",
			value:       5,
			description: "negation of positive scalar should be negative modulo order",
		},
		{
			name:        "negate zero",
			value:       0,
			description: "negation of zero should be zero",
		},
		{
			name:        "negate negative scalar",
			value:       -3,
			description: "negation of negative scalar should be positive modulo order",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newMockScalar(tt.value, grp.order)
			negated := s.Negate()

			// Verify s + (-s) = 0
			sum := s.Add(negated)
			assert.True(t, sum.IsZero())
		})
	}
}

// TestMockScalar_Bytes tests the Bytes method of mockScalar
func TestMockScalar_Bytes(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value       int64
		description string
	}{
		{
			name:        "zero scalar bytes",
			value:       0,
			description: "zero scalar should produce 32 zero bytes",
		},
		{
			name:        "small positive scalar bytes",
			value:       42,
			description: "small scalar should be encoded in 32 bytes",
		},
		{
			name:        "large scalar bytes",
			value:       12345,
			description: "larger scalar should be encoded in 32 bytes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newMockScalar(tt.value, grp.order)
			bytes := s.Bytes()

			assert.Equal(t, 32, len(bytes))

			// Verify bytes can round-trip
			deserialized, err := grp.DeserializeScalar(bytes)
			assert.NoError(t, err)
			assert.True(t, s.Equal(deserialized))
		})
	}
}

// TestMockScalar_Compare tests the Compare method of mockScalar
func TestMockScalar_Compare(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value1      int64
		value2      int64
		expected    int
		description string
	}{
		{
			name:        "equal scalars",
			value1:      5,
			value2:      5,
			expected:    0,
			description: "equal scalars should compare equal",
		},
		{
			name:        "first scalar greater",
			value1:      10,
			value2:      5,
			expected:    1,
			description: "greater scalar should compare as 1",
		},
		{
			name:        "first scalar less",
			value1:      3,
			value2:      7,
			expected:    -1,
			description: "lesser scalar should compare as -1",
		},
		{
			name:        "zero vs non-zero",
			value1:      0,
			value2:      1,
			expected:    -1,
			description: "zero should be less than non-zero",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s1 := newMockScalar(tt.value1, grp.order)
			s2 := newMockScalar(tt.value2, grp.order)

			result := s1.Compare(s2)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestMockElement_Negate tests the Negate method of mockElement
func TestMockElement_Negate(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		x           int64
		y           int64
		description string
	}{
		{
			name:        "negate non-identity element",
			x:           3,
			y:           5,
			description: "negation should flip both coordinates",
		},
		{
			name:        "negate identity element",
			x:           0,
			y:           0,
			description: "negation of identity should be identity",
		},
		{
			name:        "negate element with negative coordinates",
			x:           -2,
			y:           -4,
			description: "negation should handle negative coordinates",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newMockElement(tt.x, tt.y, grp.order)
			negated := e.Negate()

			// Verify e + (-e) = identity
			sum := e.Add(negated)
			assert.True(t, sum.IsIdentity())
		})
	}
}

// TestMockElement_Bytes tests the Bytes method of mockElement
func TestMockElement_Bytes(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		x           int64
		y           int64
		description string
	}{
		{
			name:        "identity element bytes",
			x:           0,
			y:           0,
			description: "identity element should produce 64 zero bytes",
		},
		{
			name:        "non-identity element bytes",
			x:           3,
			y:           5,
			description: "non-identity element should be encoded in 64 bytes",
		},
		{
			name:        "element with large coordinates",
			x:           123,
			y:           456,
			description: "element with larger coordinates should be encoded in 64 bytes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newMockElement(tt.x, tt.y, grp.order)
			bytes := e.Bytes()

			assert.Equal(t, 64, len(bytes))

			// For non-identity elements, verify round-trip
			if !e.IsIdentity() {
				deserialized, err := grp.DeserializeElement(bytes)
				assert.NoError(t, err)
				assert.True(t, e.Equal(deserialized))
			}
		})
	}
}

// TestMockGroup_Order tests the Order method of mockGroup
func TestMockGroup_Order(t *testing.T) {
	grp := newMockGroup()

	orderBytes := grp.Order()
	assert.NotNil(t, orderBytes)
	assert.Greater(t, len(orderBytes), 0)

	// Verify the order matches the expected value
	orderInt := new(big.Int).SetBytes(orderBytes)
	assert.Equal(t, grp.order.Int64(), orderInt.Int64())
}

// TestMockGroup_Generator tests the Generator method of mockGroup
func TestMockGroup_Generator(t *testing.T) {
	grp := newMockGroup()

	gen := grp.Generator()
	assert.NotNil(t, gen)
	assert.False(t, gen.IsIdentity())

	// Verify generator is a copy, not the same object
	gen2 := grp.Generator()
	assert.True(t, gen.Equal(gen2))
	assert.NotSame(t, gen, gen2)
}

// TestMockGroup_NewElement tests the NewElement method of mockGroup
func TestMockGroup_NewElement(t *testing.T) {
	grp := newMockGroup()

	elem := grp.NewElement()
	assert.NotNil(t, elem)
	assert.True(t, elem.IsIdentity())
}

// TestMockGroup_RandomScalar tests the RandomScalar method of mockGroup
func TestMockGroup_RandomScalar(t *testing.T) {
	grp := newMockGroup()

	// Test multiple random scalars
	for i := 0; i < 10; i++ {
		scalar, err := grp.RandomScalar()
		assert.NoError(t, err)
		assert.NotNil(t, scalar)
		assert.False(t, scalar.IsZero())

		// Verify scalar is within valid range
		scalarCopy := scalar.(*mockScalar)
		assert.True(t, scalarCopy.value.Cmp(big.NewInt(0)) > 0)
		assert.True(t, scalarCopy.value.Cmp(grp.order) < 0)
	}

	// Test randomness - collect several scalars and verify they're not all the same
	scalars := make([]int64, 20)
	for i := 0; i < 20; i++ {
		scalar, err := grp.RandomScalar()
		assert.NoError(t, err)
		scalars[i] = scalar.(*mockScalar).value.Int64()
	}

	// Check that we got at least 2 different values (probabilistically)
	unique := make(map[int64]bool)
	for _, s := range scalars {
		unique[s] = true
	}
	assert.Greater(t, len(unique), 1, "random scalars should produce different values")
}

// TestMockGroup_SerializeElement tests the SerializeElement method of mockGroup
func TestMockGroup_SerializeElement(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		x           int64
		y           int64
		expectError bool
		description string
	}{
		{
			name:        "serialize non-identity element",
			x:           3,
			y:           5,
			expectError: false,
			description: "non-identity element should serialize successfully",
		},
		{
			name:        "serialize identity element",
			x:           0,
			y:           0,
			expectError: true,
			description: "identity element should return error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			elem := newMockElement(tt.x, tt.y, grp.order)
			bytes, err := grp.SerializeElement(elem)

			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, bytes)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, 64, len(bytes))
			}
		})
	}
}

// TestMockGroup_DeserializeElement tests the DeserializeElement method of mockGroup
func TestMockGroup_DeserializeElement(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		setupBytes  func() []byte
		expectError bool
		description string
	}{
		{
			name: "deserialize valid non-identity element",
			setupBytes: func() []byte {
				elem := newMockElement(3, 5, grp.order)
				return elem.Bytes()
			},
			expectError: false,
			description: "valid non-identity element bytes should deserialize successfully",
		},
		{
			name: "deserialize identity element",
			setupBytes: func() []byte {
				return make([]byte, 64)
			},
			expectError: true,
			description: "identity element bytes should return error",
		},
		{
			name: "deserialize invalid length",
			setupBytes: func() []byte {
				return make([]byte, 32)
			},
			expectError: true,
			description: "invalid length should return error",
		},
		{
			name: "deserialize too long",
			setupBytes: func() []byte {
				return make([]byte, 128)
			},
			expectError: true,
			description: "too long bytes should return error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bytes := tt.setupBytes()
			elem, err := grp.DeserializeElement(bytes)

			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, elem)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, elem)
				assert.False(t, elem.IsIdentity())
			}
		})
	}
}

// TestMockGroup_SerializeScalar tests the SerializeScalar method of mockGroup
func TestMockGroup_SerializeScalar(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value       int64
		description string
	}{
		{
			name:        "serialize zero scalar",
			value:       0,
			description: "zero scalar should serialize to 32 bytes",
		},
		{
			name:        "serialize non-zero scalar",
			value:       42,
			description: "non-zero scalar should serialize to 32 bytes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scalar := newMockScalar(tt.value, grp.order)
			bytes := grp.SerializeScalar(scalar)

			assert.Equal(t, 32, len(bytes))
		})
	}
}

// TestMockGroup_DeserializeScalar tests the DeserializeScalar method of mockGroup
func TestMockGroup_DeserializeScalar(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		setupBytes  func() []byte
		expectError bool
		description string
	}{
		{
			name: "deserialize valid scalar",
			setupBytes: func() []byte {
				scalar := newMockScalar(42, grp.order)
				return scalar.Bytes()
			},
			expectError: false,
			description: "valid scalar bytes should deserialize successfully",
		},
		{
			name: "deserialize zero scalar",
			setupBytes: func() []byte {
				return make([]byte, 32)
			},
			expectError: false,
			description: "zero scalar bytes should deserialize successfully",
		},
		{
			name: "deserialize invalid length - too short",
			setupBytes: func() []byte {
				return make([]byte, 16)
			},
			expectError: true,
			description: "invalid length should return error",
		},
		{
			name: "deserialize invalid length - too long",
			setupBytes: func() []byte {
				return make([]byte, 64)
			},
			expectError: true,
			description: "too long bytes should return error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bytes := tt.setupBytes()
			scalar, err := grp.DeserializeScalar(bytes)

			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, scalar)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, scalar)
			}
		})
	}
}

// TestMockGroup_ElementLength tests the ElementLength method of mockGroup
func TestMockGroup_ElementLength(t *testing.T) {
	grp := newMockGroup()

	length := grp.ElementLength()
	assert.Equal(t, 64, length)
}

// TestMockGroup_Name tests the Name method of mockGroup
func TestMockGroup_Name(t *testing.T) {
	grp := newMockGroup()

	name := grp.Name()
	assert.Equal(t, "mock-group", name)
}

// TestCreateParticipantIDs tests the createParticipantIDs helper function
func TestCreateParticipantIDs(t *testing.T) {
	tests := []struct {
		name        string
		count       int
		description string
	}{
		{
			name:        "create single participant",
			count:       1,
			description: "should create one participant ID",
		},
		{
			name:        "create multiple participants",
			count:       5,
			description: "should create five participant IDs",
		},
		{
			name:        "create zero participants",
			count:       0,
			description: "should create empty slice",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ids := createParticipantIDs(tt.count)

			assert.Equal(t, tt.count, len(ids))

			// Verify IDs are sequential starting from 1
			for i := 0; i < tt.count; i++ {
				assert.Equal(t, i+1, int(ids[i]))
			}
		})
	}
}

// TestMockScalarFromBig tests the newMockScalarFromBig constructor
func TestMockScalarFromBig(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value       *big.Int
		description string
	}{
		{
			name:        "create from big int zero",
			value:       big.NewInt(0),
			description: "should create zero scalar",
		},
		{
			name:        "create from big int positive",
			value:       big.NewInt(42),
			description: "should create scalar with value 42",
		},
		{
			name:        "create from big int larger than order",
			value:       big.NewInt(200),
			description: "should reduce modulo order",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scalar := newMockScalarFromBig(tt.value, grp.order)

			assert.NotNil(t, scalar)
			assert.NotNil(t, scalar.value)

			// Verify value is reduced modulo order
			assert.True(t, scalar.value.Cmp(grp.order) < 0)
			assert.True(t, scalar.value.Cmp(big.NewInt(0)) >= 0)
		})
	}
}

// TestMockScalar_RoundTrip tests serialization round-trip
func TestMockScalar_RoundTrip(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		value       int64
		description string
	}{
		{
			name:        "round-trip zero",
			value:       0,
			description: "zero should round-trip correctly",
		},
		{
			name:        "round-trip small value",
			value:       42,
			description: "small value should round-trip correctly",
		},
		{
			name:        "round-trip larger value",
			value:       95,
			description: "value near order should round-trip correctly",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := newMockScalar(tt.value, grp.order)
			bytes := original.Bytes()
			restored, err := grp.DeserializeScalar(bytes)

			assert.NoError(t, err)
			assert.True(t, original.Equal(restored))
		})
	}
}

// TestMockElement_RoundTrip tests element serialization round-trip
func TestMockElement_RoundTrip(t *testing.T) {
	grp := newMockGroup()

	tests := []struct {
		name        string
		x           int64
		y           int64
		description string
	}{
		{
			name:        "round-trip small coordinates",
			x:           3,
			y:           5,
			description: "small coordinates should round-trip correctly",
		},
		{
			name:        "round-trip larger coordinates",
			x:           100,
			y:           200,
			description: "larger coordinates should round-trip correctly",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := newMockElement(tt.x, tt.y, grp.order)
			bytes, err := grp.SerializeElement(original)
			assert.NoError(t, err)

			restored, err := grp.DeserializeElement(bytes)
			assert.NoError(t, err)
			assert.True(t, original.Equal(restored))
		})
	}
}
