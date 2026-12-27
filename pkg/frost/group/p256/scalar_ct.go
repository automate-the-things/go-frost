// Package p256 provides constant-time P-256 scalar field arithmetic.
//
// This file implements constant-time modular arithmetic for the P-256 scalar field
// (integers modulo the group order n). All operations are designed to execute in
// constant time regardless of input values to prevent timing side-channel attacks.
//
// The implementation uses filippo.io/bigmod which provides constant-time arithmetic
// re-exported from Go's internal crypto/internal/fips140/bigmod package.
package p256

import (
	"filippo.io/bigmod"
)

// p256OrderBytes is the P-256 group order n in big-endian bytes.
// n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
var p256OrderBytes = []byte{
	0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
	0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
}

// p256Modulus is the precomputed modulus for constant-time operations.
var p256Modulus *bigmod.Modulus

func init() {
	var err error
	p256Modulus, err = bigmod.NewModulus(p256OrderBytes)
	if err != nil {
		// This panic is acceptable at init time - p256OrderBytes is a hardcoded constant.
		// A failure here indicates a bug in the FROST library or Go's bigmod package.
		panic("FROST library bug: failed to create P-256 modulus: " + err.Error())
	}
}

// copyNat creates a copy of a Nat by going through bytes.
func copyNat(src *bigmod.Nat) *bigmod.Nat {
	b := src.Bytes(p256Modulus)
	dst, _ := bigmod.NewNat().SetBytes(b, p256Modulus)
	return dst
}
