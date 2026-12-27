// Package suiteutil holds the code that the ciphersuites share.
package suiteutil

import (
	"crypto/sha256"
	"slices"
)

// DomainSeparate prepends the context string and domain tag to the data.
// Returns: contextString || domain || data
func DomainSeparate(contextString, domain string, data []byte) []byte {
	return slices.Concat([]byte(contextString), []byte(domain), data)
}

// ExpandMessageXMD implements RFC 9380 Section 5.3.1 expand_message_xmd for SHA-256 (b=32, s=64).
func ExpandMessageXMD(msg, dst []byte, lenInBytes int) []byte {
	const (
		bInBytes = 32 // SHA-256 output size
		sInBytes = 64 // SHA-256 input block size
	)

	// Step 1: ell = ceil(len_in_bytes / b_in_bytes)
	ell := (lenInBytes + bInBytes - 1) / bInBytes

	// Step 2: abort checks; internal calls never fail them, so an error is a library bug.
	if ell > 255 || len(dst) > 255 || lenInBytes > 65535 {
		panic("FROST library bug: expandMessageXMD called with invalid parameters")
	}

	// Step 3: DST_prime = DST || I2OSP(len(DST), 1)
	dstPrime := slices.Concat(dst, []byte{byte(len(dst))})

	// Step 4: Z_pad = I2OSP(0, s_in_bytes)
	zPad := make([]byte, sInBytes)

	// Step 5: l_i_b_str = I2OSP(len_in_bytes, 2)
	libStr := []byte{byte(lenInBytes >> 8), byte(lenInBytes)}

	// Step 6: msg_prime = Z_pad || msg || l_i_b_str || I2OSP(0, 1) || DST_prime
	msgPrime := make([]byte, 0, sInBytes+len(msg)+2+1+len(dstPrime))
	msgPrime = append(msgPrime, zPad...)
	msgPrime = append(msgPrime, msg...)
	msgPrime = append(msgPrime, libStr...)
	msgPrime = append(msgPrime, 0x00)
	msgPrime = append(msgPrime, dstPrime...)

	// Step 7: b_0 = H(msg_prime)
	b0Hash := sha256.Sum256(msgPrime)
	b0 := b0Hash[:]

	// Step 8: b_1 = H(b_0 || I2OSP(1, 1) || DST_prime)
	b1Input := make([]byte, 0, bInBytes+1+len(dstPrime))
	b1Input = append(b1Input, b0...)
	b1Input = append(b1Input, 0x01)
	b1Input = append(b1Input, dstPrime...)
	b1Hash := sha256.Sum256(b1Input)
	b1 := b1Hash[:]

	// Collect b values
	uniformBytes := make([]byte, 0, ell*bInBytes)
	uniformBytes = append(uniformBytes, b1...)

	// Step 9-10: for i in (2, ..., ell): b_i = H(strxor(b_0, b_(i-1)) || I2OSP(i, 1) || DST_prime)
	bPrev := b1
	for i := 2; i <= ell; i++ {
		// strxor(b_0, b_(i-1))
		xored := make([]byte, bInBytes)
		for j := 0; j < bInBytes; j++ {
			xored[j] = b0[j] ^ bPrev[j]
		}

		// H(strxor(b_0, b_(i-1)) || I2OSP(i, 1) || DST_prime)
		biInput := make([]byte, 0, bInBytes+1+len(dstPrime))
		biInput = append(biInput, xored...)
		biInput = append(biInput, byte(i))
		biInput = append(biInput, dstPrime...)
		biHash := sha256.Sum256(biInput)
		bi := biHash[:]

		uniformBytes = append(uniformBytes, bi...)
		bPrev = bi
	}

	// Step 12: return substr(uniform_bytes, 0, len_in_bytes)
	return uniformBytes[:lenInBytes]
}
