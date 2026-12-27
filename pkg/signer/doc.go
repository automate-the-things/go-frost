// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package signer provides cryptographic signer abstractions for use with
// Hardware Security Modules (HSM), Trusted Platform Modules (TPM), and
// other hardware-backed cryptographic devices.
//
// # Overview
//
// This package allows go-frost to work with keys stored in various backends:
//   - Software keys (crypto/ed25519)
//   - Hardware Security Modules (HSM)
//   - Trusted Platform Modules (TPM)
//   - Cloud Key Management Systems (AWS KMS, Google Cloud KMS, Azure Key Vault)
//   - go-xkms backed signers
//
// Software keys are built in. Every other backend is reached through a
// crypto.Signer that the caller supplies: this package contains no driver for a
// device or a key service. All signer implementations are compatible with Go's
// crypto.Signer interface.
//
// # Key Concepts
//
// The Signer interface extends crypto.Signer with methods specific to FROST:
//   - PublicKeyBytes(): Returns raw public key bytes for verification
//   - SignBytes(message): Convenience method for signing messages
//
// The crypto.Signer interface from Go's standard library:
//   - Public(): Returns the public key
//   - Sign(rand, digest, opts): Signs a digest with optional parameters
//
// # Provided Implementations
//
// Ed25519Signer:
//   - Software-based Ed25519 signing using crypto/ed25519
//   - Suitable for development, testing, and production
//   - Deterministic signatures (RFC 8032)
//   - No hardware requirements
//
// FromCryptoSigner:
//   - Wraps any crypto.Signer for use with go-frost
//   - Returns a value that already implements Signer unchanged
//   - Enables HSM, TPM, and cloud KMS integration
//   - Transparent to FROST protocols
//
// MultiSigner:
//   - Manages multiple signers for different participants
//   - For one process that runs several participants, for example a test
//   - Holds private keys, so a deployed coordinator must not have one
//   - Not safe for concurrent use; see Thread Safety
//
// # Usage Examples
//
// Using software Ed25519 keys:
//
//	package example
//
//	import (
//	    "crypto/ed25519"
//	    "errors"
//
//	    "github.com/jeremyhahn/go-frost/pkg/signer"
//	)
//
//	func signAndVerify(message []byte) error {
//	    // Generate a new key pair
//	    s, err := signer.GenerateEd25519Signer()
//	    if err != nil {
//	        return err
//	    }
//
//	    // Sign a message
//	    signature, err := s.SignBytes(message)
//	    if err != nil {
//	        return err
//	    }
//
//	    // Verify the signature
//	    pubKey := s.Public().(ed25519.PublicKey)
//	    if !signer.VerifySignature(pubKey, message, signature) {
//	        return errors.New("invalid signature")
//	    }
//	    return nil
//	}
//
// Using existing Ed25519 private key:
//
//	package example
//
//	import (
//	    "crypto/ed25519"
//	    "crypto/rand"
//
//	    "github.com/jeremyhahn/go-frost/pkg/signer"
//	)
//
//	func signerFromKey() (signer.Signer, error) {
//	    // Load or generate private key
//	    _, priv, err := ed25519.GenerateKey(rand.Reader)
//	    if err != nil {
//	        return nil, err
//	    }
//
//	    // Create signer from private key
//	    return signer.NewEd25519Signer(priv)
//	}
//
// Using HSM-backed keys. The crypto.Signer can come from PKCS#11, AWS CloudHSM,
// or any other provider. FROST participant authentication uses Ed25519, so the
// wrapped signer must hold an Ed25519 key and support plain Ed25519 signing:
//
//	package example
//
//	import (
//	    "crypto"
//
//	    "github.com/jeremyhahn/go-frost/pkg/signer"
//	)
//
//	func signWithHSM(hsmSigner crypto.Signer, message []byte) ([]byte, error) {
//	    // Wrap it for use with go-frost
//	    s, err := signer.FromCryptoSigner(hsmSigner)
//	    if err != nil {
//	        return nil, err
//	    }
//
//	    return s.SignBytes(message)
//	}
//
// Using with FROST authentication. The receiver gets the participants' public keys
// beforehand over a trusted channel, not together with the commitment:
//
//	package example
//
//	import (
//	    "crypto/ed25519"
//	    "fmt"
//
//	    "github.com/jeremyhahn/go-frost/pkg/frost"
//	    "github.com/jeremyhahn/go-frost/pkg/frost/security"
//	    "github.com/jeremyhahn/go-frost/pkg/signer"
//	)
//
//	// signCommitment runs on the participant, which already has its signer.
//	func signCommitment(s signer.Signer, commitment frost.SigningCommitments) ([]byte, error) {
//	    return security.SignCommitmentWithSigner(commitment.Identifier, commitment, s)
//	}
//
//	// checkCommitment runs on the receiver. publicKeys holds the participants'
//	// public keys that the receiver already trusts. peer is the identifier that
//	// belongs to the authenticated connection.
//	func checkCommitment(
//	    publicKeys map[frost.Identifier]ed25519.PublicKey,
//	    peer frost.Identifier,
//	    commitment frost.SigningCommitments,
//	    proof []byte,
//	) error {
//	    if commitment.Identifier != peer {
//	        return fmt.Errorf("commitment from participant %d names participant %d", peer, commitment.Identifier)
//	    }
//	    authenticator := security.NewEd25519Authenticator(publicKeys)
//	    return authenticator.AuthenticateCommitment(peer, commitment, proof)
//	}
//
// Using MultiSigner as a test fixture, where one process plays every participant.
// Do not use this in a deployment: whoever holds the MultiSigner can authenticate
// as any participant. There, each participant keeps its own private key, and the
// coordinator receives only the public keys, as checkCommitment does:
//
//	package example
//
//	import (
//	    "crypto/ed25519"
//
//	    "github.com/jeremyhahn/go-frost/pkg/frost"
//	    "github.com/jeremyhahn/go-frost/pkg/frost/security"
//	    "github.com/jeremyhahn/go-frost/pkg/signer"
//	)
//
//	// newTestSigners creates the private keys of all n participants. Tests only.
//	func newTestSigners(n uint32) (*signer.MultiSigner, *security.Ed25519Authenticator, error) {
//	    // Add a signer for each participant
//	    multiSigner := signer.NewMultiSigner()
//	    for i := uint32(1); i <= n; i++ {
//	        s, err := signer.GenerateEd25519Signer()
//	        if err != nil {
//	            return nil, nil, err
//	        }
//	        multiSigner.AddSigner(i, s)
//	    }
//
//	    // Get all public keys. The authenticator needs frost.Identifier keys.
//	    publicKeys := make(map[frost.Identifier]ed25519.PublicKey)
//	    for id, pub := range multiSigner.Ed25519PublicKeys() {
//	        publicKeys[frost.Identifier(id)] = pub
//	    }
//	    return multiSigner, security.NewEd25519Authenticator(publicKeys), nil
//	}
//
// GetSigner returns the signer of one participant, or nil if none is registered.
//
// # Security Considerations
//
// Software Keys (Ed25519Signer):
//   - Private keys are stored in process memory
//   - Vulnerable to memory dumps and process inspection
//   - Suitable for development, testing, and production where hardware backing
//     is not required
//
// Hardware-Backed Keys (HSM/TPM):
//   - Private keys never leave the hardware device
//   - Resistant to extraction and cloning
//   - May require special permissions and setup
//   - Recommended for production use with sensitive keys
//
// Key Storage:
//   - Use go-frost's storage package for key material
//   - Consider encrypting private keys at rest
//   - Use appropriate file permissions (0600)
//   - Implement key rotation policies
//
// # Thread Safety
//
// All Signer implementations should be thread-safe. The provided
// Ed25519Signer is thread-safe. The result of FromCryptoSigner is as thread-safe
// as the signer it wraps.
//
// The MultiSigner is NOT thread-safe. Wrap calls in a mutex
// if accessing from multiple goroutines.
//
// # Future Extensions
//
// Potential future additions:
//   - ECDSA signer support (P-256, secp256k1)
//   - Direct PKCS#11 integration
//   - Direct TPM integration (via go-attestation or similar)
//   - Key derivation functions (BIP32/BIP44)
//   - Threshold signing for authentication keys
package signer
