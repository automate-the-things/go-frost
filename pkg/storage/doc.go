// Copyright (c) 2025 Jeremy Hahn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package storage provides the key-value storage backends of go-frost.
//
// # Overview
//
// The Backend interface has two built-in implementations, one in memory and one
// on the file system. You can also implement your own Backend (HSM, TPM, cloud
// KMS, etc.).
//
// A storage provider with different method signatures, such as go-xkms
// (github.com/jeremyhahn/go-xkms) or go-objstore
// (github.com/jeremyhahn/go-objstore), needs an adapter that implements Backend.
//
// # Provided Implementations
//
// Memory Backend (NewMemoryBackend):
//   - In-memory storage using a synchronized map
//   - Suitable for testing and development
//   - Supports TTL (time-to-live) for automatic expiration
//   - All data is lost when process terminates
//
// File Backend (NewFileBackend):
//   - File system storage with configurable permissions
//   - Suitable for production deployments
//   - Automatic directory structure management
//   - Ignores Options.Metadata and Options.TTL
//
// # Usage Examples
//
// Using Memory Backend:
//
//	package example
//
//	import "github.com/jeremyhahn/go-frost/pkg/storage"
//
//	// putInMemory stores data in a backend from storage.NewMemoryBackend. The
//	// caller owns the backend: Close erases every entry, so call it only when the
//	// data is no longer needed.
//	func putInMemory(backend storage.Backend, data []byte) error {
//	    opts := storage.DefaultOptions()
//	    opts.TTL = 3600 // 1 hour expiration
//	    return backend.Put("frost/keypackages/key1.json", data, opts)
//	}
//
// Using File Backend:
//
//	package example
//
//	import "github.com/jeremyhahn/go-frost/pkg/storage"
//
//	// dir is the base directory, for example /var/lib/frost/keystore.
//	func putInFile(dir string, data []byte) error {
//	    // Create file backend for production
//	    backend, err := storage.NewFileBackend(dir)
//	    if err != nil {
//	        return err
//	    }
//	    defer backend.Close()
//
//	    // Store data with custom permissions
//	    opts := storage.DefaultOptions()
//	    opts.Permissions = 0600 // Owner read/write only
//	    return backend.Put("frost/keypackages/key1.json", data, opts)
//	}
//
// Using with go-frost keystore:
//
// A Backend is not a keystore.StorageBackend, which takes *keystore.PutOptions and
// also needs PutSecret and GetSecret. Use the keystore's own file storage, which is
// built on NewFileBackend:
//
//	package example
//
//	import (
//	    "github.com/jeremyhahn/go-frost/pkg/frost/ciphersuite"
//	    "github.com/jeremyhahn/go-frost/pkg/frost/keystore"
//	)
//
//	func openKeyStore(dir string, suite ciphersuite.Ciphersuite) (keystore.KeyStore, error) {
//	    backend, err := keystore.NewFileStorage(dir)
//	    if err != nil {
//	        return nil, err
//	    }
//	    return keystore.NewKeychainStore(&keystore.Config{
//	        Group:   suite.Group(),
//	        Storage: backend,
//	    })
//	}
//
// # Thread Safety
//
// All Backend implementations MUST be thread-safe. The Memory backend
// uses sync.Mutex and the File backend uses sync.RWMutex.
//
// # Security Considerations
//
// File Backend:
//   - Default file permissions are 0600 (owner read/write only)
//   - Parent directories are created with 0700 permissions
//   - Atomic writes prevent partial data corruption
//   - Path traversal attacks are prevented (.. in keys rejected)
//
// Memory Backend:
//   - Data is not encrypted in memory
//   - Suitable for testing but not for production secrets
//   - Consider using encrypted swap for sensitive data
//
// For production use with sensitive key material, consider:
//   - Using encrypted file systems
//   - Hardware Security Modules (HSM)
//   - Trusted Platform Modules (TPM)
//   - Cloud Key Management Systems (KMS)
//
// # Implementing Custom Backends
//
// To implement a custom backend, implement the Backend interface:
//
//	package example
//
//	import (
//	    "errors"
//
//	    "github.com/jeremyhahn/go-frost/pkg/storage"
//	)
//
//	var errTODO = errors.New("not implemented")
//
//	type MyBackend struct {
//	    // your fields
//	}
//
//	var _ storage.Backend = (*MyBackend)(nil)
//
//	func (m *MyBackend) Put(key string, data []byte, opts *storage.Options) error { return errTODO }
//	func (m *MyBackend) Get(key string) ([]byte, error)                           { return nil, errTODO }
//	func (m *MyBackend) Delete(key string) error                                  { return errTODO }
//	func (m *MyBackend) Exists(key string) (bool, error)                          { return false, errTODO }
//	func (m *MyBackend) List(prefix string) ([]string, error)                     { return nil, errTODO }
//	func (m *MyBackend) Close() error                                             { return errTODO }
//
// Your implementation should:
//   - Be thread-safe
//   - Return storage.ErrNotFound from Get and Delete when the key doesn't exist
//   - Handle Options.Permissions for file-based storage
//   - Support (or ignore) Options.Metadata and Options.TTL as appropriate
//   - Clean up resources in Close()
package storage
