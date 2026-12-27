//go:build integration && !windows

package transport

import (
	"errors"
	"syscall"
)

// isConnRefused reports whether err is a refused connection.
func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// isAddrInUse reports whether err is a listen address that is already in use.
func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
