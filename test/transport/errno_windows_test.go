//go:build integration && windows

package transport

import (
	"errors"
	"syscall"
)

// The socket errors of Windows. The constants syscall.EADDRINUSE and syscall.ECONNREFUSED have other values there.
const (
	wsaEADDRINUSE   = syscall.Errno(10048)
	wsaECONNREFUSED = syscall.Errno(10061)
)

// isConnRefused reports whether err is a refused connection.
func isConnRefused(err error) bool {
	return errors.Is(err, wsaECONNREFUSED)
}

// isAddrInUse reports whether err is a listen address that is already in use.
func isAddrInUse(err error) bool {
	return errors.Is(err, wsaEADDRINUSE)
}
