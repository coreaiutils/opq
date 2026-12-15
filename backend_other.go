//go:build !linux

package main

import "fmt"

// openKeyringBackend reports that the local keyring backend is only supported
// on Linux (Secret Service). Users on macOS or other operating systems should
// select an external backend via --backend vault or --backend proton-pass
// (or OPQ_BACKEND).
func openKeyringBackend() (Backend, error) {
	return nil, fmt.Errorf("local keyring backend is only supported on Linux (Secret Service); on macOS or other OSes, use --backend vault or --backend proton-pass (or set OPQ_BACKEND)")
}
