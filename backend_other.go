//go:build !linux && !darwin

package main

import "fmt"

// openKeyringBackend reports that no secrets backend exists for this OS. opq
// stores secrets in the OS-native store, implemented for Linux (Secret Service)
// and macOS (Keychain) only.
func openKeyringBackend() (Backend, error) {
	return nil, fmt.Errorf("no secrets backend available for this OS (Linux Secret Service or macOS Keychain only)")
}
