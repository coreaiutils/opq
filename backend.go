package main

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/99designs/keyring"
	"github.com/awnumar/memguard"
)

// Backend abstracts a secrets store. On Linux it is implemented over
// 99designs/keyring against Secret Service (backend_linux.go); on macOS it uses
// an AES-256-GCM encrypted local vault (vault.go) whose single open-ACL master
// key is stored in the login Keychain (backend_darwin.go /
// keychain_master_darwin.go); other OSes have no backend (backend_other.go).
// Future backends (e.g. Proton Pass) implement this same interface.
// Native keyring APIs do not accept contexts. Checks around each call prevent
// starting work or returning secret bytes after cancellation, but an in-flight
// OS keyring call cannot be interrupted by the caller context.
type Backend interface {
	Name() string
	Get(ctx context.Context, name string) (*Buffer, error)
	Set(ctx context.Context, name string, value *Buffer) error
	Delete(ctx context.Context, name string) error
	List(ctx context.Context) ([]string, error)
}

// ErrSecretNotFound is returned by Backend.Get when the named secret does not
// exist. Backends MUST translate their native not-found error to this
// sentinel so callers can match on it.
var ErrSecretNotFound = errors.New("secret not found")

// ErrBackendReadOnly is returned by Backend.Set / Backend.Delete on a read-only
// backend (e.g. Proton Pass, which opq reads via pass-cli but never mutates).
// Callers may match it with errors.Is; sanitizeBackendErr maps it to the bare
// "read_only" audit token.
var ErrBackendReadOnly = errors.New("backend is read-only")

const (
	serviceName    = "opq"
	collectionName = "opq"
)

// OpenDefaultBackend opens the backend selected by --backend / OPQ_BACKEND
// (default: keyring). Every command and MCP tool calls this no-arg form; the
// selection logic and tight allowlist live in openBackend (backend_select.go),
// and the platform-default keyring implementation lives in per-OS files
// (backend_linux.go / backend_darwin.go / backend_other.go): opq never silently
// falls back to an unencrypted file store.
func OpenDefaultBackend() (Backend, error) {
	return openBackend(backendName)
}

type keyringBackend struct {
	kr   keyring.Keyring
	name string
}

func (b *keyringBackend) Name() string { return b.name }

func (b *keyringBackend) Get(ctx context.Context, name string) (*Buffer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	item, err := b.kr.Get(name)
	if cerr := ctx.Err(); cerr != nil {
		memguard.WipeBytes(item.Data)
		return nil, cerr
	}
	if errors.Is(err, keyring.ErrKeyNotFound) {
		return nil, ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("keyring get: %w", err)
	}
	// item.Data is a []byte owned by the keyring lib. Move it into a locked
	// buffer (which wipes the source slice) so it never lingers on the heap.
	buf, err := NewBufferFromBytes(item.Data)
	if err != nil {
		return nil, fmt.Errorf("keyring get: %w", err)
	}
	return buf, nil
}

func (b *keyringBackend) Set(ctx context.Context, name string, value *Buffer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if value == nil || !value.IsAlive() {
		return errors.New("set: empty value")
	}
	// Copy out to a transient slice for the keyring library; the library
	// will store it via the platform's secure storage path and we wipe
	// our local copy after the call returns.
	plain := value.Bytes()
	local := make([]byte, len(plain))
	copy(local, plain)
	defer memguard.WipeBytes(local)

	err := b.kr.Set(keyring.Item{
		Key:         name,
		Data:        local,
		Label:       "opq:" + name,
		Description: "managed by opq",
	})
	if err != nil {
		return fmt.Errorf("keyring set: %w", err)
	}
	return ctx.Err()
}

func (b *keyringBackend) Delete(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.kr.Remove(name); err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return ErrSecretNotFound
		}
		return fmt.Errorf("keyring remove: %w", err)
	}
	return ctx.Err()
}

func (b *keyringBackend) List(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keys, err := b.kr.Keys()
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, fmt.Errorf("keyring keys: %w", err)
	}
	sort.Strings(keys)
	return keys, nil
}

// sanitizeBackendErr maps any backend error to a fixed audit-safe taxonomy.
// Raw err.Error() never enters the audit log: a buggy or hostile backend could
// embed secret bytes there, and audit Messages are AI-readable via audit_tail.
// The wrapped error returned to the caller still carries the full detail.
func sanitizeBackendErr(err error) string {
	switch {
	case errors.Is(err, ErrSecretNotFound):
		return "not_found"
	case errors.Is(err, ErrBackendReadOnly):
		return "read_only"
	default:
		return "backend_error"
	}
}
