# Backends

`opq` stores secrets through a `Backend` interface (`backend.go`) and ships three:

| `--backend` / `$OPQ_BACKEND` | Storage | Mode |
| --- | --- | --- |
| `keyring` (default) | Platform keyring: Linux Secret Service (libsecret over D-Bus) or macOS `keychain-vault` (AES-256-GCM encrypted local vault in `vault.go` keyed by a login Keychain master key) | read-write |
| `vault` | HashiCorp Vault KV v2 (thin `net/http` client, no SDK) | read-write |
| `proton-pass` | Proton Pass, via the official `pass-cli` binary | read-only |

Pick a backend per invocation with `--backend <name>` or the `OPQ_BACKEND` env var (the
flag wins). Unset means `keyring`. An unknown name is a hard error: `opq` never silently
falls back to a less secure store. Redaction and the subprocess sandbox are independent of
the backend, so the core "an AI never sees plaintext" guarantee holds for all three.

## The interface

```go
type Backend interface {
    Name() string
    Get(ctx context.Context, name string) (*Buffer, error)
    Set(ctx context.Context, name string, value *Buffer) error
    Delete(ctx context.Context, name string) error
    List(ctx context.Context) ([]string, error)
}
```

Contract notes. Return `ErrSecretNotFound` for misses, so `errors.Is(err, ErrSecretNotFound)`
works at the call site; the TTL/revocation layer and the MCP not-found collapse depend on
it. A read-only backend returns `ErrBackendReadOnly` from `Set`/`Delete`. `List()` returns
the raw keyspace, including companion `meta/<name>` policy items, and callers handle those
deliberately (see [TTL Internals](../security/ttl-revocation.md)), so a new backend should
not hide them. Values move through `*Buffer` (memguard-locked); a backend wipes any transient
plaintext copy it makes and never logs a value.

## HashiCorp Vault

Reads and writes a KV **v2** mount. Configure with the standard `VAULT_ADDR`, `VAULT_TOKEN`,
and optional `VAULT_NAMESPACE`, plus `OPQ_VAULT_MOUNT` (default `secret`) and
`OPQ_VAULT_PREFIX` (default `opq`). Each secret lives at `<mount>/<prefix>/<name>` with the
value base64'd under a single `value` field, so binary values round-trip. `revoke`, `prune`,
and `delete` destroy **all** versions (`DELETE …/metadata/…`), not a recoverable soft delete.
The mount must be KV v2; v1 is unsupported (`set` verifies the KV v2 HTTP 200 `data.version` response and rejects KV v1's HTTP 204 response). `VAULT_ADDR` must be `https://` (over plaintext
the token and values would cross the network in the clear); set
`OPQ_VAULT_ALLOW_INSECURE_HTTP=1` to permit an `http://` endpoint such as a localhost dev
server. The opq token's policy needs `read`, `create`, `update` on `<mount>/data/<prefix>/*`
and `read`, `delete`, `list` on `<mount>/metadata/<prefix>/*` — note `delete`'s existence
probe reads metadata, so a delete-only metadata policy fails closed.

## Proton Pass (read-only)

Reads secrets you manage in the Proton Pass app by shelling out to the official
[`pass-cli`](https://protonpass.github.io/pass-cli/). `get`, `list`, `exec`, and
`run_with_secrets` work; `set`, `revoke`, `prune`, and `--ttl` return a read-only error
(manage items in the Pass app instead). Configure with `OPQ_PROTON_VAULT` (required — the
vault name to read), `OPQ_PROTON_FIELD` (default `password`), and optionally
`OPQ_PROTON_PASS_CLI` (the binary path). Authenticate `pass-cli` first, e.g.
`PROTON_PASS_PERSONAL_ACCESS_TOKEN=… pass-cli login`; `opq` does not manage that session.
Requires a paid Proton plan. Because policy items can't be written, a Proton secret has no
TTL/revocation. opq addresses items by title, so each title must be unique within the vault;
if two items share a title, opq refuses to return either (rename one in the Pass app). Only
titles matching opq's secret-name rules (`[A-Za-z0-9_.-]`, no spaces) can be referenced by
`get`/`exec`; others are listed but not addressable. A
value that ends in a newline can't round-trip through `pass-cli --field`; store such a value
in the keyring or Vault instead.

## Credential hygiene

`VAULT_TOKEN` and the entire `PROTON_PASS_*` namespace (the vault password, TOTP, SSH-key
password, extra password, PAT, encryption key, and their `_FILE` variants — every credential
`pass-cli` reads) are scrubbed from the environment of any child `opq exec` spawns, so a
subprocess can't read them and gain access to the store. The whole `PROTON_PASS_` prefix is
dropped (rather than a fixed name list) so new pass-cli credential vars stay covered.
Non-secret Vault config (`VAULT_ADDR`, `VAULT_NAMESPACE`) is left in place. The MCP
`run_with_secrets` child already starts from an empty parent environment.

## Wiring in a new backend

Selection lives in `openBackend` (`backend_select.go`), a tight allowlist keyed by name;
`OpenDefaultBackend()` resolves the no-arg form from the `--backend`/`OPQ_BACKEND` selector,
and `openKeyringBackend()` is implemented per-OS in build-tagged files (`backend_linux.go`,
`backend_darwin.go`, `backend_other.go`). Add a `case` to `openBackend` for a new backend.
Keep the allowlist tight, never silently fall back to an unencrypted file store, and fail
loudly if a chosen backend is unavailable (on macOS, builds without CGO fail with an
actionable error when the Keychain master-key store is unavailable). `pass`, file-based, and
KWallet stores are reachable through the underlying `99designs/keyring` library by extending
the platform keyring allowlist (mind the file-store warning).

## Testing a new backend

Unit tests run without a real keyring, Vault, or `pass-cli`: Vault uses an `httptest` KV v2
fake, Proton an injected command runner, the keyring an in-memory fake. A new backend should
pass the shared `backendContractTest` (round-trip `Set`/`Get`/`Delete`/`List`,
`ErrSecretNotFound` on a miss, `meta/` coexistence for writable backends) and be exercised
end-to-end on a host where the backend is available. The macOS Keychain backend also has a
hermetic integration test (`backend_darwin_integration_test.go`, run with
`go test -tags integration`) that drives a throwaway keychain in a temp dir so the login
keychain is never touched.
