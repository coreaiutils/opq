# TTL & Revocation Internals

> Implementation internals. For day-to-day usage start with the
> [TTL & Revocation tutorial](../tutorials/ttl-and-revocation.md).

This page covers how TTL and revocation work underneath: the single read path, the
storage layout, and the invariants that keep the AI from using policy state as an oracle.
The code is `policy.go`.

## The single read path: resolveSecret

Every secret-value read goes through `resolveSecret(ctx, backend, name, now)`. It is the
one path used by `cmd_get.go`, `cmd_exec.go`, and the MCP `run_with_secrets` handler;
nothing calls `backend.Get(name)` directly for a value.

`resolveSecret`:

1. Re-runs `validSecretName(name)` as defense-in-depth, failing closed (as not-found) so
   a caller that forgot the guard cannot reach the `meta/` keyspace.
2. Takes a shared cross-process `policy.lock` and loads the companion `SecretMeta` item.
   Unknown metadata versions and pending updates fail closed.
3. Refuses revoked-then-expired (revoked beats expired, so the audit taxonomy reports the
   deliberate action) before fetching the value.
4. Returns the value only if no policy refuses it.

It is read-only: an expired secret is refused but not deleted, so the plaintext lingers in
the keyring until `opq prune` or `opq delete`. Only explicit `opq revoke` (and `prune`)
eagerly wipe. The read path does not write back to the keyring. It holds a shared policy
lock across metadata and value reads; mutations take the same lock exclusively. Lock waits honor the
request context. Native Linux keyring calls cannot cancel an in-flight prompt
(HashiCorp Vault HTTP requests and `pass-cli` subprocesses are context-cancellable and
bounded by a 15-second timeout); cancellation
is checked before and after the call, and returned secret bytes are destroyed if the
request was canceled. Expiry is checked again after waiting and fetching the value.

## Storage: companion keyring items

Policy metadata is not a sidecar database. It is a companion keyring item keyed
`meta/<name>`, stored alongside the value, so it is encrypted and backed up together. `/`
is illegal in a secret name (`validSecretName`), so the `meta/` namespace cannot collide
with a real secret. Metadata version 2 adds a `pending` update marker; existing version 1
records remain readable. `set` takes the exclusive lock, writes a pending metadata record first,
replaces the value, and only then commits the requested policy or removes metadata for a
plain no-TTL secret. A crash or failed value/final-policy write leaves the pending marker
in the encrypted keyring, so reads stay blocked. `opq list` shows `UPDATE-PENDING`.
Retry `opq set` to complete a replacement, or use `opq delete` to remove the interrupted
item. A failed preparation leaves the old value untouched. A successful plain `set`
clears prior policy, including a revoked tombstone, so it revives the name. When
`--no-clobber` or `--keep-ttl` is passed, `storeSecretChecked` re-evaluates those
preconditions under the same exclusive `policy.lock` as the write and samples `nowFn()`
after acquiring the lock and inspecting existing metadata (preventing TOCTOU overwrites
or revivals of concurrently revoked secrets). Precondition refusals wrap
`setPreconditionError` and audit as `precondition_failed` rather than `backend_error`.

`revoke`, `delete`, and each prune check-and-delete also hold the exclusive lock. A
failed value deletion never clears its policy. Prune runs `backend.List` outside the lock,
then rechecks each candidate's current generation (its live metadata record) under the
lock; default `prune` leaves revoked tombstones intact unless `--include-revoked` is
passed. Items in `UPDATE-PENDING` or `meta-error` cause `prune` to exit non-zero.
`doctorCheckMetadata` acquires a read-only `LOCK_SH` only if `policy.lock` already exists
and re-lists keys under the lock when acquired so concurrent `meta/` creations are not
skipped. `policy.lock` lives in `<OS-account-home>/.local/state/opq-policy/` with mode
`0600`, uses fresh non-symlink file descriptors, and contains no credential data. Its home
comes from the OS account database (caching successful lookups only so transient lookup
errors recover on retry), so clients with different `HOME` or `XDG_STATE_HOME` still share
the same lock. Sandbox profiles mask this directory separately from the configurable audit
location. All processes accessing the same store on a host must use this protocol. Older
opq binaries do not understand pending updates and must not run concurrently with the
updated binary. Because `policy.lock` is a single-host local `flock(2)` file and
`backend_vault.go` does not use KV v2 check-and-set (`cas`), it does not coordinate
concurrent writes across multiple hosts sharing a HashiCorp Vault prefix; serialize
cross-host mutations externally or treat remote hosts as read-only consumers.

## parseTTL overflow and truncation guards

`parseTTL` bound-checks the day/week path in `float64` (rejecting NaN, Inf, and
`>= MaxInt64`) before the `int64` conversion, so a huge `--ttl` cannot wrap around to a
past expiry. After converting to `time.Duration(ns)`, it also rejects `d <= 0` so
sub-nanosecond fractional values such as `1e-15d` cannot silently truncate to zero and
store a secret with no expiry.

## backend.List and the meta/ keyspace

`backend.List` returns the raw keyspace, including `meta/` keys. Each consumer handles
them deliberately (using `collectLogicalAndMetaKeys` to skip `loadMeta` when no
`meta/<name>` key exists): `cmd_list.go` surfaces them as status on the parent name (and
shows `meta-error` on an unreadable item rather than a false "live"); `cmd_prune.go`
collects value keys only by default (skipping orphaned expired `meta/` items) and
enumerates `meta/` keys as well when `--include-revoked` is passed; and the MCP
`handleListSecrets` routes through `filterVisibleSecretNames`, which strips `meta/` keys
(hiding `REVOKED` tombstones whose value key was wiped and brand-new `UPDATE-PENDING`
items without a value key, while `EXPIRED` secrets and `UPDATE-PENDING` replacements of
existing secrets remain listed until pruned or deleted).

## The not-found collapse

The AI-facing `run_with_secrets` error collapses revoked, expired, and missing secrets
into a single `not_found: <name>` token (and `UPDATE-PENDING` returns `backend_error`).
Distinguishing them in the tool response would re-leak tombstone existence that
`filterVisibleSecretNames` hides.

> **Known gap (ESCALATED):** `mcp_run.go` logs `ActionDenied` with
> `Message: sanitizePolicyErr(err)` (`secret_revoked`, `secret_expired`, `not_found`, or
> `backend_error`), and `filterAuditLineForAISkipNonce` does **not** filter `ActionDenied`.
> An AI that calls `run_with_secrets` and then `audit_tail` can currently read the
> underlying policy-state token from the audit entry. See
> [Audit Log Integrity](./audit-integrity.md#the-ai-visible-allowlist).

## Why use-count limits are not here

Use-count limits were evaluated and declined because they break the read-only read path:
every resolve would need a write-back plus a cross-process counter update. See
[Design Decisions: Features evaluated and declined](./design-decisions.md#features-evaluated-and-declined)
for the full list of declined TTL follow-ups (`--expires-at`, resident expiry daemon, and
related items).

Locked by `policy_test.go`.
