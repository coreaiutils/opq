# Version & Hardening History

`opq`'s security posture was built incrementally, with several rounds of adversarial
review closing confirmed exploits. This appendix records that history so the reasoning
behind each control is preserved.

## v2.0.5 (current)

Review-driven hardening, documentation sync, and closing the `audit_tail` policy-state
oracle:

- **Closed `audit_tail` policy-state oracle:** `filterAuditLineForAISkipNonce` now
  collapses `ActionDenied` `secret_revoked` and `secret_expired` tokens to `not_found` in
  AI views, matching `run_with_secrets` (operator `audit.log` retains the exact token).

- **Redactor heap hygiene & short-form EOL rule:** Removed cached `prefix8` integer from
  `redactSecret` so slice growth cannot abandon unwiped prefix copies on the heap (8-byte
  checks now read directly from `s.value`); short encoded forms (`len <= 8`) hold across
  line breaks only once `f.matched >= 2` so 1-byte EOL coincidences do not stall peers.
- **Policy clock & error taxonomy:** `storeSecretChecked` samples `nowFn()` post-lock and
  post-inspect (keeping deterministic inclusive expiry boundaries exact); precondition
  refusals wrap `setPreconditionError` and audit as `precondition_failed` instead of
  `backend_error`.
- **Retryable account-home lookup:** `policyHomeDir` caches successful lookups only so
  transient OS account database errors recover on retry.
- **Doctor metadata lock re-list:** `doctorTryReadOnlyPolicyLock` returns whether the lock
  was acquired; `doctorCheckMetadata` re-lists keys under `LOCK_SH` so concurrent `meta/`
  creations are not skipped (while avoiding an extra `List` on fresh installs).
- **Single-pass `audit_tail` self-strip:** `filterAuditLineForAISkipNonce` drops the
  self-entry during filtering without marshaling the discarded row.
- **Prune value-key pass:** Default `opq prune` (without `--include-revoked`) collects
  value keys directly and skips orphaned expired `meta/` entries.

## v2.0.4

Hardens policy and redaction invariants, speeds up `RedactingWriter`, deduplicates helper
paths, and adds property tests (`property_test.go`).

### Changes

- **`parseTTL` sub-nanosecond guard:** Rejects fractional day/week inputs that truncate to
  `<= 0` after `time.Duration(ns)` conversion (e.g. `1e-15d`).
- **Atomic `set` preconditions:** `storeSecretChecked` re-checks `--no-clobber` and
  `--keep-ttl` under the exclusive `policy.lock` in both piped and TTY modes.
- **O(1) metadata listing:** `collectLogicalAndMetaKeys` skips `loadMeta` (and prune lock
  cycles) when `meta/<name>` is absent from `backend.List`.
- **`RedactingWriter` speedup (2–6.8×):** Replaced `overlaps` map with ID-indexed slice,
  added L1 `secondMask`/`hasSingleByte` 2-byte prefilter, fast-pathed `commonPrefixLen`
  inside wrapped `advance()`, hoisted `heldAt` out of the non-candidate skip loop, and
  fast-pathed small `countBreaks` slices.
- **Non-redactor trims & cleanup:** Cached `policyHomeDir`, single-pass JSON in
  `handleAuditTail`, single `$PATH` scan via `resolveExecutable`, removed dead
  `ActionMigrate` / `uiStyler.cyan` / 5 prefix-redundant `blockedEnv` entries (`120 → 115`),
  and merged `pruneSecretIncludingRevoked` into `pruneSecretWithMode`.

## v2.0.3

- **Homebrew cask fix:** Replaced deprecated `postflight` block with Homebrew install steps
  in `.goreleaser.yaml`; bumped GoReleaser to `2.20.6`.

## v2.0.2

Closes gaps in output redaction and fixes a hang in the example policy proxy. Upgrade if a
child process prints secrets as base64, hex, or multiline text.

### Upgrade notes

Restart running `opq mcp` servers and policy proxies after upgrading; they keep using the
old redactor until then. Stored secrets need no migration.

### Changes

- **Embedded base64:** Redacts a secret encoded together with other bytes, such as an HTTP
  Basic `user:secret` header or `echo "$K" | base64`.
- **Wrapped base64 and hex:** Redacts encoded output that continues across line breaks, as
  printed by GNU `base64`, `openssl base64`, and `xxd -p`.
- **Multiline values:** Redacts each line of 8 or more characters of a multiline secret,
  such as an indented or truncated PEM key. Common lines, such as a PEM header, are now
  redacted wherever the child prints them.
- **Large values:** Redaction time stays proportional to the output when a large secret is
  printed in small pieces or repeats itself.
- **Policy proxy example:** Fixes a hang when the upstream handshake fails. An upstream
  that ignores the closed connection now delays the error by a few seconds.

See [The Redactor](../security/redactor.md) for the remaining limits.

## v2.0.0

Released 2026-12-14. Removes local macOS Keychain / `vault.enc` / `opq migrate` support,
adds HashiCorp Vault and Proton Pass backends, and moves the canonical module and tap to
`coreaiutils` under Go module path `github.com/coreaiutils/opq/v2`.

### Changes

- **macOS local Keychain / `vault.enc` / `opq migrate` removed:** Local macOS Keychain
  storage (`keychain-vault`, `vault.enc`, `opq migrate`, and `--status legacy`) has been
  removed due to unavoidable macOS Keychain prompt UX across upgrades and agent runs.
  macOS remains supported as a pure-Go binary (no CGO or Xcode Command Line Tools
  required) with the built-in Seatbelt (`sandbox-exec`) sandbox using `--backend vault`
  (HashiCorp Vault KV v2) or `--backend proton-pass` (Proton Pass, read-only).
- **Remote backends:** Adds `--backend vault` (HashiCorp Vault KV v2) and
  `--backend proton-pass` (Proton Pass via `pass-cli`, read-only), selectable via
  `--backend` or `OPQ_BACKEND`.
- **Toolchain & E2E verification:** Bumps `go.mod` and `mise.toml` to Go `1.27.5`
  (addressing stdlib advisories `GO-2026-7052`, `GO-2026-7051`, and `GO-2026-7049`) and
  adds the reproducible `mise run e2e` (`scripts/e2e.py`) verification harness.
- **Repository, module `/v2`, & tap organization move:** Moves the canonical repository
  and documentation site to `github.com/coreaiutils/opq` (`coreaiutils.github.io/opq`),
  updates the Go module path to `github.com/coreaiutils/opq/v2`
  (`go install github.com/coreaiutils/opq/v2@latest`), and moves the Homebrew tap to
  `coreaiutils/homebrew-tap` (`brew install coreaiutils/tap/opq`).

## v1.5.1

Lazy on-demand macOS Keychain migration, selective `opq migrate [name...]`, and
cross-binary zero-prompt legacy Keychain deletion.

### Changes

- **Lazy on-demand migration:** On macOS `keychain-vault`, `resolveSecret` (`opq exec`,
  `opq get`, and MCP `run_with_secrets`) automatically migrates an unmigrated legacy
  Keychain secret (value + companion `meta/<name>`) into `vault.enc` on its first use,
  removes the legacy copy, and immediately enforces TTL and revocation policies. Unused or
  expired legacy items never prompt upfront.
- **Zero-prompt cross-binary legacy deletion:** Legacy Keychain deletions now use
  `SecItemCopyMatching(kSecReturnRef)` + `SecKeychainItemDelete` instead of
  `SecItemDelete`, avoiding `errSecInvalidOwnerEdit (-25244)` across binary upgrades and
  allowing `opq migrate --delete-legacy`, `opq delete`, `opq revoke`, and `opq set` to
  clean up legacy Keychain items without password prompts or secret resurrection.
- **Seamless visibility & selective migration:**
  - `opq list` (including `--status legacy`), `opq info`, and MCP `list_secrets` include
    unmigrated legacy secrets using attribute-only queries (zero prompts; vault entries
    and revoked tombstones always take precedence).
  - `opq migrate [name...]` accepts optional secret names for selective migration.

## v1.5.0

macOS encrypted local vault (`keychain-vault`) with a single open-ACL Keychain master key
to eliminate repeated macOS Keychain password prompts across upgrades, rebuilds, and agent
runs, plus `opq migrate` for lossless migration from legacy per-item Keychain storage.

### Upgrade notes (macOS)

1. Stop running `opq mcp`, policy-proxy, and `opq exec` processes before upgrading.
2. Upgrade `opq` (`brew upgrade opq` or `go install github.com/alexrios/opq@latest`).
3. Run `opq migrate --dry-run` (attribute-only, zero prompts) to preview existing secrets,
   then run `opq migrate` to move all values, TTL policies, and `REVOKED` tombstones into
   `~/.local/share/opq/vault.enc`. Existing legacy Keychain entries remain as a backup by
   default.
4. Verify with `opq list` and `opq doctor`, then run `opq migrate --delete-legacy` to clean
   up legacy Keychain entries and restart any `opq mcp` servers.

Linux Secret Service users require no migration.

### Changes

- **macOS `keychain-vault` backend:**
  - Stores secrets and companion `meta/<name>` policy metadata in a single AES-256-GCM
    authenticated-encrypted local vault (`<OS-account-home>/.local/share/opq/vault.enc`,
    mode `0600`, atomic temp-file + `fsync` + rename under `vault.lock`, symlink-refused,
    and strictly read-only on fresh installs).
  - Encrypts the vault under a single 256-bit master key stored in the login Keychain
    (`service="opq-vault"`, `account="master-key"`, `kSecAttrAccessibleWhenUnlocked`,
    non-synchronizable) with an open application ACL (`SecACLSetContents` with `NULL`
    application list), giving macOS parity with Linux Secret Service so Homebrew upgrades
    and local rebuilds never trigger repeated Keychain password prompts.
  - Fails closed if `vault.enc` exists while its Keychain master key is missing, on any
    ciphertext/AAD tampering, or when built without CGO on darwin.
- **Sandbox hardening:**
  - macOS Seatbelt (`SandboxNet`, `SandboxNetAllowed`, `SandboxFull`) and Linux bubblewrap
    mask the vault directory (`~/.local/share/opq`) so sandboxed AI subprocesses cannot
    read `vault.enc`.
- **Migration & diagnostics:**
  - Adds `opq migrate [--dry-run] [--overwrite] [--delete-legacy]` (with `action="migrate"`
    audit logging and bash/zsh/fish shell completions) to migrate legacy macOS Keychain
    entries atomically under `policy.lock` while preserving TTLs, `REVOKED` tombstones,
    and `UPDATE-PENDING` markers.
  - `opq doctor` adds a read-only `vault` health check on macOS and detects unmigrated
    legacy Keychain secrets (via attribute-only queries, never prompting).
  - CLI `list`, `exec`, `get`, and `info` surface non-prompting migration hints when
    legacy macOS Keychain items are present.

## v1.4.0

CLI ergonomics, diagnostic and completion commands, MCP and policy-proxy usability
improvements, and refreshed documentation.

### Changes

- **CLI ergonomics:**
  - `set` adds `--keep-ttl`, `--no-clobber`, and `--trim`, plus warnings on overwrites and
    trailing newlines.
  - `list` adds `--long`, `--json`, and `--status` filters with aligned TTY output.
  - `audit` adds `--all`, `--json`, `--caller`, `--action`, and `--secret` filters,
    formatted TTY tables, and removes the 200-entry tail cap.
  - `exec` accepts `-e VAR` shorthand (mapping `VAR` to secret `VAR`).
  - `get` adds an invocation hint when blocked; `delete` accepts multiple secret names;
    `prune` adds `--include-revoked` and exits non-zero on errors.
- **New commands:**
  - `opq doctor` checks keyring, sandbox, audit log, and policy state (with ANSI-safe
    column alignment and `TERM=dumb` support).
  - `opq info` inspects secret policy metadata without revealing values.
  - `opq completion bash|zsh|fish` generates shell completion scripts.
- **MCP & policy-proxy UX:**
  - MCP tools expose `ToolAnnotations`, tightened JSON Schema bounds, the
    `isolation: "readonly"` alias, and clearer operational descriptions; macOS and Linux
    sandbox error messages are cleaned up.
  - The policy-proxy example adds per-operation `description` fields, pinpoint config
    validation errors, and sanitized startup diagnostics.
- **Documentation & skill:** Refreshed onboarding UX, inline SVG architecture diagrams,
  updated CLI/MCP references (with portable `/bin/sh` examples), and an updated
  `opq.skill` bundle.
- **Toolchain:** Release builds and `mise.toml`/`go.mod` bump Go from `1.26.10` to
  `1.26.11` to address stdlib advisory `GO-2026-6859` in `net/http`.

## v1.3.0

Security and performance fixes for command execution, policy updates, and auditing.
The CLI command surface is unchanged. An optional fixed-operation MCP proxy example
is available in the repository.

### Upgrade notes

1. Stop all existing `opq mcp`, policy-proxy, and secret-backed `opq exec` processes.
   Upgrade the binary, then restart those processes. Do not run older and newer clients
   against the same keyring concurrently: older clients do not understand version 2
   pending-update metadata. Existing values and version 1 metadata remain readable.
2. MCP consumers should handle `server_busy` when four runs are already preparing or
   executing, and `request_canceled` for a canceled request. Command and argument strings
   together are limited to 1 MiB. Per-stream output remains capped at 256 KiB.
3. Output no longer has artificial padding or an `[opq-pad]` marker. Clients should
   consume the redacted stdout/stderr directly. Padding did not hide the original length
   or close arbitrary output-content channels.
4. `opq list` can show `UPDATE-PENDING` after an interrupted update. Retry `opq set`
   with the intended value and policy, or explicitly delete the interrupted item. Stop
   old clients before recovery. Recovery does not happen automatically and no stored
   values are migrated merely by installing this release.

### Changes

- macOS network-enabled runs now deny Unix-socket connections to protected Docker,
  GPG, SSH, audit, and policy-state paths. Read restrictions alone did not stop
  `connect(2)`. Canonical paths and symlink aliases are covered; HTTP and unprotected
  custom Unix sockets remain available. The system Docker socket is also protected.
- Secret value and policy reads/mutations share an OS-account-based cross-process
  lock. A pending record blocks reads across incomplete updates; unknown metadata
  versions fail closed. Emergency revocation still wipes a value when its metadata is
  unreadable, and prune rechecks the current generation before deleting.
- Subprocess deadlines, original CLI signals, and MCP/proxy disconnects trigger child
  cleanup. Inherited pipe waits and audit-lock waits are bounded. Redirected stdin
  retains access to a controlling terminal, and confirmation reads can be canceled.
  Native keyring and filesystem syscalls remain non-preemptible while in flight.
- Audit writers reopen the active file after another process rotates it. Positive
  tails read backward instead of loading the whole log; lock serialization and `fsync`
  durability are retained.
- Redaction indexes candidate forms by first byte, reuses and wipes scratch buffers,
  and shares prepared forms across stdout/stderr. Ordinary-memory copies required by
  native keyring APIs and `os/exec` remain an explicit limitation.
- The optional operator-owned policy proxy exposes only fixed approved operations
  and returns status only. It does not constrain an agent with unrestricted shell
  access as the same OS principal. The public security model and bundled agent skill
  now distinguish accidental disclosure from adversarial command exfiltration.
- Release builds use Go 1.26.10. CI covers Linux/macOS races, real sandbox behavior,
  and bounded fuzz checks. See [verification details](./performance-security-verification.md)
  for measured performance, regressions, and verification limits.

## v1.2.1

Release tooling and documentation. Releases are now cut by GoReleaser on tag push
(cross-platform builds, the GitHub release, and the Homebrew cask in
[`alexrios/homebrew-tap`](https://github.com/alexrios/homebrew-tap)), so
`brew install alexrios/tap/opq` tracks each release. Documentation adds the Homebrew
install path and a round of accuracy fixes from a content review.

## v1.2.0 (macOS support)

First release supported on macOS as well as Linux. Adds a native macOS Keychain secrets
backend and a `sandbox-exec` (Seatbelt) subprocess sandbox, and wires up `opq --version`.

- macOS Keychain backend. Secrets storage, previously Linux-only (Secret Service), now
  has a native macOS implementation (`backend_darwin.go`) using the login Keychain via
  `99designs/keyring`, with items namespaced under the `opq` service. `OpenDefaultBackend`
  is split per-OS (`backend_linux.go` / `backend_darwin.go` / `backend_other.go`), each
  restricted to a single allowed backend so opq never falls back to an unencrypted file
  store. `KeychainTrustApplication` lets the opq binary read back its own secrets without a
  per-call prompt; `KeychainSynchronizable` is off so secrets never reach iCloud. The
  Keychain backend requires a CGO-enabled build (it links the Security framework). With
  this and the macOS sandbox below, opq is now supported on macOS as well as Linux.
- macOS sandbox backend. The subprocess sandbox, previously Linux-only (`bwrap`), now
  has a native macOS implementation using `sandbox-exec` (Seatbelt / SBPL) in
  `sandbox_darwin.go`. It maps the same `SandboxNet` / `SandboxNetAllowed` /
  `SandboxFull` profiles via `(allow default)` + targeted denies, with two documented
  divergences: writes are denied wholesale under `SandboxNet` (Seatbelt cannot overlay
  an empty tmpfs, which is strictly stronger against the two-call exfil chain), and
  `SandboxFull` is allow-default-with-denies rather than deny-default.
  See [The Sandbox](../security/sandbox.md#macos-seatbelt).

## v1.1.6

Tooling and naming. The project was renamed from `opaque` to `opq` so that
`go install github.com/alexrios/opq@latest` produces the `opq` binary directly (Go names
the binary after the module path's last element, with no `-o` override). Adds universal
`mise` tasks and mise-based CI. The `OPQ_*` env prefix and `~/.local/state/opq/` audit
directory date from this rename.

## v1.1.4 (encoding, output-volume, credential-agent hardening)

- The redactor registers base64 (std/URL, padded/raw) and hex (lower/upper) forms of each
  secret, closing the "just base64 it" evasion (see [The Redactor](../security/redactor.md)).
- AI-visible stdout/stderr lengths are padded to fixed buckets (1/4/16/64/256 KiB),
  originally intended to reduce the length side channel. That claim was incorrect:
  the marker and caller-chosen content expose the original length. Padding is removed
  in v1.3.0.
- Container-runtime and system-D-Bus masks (P0-1, P1-2). `--ro-bind / /` left Docker,
  containerd, and similar sockets and `/run/dbus` `connect(2)`-reachable. An AI could spawn
  a privileged container (`-v /:/host`) or broadcast the secret as an Avahi mDNS TXT record.
  Closed by `appendRuntimeSocketMasks`.
- Home-directory credential-agent masks. `$HOME/.gnupg` and `$HOME/.docker/run/docker.sock`
  are masked, closing gpg-agent signing and rootless-Docker reach-out.

## v1.1.3 (read-only host root)

- `--ro-bind / /` replaced `--dev-bind / /`. The read-write root allowed a two-call exfil
  chain: write the secret to `/var/tmp` in one call, `cat` it back in a later empty-secret
  call where the redactor was a pass-through. Binding read-only kills the persistent write;
  within-call scratch moved to tmpfs masks (P0-1).
- The `exec --no-redact` re-entry gate. An AI calling
  `run_with_secrets({command:"opq", args:["exec","--no-redact",...]})` bypassed redaction;
  `--no-redact` is now gated like `get --plaintext`.
- The audit-log directory is masked under SandboxNet, so the AI cannot `cat` the operator's
  log from inside the sandbox.

## v1.1.2 (env deny-list, audit integrity, self-logging)

- The loader env deny-list. `LD_PRELOAD` / `PATH` / `BASH_ENV` and a broad family of
  loader-honored names are refused at both the CLI and MCP injection points (see
  [Environment Deny-List](../reference/env-deny-list.md)).
- Cross-process audit integrity via the `audit.lock` flock pattern.
- Audit-error sanitization and the AI-visible allowlist. Backend and exec errors map to a
  fixed taxonomy; the AI's `mcp_run` message view keeps only `timed_out`.
- `audit_tail` self-logging. Each MCP `audit_tail` call records its own entry, so scraping
  is visible.
- A functional sandbox startup probe. `opq mcp` runs a no-op `bwrap` namespace probe and
  stops if it fails.
- Hard input caps. Env-var names ≤ 256 bytes; secret names match `[A-Za-z0-9_.-]{1,128}`;
  `args` ≤ 256 entries.

## v1.1.1 (the D-Bus and keyring mask)

- `--tmpfs /run/user`. A confirmed exploit: an AI inside the network-blocked sandbox
  reached the session D-Bus socket at `/run/user/$UID/bus` and recovered keyring secrets
  directly. `--unshare-net` does not help, because AF_UNIX sockets are
  filesystem-namespaced. Masking `/run/user` and `/tmp` closed it.

## v1.0 (the baseline)

- Secret Service (libsecret) backend on Linux via `99designs/keyring`.
- `memguard` mlocked buffers for all secret bytes.
- TTY-gated `get`, argv-free `set`, default output redaction.
- MCP server with `list_secrets` / `run_with_secrets` / `audit_tail` and no
  `get_secret_value`.
- Network-blocked, PID-isolated bubblewrap sandbox for MCP subprocesses.

## Re-verifying

After any dependency bump:

```sh
mise run vulncheck     # govulncheck ./...
mise run check         # vet + test + build
mise run e2e           # reproducible Vault + MCP + policy-proxy + Proton Pass E2E suite
```

The security invariants are locked by unit tests named after the exploit they close (for
example `TestSandboxNet_DockerSocketUnreachable`, `TestExecCmdRun_GateInvokedBeforeKeyring`,
`TestRedact_EncodingBypass_Base64Std`). A failing test of this kind means a control
regressed.
