# Design Decisions

Some of `opq`'s most consequential choices are absences and constraints: things
deliberately not built. This page records the reasoning so they are not "fixed" by a
well-meaning change.

## The security invariants

These hold because the value proposition collapses if any is violated. The codebase
enforces them with tests against unexported internals.

- No plaintext to stdout when stdout is not a TTY. Enforced in `cmd_get.go`, plus the
  `OPQ_I_AM_HUMAN=1` env gate and a `/dev/tty` retyped-name confirmation.
- No secret value on argv, ever. `set` reads from stdin or a hidden TTY prompt only.
- No MCP tool that returns a plaintext value. The absence of `get_secret_value` is the
  control.
- Every value read goes through `resolveSecret` (TTL/revocation enforcement, OS-account-home
  `policy.lock`, and v2 `UPDATE-PENDING` fail-closed semantics); see
  [TTL Internals](./ttl-revocation.md).
- `allow_network=true` routes to `SandboxNetAllowed` (retaining the filesystem and socket
  sandbox), never `SandboxNone`; see [The Sandbox](./sandbox.md).
- Redactor short-circuits to pass-through once a `truncatedReporter` downstream caps
  output; stdout/stderr are not bucket-padded because callers can distinguish chosen
  output content from padding.
- No injected env var on the loader deny-list; see
  [Environment Deny-List](../reference/env-deny-list.md).
- Subprocess output redacted by default; `--no-redact` is gated like `get --plaintext`.
- The redactor handles split writes, overlapping secrets, and encoded forms; see
  [The Redactor](./redactor.md).
- Primary secret values live in `memguard` buffers with `defer buf.Destroy()`.
  Redactor scratch and encoded forms are explicitly wiped. Keyring libraries and
  `os/exec` still require ordinary-memory copies, including immutable environment
  strings; clearing references does not zero those strings.
- Audit writes go through the flock pattern; audit `msg` never carries raw backend error
  text.
- The MCP sandbox masks the keyring, runtime sockets, and credential agents; see
  [The Sandbox](./sandbox.md).

## The absent get_secret_value MCP tool

The most important design decision is a tool that does not exist. An AI can use secrets
(`run_with_secrets`) and list names (`list_secrets`), but no API returns a value. Adding
one, even for debugging, would introduce a direct plaintext retrieval path. Its absence
does not close encoding, output-content, timing, or permitted network channels.

## The flat package layout

Every `.go` file lives in the repository root under one `package main`: no `internal/`
tree, no sub-packages. The reasons:

- The codebase is small. Package boundaries earn their keep an order
  of magnitude larger, or when a second binary or external library boundary forces a seam;
  neither applies.
- The guarantees are enforced by tests against unexported internals
  (`filterAuditMessageForAI`, `resolveSecret`, `secretForms`, and so on). Splitting
  into packages would force exporting them, widening the API surface the project works to
  keep closed.
- A package boundary would not enforce any invariant that matters here. The invariants are
  semantic ("no plaintext to a non-TTY"), not structural; the compiler cannot check them
  across a package line. One concern per file, with its test beside it, keeps each contract
  auditable in one place.

Readability comes from file-name prefixes (`cmd_*.go`, `mcp_*.go`, `sandbox_*.go`) instead
of directories. The bar for a new package is a concrete forcing function: a second binary,
a publishable library boundary, or a file past ~2k lines.

## Features evaluated and declined

Considered and declined; do not re-pitch without new information:

- Use-count limits: break the read-only read path (need a per-resolve write-back plus a
  cross-process counter update). The policy path now uses cross-process locks for
  consistency, but use counting still needs an additional write per resolution.
  That feature remains out of scope.
- Absolute `--expires-at`: sugar over `--ttl` unless mirroring an external token's own
  expiry, which is not a current workflow.
- Auto-destruction daemon: a cron/systemd `opq prune` recipe, not a resident daemon.
- Per-project allowlist / policy files: belong in a deployment-side
  [policy proxy](../tutorials/sandbox-and-hardening.md#the-policy-proxy-pattern), not in
  the low-trust CLI.
- Clipboard integration for `get`: another plaintext egress to defend.
- Cryptographically signed audit log: out of scope (mode `0600` only).

## Supply-chain posture

`go.mod` and `mise.toml` pin Go 1.27.5 (bumped from Go 1.26.11 for `GO-2026-7052`,
`GO-2026-7051`, and `GO-2026-7049` in `net/http`). Earlier Go 1.26.x pins had
standard-library advisories reported reachable by `govulncheck`; Go 1.27.5 contains
their reported fixes.
`golang.org/x/crypto` remains pinned at v0.52.0.
Run `mise run vulncheck` after toolchain or dependency changes; the scan distinguishes
reachable symbols from affected packages or modules that are not called.
