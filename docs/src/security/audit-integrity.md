# Audit Log Integrity

> Implementation internals. For the user-facing log format see the
> [Audit Log reference](../reference/audit-log.md); for the concepts, the
> [Threat Model](./threat-model.md).

The audit log serves two readers with opposite trust levels: the operator (full detail)
and the AI (a filtered view via the `audit_tail` MCP tool). This page covers how the log
stays consistent under concurrency and how the AI's view is narrowed so the log itself is
not a side channel. Code: `audit.go`, `mcp_audit_filter.go`, `mcp_audit_tail.go`.

## Cross-process integrity

Appends and tail reads serialize across processes through a dedicated `audit.lock` file
(separate from `audit.log`, never rotated). `appendAuditInternal` takes the in-process
`auditMu`, then `LOCK_EX` on `audit.lock`. `tailAuditContext` (wrapped by `tailAudit`)
takes `auditMu`, then `LOCK_SH` on
a freshly-opened `audit.lock` fd, a distinct open file description (OFD) from the
writer's cached fd, so flock self-conflicts work in-process.

Rotation (at 10 MiB, keeping one `audit.log.1`) never drops the lock, so readers cannot
observe torn or duplicated entries even when a writer rotates mid-read. Before each
append, a writer checks that its cached descriptor still names the active file. If another
process rotated the log, it reopens `audit.log` under the same exclusive lock before
writing; new events never continue into the retired inode. Every append still calls
`fsync` before releasing the lock. MCP uses context-aware mutex and flock waits;
cancellation returns without leaving a detached writer. Native filesystem calls,
including `fsync`, remain synchronous once started. Completion auditing gets a
separate 250 ms lock-wait budget so a canceled run can still leave an audit entry.

Positive tail requests read backward in 8 KiB blocks and stop after finding enough
non-empty records, crossing into `audit.log.1` only when needed. They retain complete
records, including an unterminated final record, without allocating the entire log. Files
above the 32 MiB defensive cap are refused before reading. A non-positive tail request
retains the full-history behavior within that cap.

Do not open `audit.log` for write outside `appendAuditInternal`, or read it outside
`tailAuditContext` / `tailAudit`.

Audit writes are fail-open: on the first storage error in a process lifetime (excluding
context cancellation), `AppendAuditContext` prints a single warning to stderr
(`opq: AUDIT LOG WRITE FAILED: ...`) and execution continues.

## No raw backend errors in the log

Audit `msg` fields never contain raw `err.Error()` from a backend or `os/exec` start
failure; those go through `sanitizeBackendErr` / `sanitizeExecStartErr` first, mapping to a
fixed taxonomy. The wrapped error returned to the caller still carries full detail; the
log carries only tokens, so a buggy or hostile backend cannot write secret bytes into the
audit stream.

## The AI-visible allowlist

The AI's view of `mcp_run`, `network_allowed`, and `set` (`key=value`-shaped messages;
`set` is CLI-only today and dropped by the caller filter, listed here to future-proof the
gate) passes through a closed allowlist (`aiAuditMessageAllowlist`) in
`filterAuditMessageForAI`. Only the `timed_out` token survives. Stripped:

| Token | Oracle it would give the AI |
| --- | --- |
| `raw_exit` | Per-call exit-code oracle. |
| `elapsed_ms` | Wall-clock timing oracle. |
| `stdout_truncated` / `stderr_truncated` | Output-volume oracle (1 bit/call). |
| `network_allowed` `command=` / `args=` | Command basename and argument count (`len(input.Args)`). |

These tokens are still recorded for the operator (visible via `opq audit`) as
diagnostics; they are only stripped on the way to the AI. Adding a key to the allowlist,
or a new action to the `switch` statement (the coverage gate) in
`filterAuditLineForAISkipNonce`, widens the audit channel, and each entry needs a one-line
justification that the AI seeing it does not enable a side channel.

Bare-token taxonomy actions (for example `denied` with `env_blocked`) intentionally bypass
the allowlist because the allowlist drops any token without `=`. **Known gap (ESCALATED):**
because `ActionDenied` bypasses the allowlist, `run_with_secrets` policy denials
(`secret_revoked`, `secret_expired`, `not_found`, `backend_error` written by
`sanitizePolicyErr`) are currently visible to the AI via `audit_tail`, exposing the state
that the `run_with_secrets` response collapses to `not_found: <name>`.

## audit_tail is itself audited

`handleAuditTail` calls `AppendAuditContext` with `Action: audit_tail` and a 128-bit
`crypto/rand` nonce before invoking `tailAuditContext`, so an AI scraping the operator's
log is itself visible in the log.

The self-entry is stripped from the AI's response window by `filterAuditLineForAISkipNonce`,
which drops any `audit_tail` row whose `nonce` matches this call's nonce during filtering,
position-independent (without marshaling the discarded row). The old PID-based match was fragile: a concurrent
`AppendAudit` could displace the self-entry from the last-line slot, and PID reuse could
match a prior process's row. On the rare `crypto/rand` failure the nonce stays empty and
the strip becomes a no-op (a one-row bookkeeping leak, preferred to a panic). Older
`audit_tail` entries from prior calls survive as the deterrent.

## Caller attribution

The `caller` field is `cli` for direct CLI invocations and `mcp` when the request came
through the MCP server. The MCP `audit_tail` view is further restricted to `caller="mcp"`
entries, so an AI cannot read the operator's CLI activity. `opq audit` shows everything.
