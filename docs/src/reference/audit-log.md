# Audit Log

Every secret operation and MCP tool call `opq` performs is recorded to an append-only
audit log (`opq audit`, `opq doctor`, and `opq completion` do not write audit entries;
`opq info` records a `list` entry).

## Location and format

```text
${XDG_STATE_HOME:-$HOME/.local/state}/opq/audit.log
```

Mode `0600`, one JSON object per line. A sibling `audit.lock` file (also `0600`)
serializes appends and tail reads across concurrent `opq` processes with `flock(2)`
(`LOCK_EX` for writes, `LOCK_SH` for reads); rotation is atomic across processes and
never drops the lock. The active log is capped at 10 MiB, with one historical rotation
kept at `audit.log.1`. Writers follow rotations performed by other processes before
appending. `opq audit --tail N` spans both files and reads only the trailing blocks needed
for a positive `N`; files exceeding the 32 MiB defensive read cap are refused before
reading. Each append is synced to disk before releasing the write lock.

Audit writes are fail-open: if an audit write fails (other than context cancellation),
`opq` prints a single warning to stderr (`opq: AUDIT LOG WRITE FAILED: ...`) for the
lifetime of the process and continues execution.

## Querying from the CLI

`opq audit` is the operator-facing log viewer. Unlike the MCP `audit_tail` tool (capped at
200 lines), the CLI has **no 200-entry cap** and supports pre-tail filtering:

```sh
opq audit                                   # recent entries (aligned table on TTY)
opq audit -n 50                             # last 50 entries (no 200 cap on CLI)
opq audit --all                             # every entry across audit.log + audit.log.1
opq audit -n 20 --action denied             # last 20 denied events
opq audit --caller mcp --secret api_token   # MCP events touching api_token
opq audit --json | jq .                     # force raw JSONL output on a TTY
```

- **TTY vs. non-TTY output:** When stdout is a terminal (and `--json` is not passed),
  `opq audit` renders an aligned table (`TIME`, `CALLER`, `ACTION`, `SECRET`, `DETAIL`)
  with ANSI emphasis on `denied`, `redaction_disabled`, and `network_allowed`
  (respecting `NO_COLOR`), and prints a note to stderr when no entries match. When stdout
  is piped or redirected (or when `--json` is set), `opq audit` emits the raw JSONL
  records verbatim.
- **Filter order:** `--caller` (`cli|mcp`), `--action`, and `--secret` (matching either
  `secret_name` or `secret_names`) are applied **before** slicing the trailing `-n`
  entries, so `-n 20 --action denied` always returns up to 20 matching rows.

## Actions

| Action | When |
| --- | --- |
| `set` | A secret was stored (with `expires_at=` if a TTL was set). |
| `get` | A plaintext read via `opq get --plaintext`. |
| `delete` | A secret was removed. |
| `revoke` | A secret was revoked: its value wiped, a tombstone left. |
| `prune` | Expired secrets (or revoked tombstones with `--include-revoked`) were deleted (`opq prune`). |
| `list` | Names were listed (`opq list`, `list_secrets`), or metadata was inspected (`opq info <name>`, which populates `secret_name`). |
| `exec_inject` | A secret was injected into a CLI `opq exec` child. |
| `mcp_run` | The MCP `run_with_secrets` tool ran a subprocess. |
| `audit_tail` | The MCP `audit_tail` tool was invoked. |
| `redaction_disabled` | `exec --no-redact` passed its gate. |
| `network_allowed` | An MCP run was granted `allow_network=true` (carries `secret_names`). |
| `denied` | A gate, input check, or policy refused an action (`no_redact_refused:<reason>`, `get_plaintext_refused:<reason>`, `env_blocked`, `precondition_failed`, `invalid_input`, `invalid_env_name`, `invalid_secret_name`, `wrap_command_failed`, ...). |

## Fields

| Field | Meaning |
| --- | --- |
| `ts` | RFC 3339 timestamp. |
| `action` | One of the actions above. |
| `secret_name` / `secret_names` | The secret(s) involved. `secret_names` is a JSON array for MCP runs. |
| `caller` | `cli` for direct CLI use, `mcp` when the request came through the MCP server. |
| `pid` / `ppid` | Process identifiers. |
| `nonce` | Per-call random hex for `audit_tail` self-entry stripping (omitted elsewhere). |
| `msg` | Fixed-taxonomy tokens, never raw error text. For `mcp_run` it is `key=value`-shaped (`raw_exit=0 elapsed_ms=143 ...`). |

Audit entries do not record which backend (`keyring`, `vault`, `proton-pass`) served the
operation.

## CLI view vs. AI view

The same entry looks different depending on who reads it. `opq audit --json` (CLI) shows
full operator detail; the MCP `audit_tail` tool applies a closed allowlist.

```jsonc
// CLI view via `opq audit --json` (full detail)
{"ts":"2026-05-24T15:50:17.189Z","action":"exec_inject","secret_name":"openai_key","caller":"cli","pid":50770,"ppid":50701}
{"ts":"2026-05-24T15:50:18.012Z","action":"mcp_run","secret_names":["openai_key","stripe_secret_key"],"caller":"mcp","pid":50770,"ppid":50701,"msg":"raw_exit=0 elapsed_ms=143"}
{"ts":"2026-05-24T15:50:19.422Z","action":"audit_tail","caller":"mcp","pid":50770,"ppid":50701,"msg":"n=20","nonce":"0123456789abcdef0123456789abcdef"}

// Same mcp_run entry as seen by the AI via the `audit_tail` MCP tool (allowlist applied)
{"ts":"2026-05-24T15:50:18.012Z","action":"mcp_run","secret_names":["openai_key","stripe_secret_key"],"caller":"mcp","pid":50770,"ppid":50701}
```

For `mcp_run`, the AI-visible `msg` keeps only `timed_out`; for a clean exit the field
is empty and omitted by `omitempty`. `raw_exit`, `elapsed_ms`, and truncation flags are
stripped from the AI view because each was a usable side channel; see
[Audit Log Integrity](../security/audit-integrity.md).

## Error sanitization

Backend, policy, precondition, and subprocess-start errors are mapped to a fixed taxonomy
(`not_found`, `read_only`, `secret_revoked`, `secret_expired`, `precondition_failed`,
`backend_error`, `exec_not_found`, `exec_permission_denied`, `exec_start_failed`,
`wrap_command_failed`, `invalid_input`, `invalid_env_name`, `invalid_secret_name`,
`env_blocked`) before being written to `msg`. The wrapped error returned to the caller
keeps full detail, but the log carries only tokens, so a buggy or hostile backend cannot
leak secret bytes into the audit stream.
