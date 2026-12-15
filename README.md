# opq

[![Install with Homebrew](https://img.shields.io/badge/Homebrew-brew%20install%20coreaiutils%2Ftap%2Fopq-FBB040?logo=homebrew&logoColor=white)](https://github.com/coreaiutils/homebrew-tap)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

> **Status:** Linux (Secret Service keyring, HashiCorp Vault, Proton Pass) and macOS (pure-Go binary + Seatbelt sandbox with HashiCorp Vault or Proton Pass) supported. Backends: OS keyring (Linux default), HashiCorp Vault, and Proton Pass (read-only).

An **AI-safe secrets CLI**: reads secrets from your configured backend (Linux Secret Service keyring, HashiCorp Vault, or Proton Pass) and lets programs (and AI agents) use them with output redaction against accidental disclosure. Invoked as `opq`.

```sh
opq exec --env OPENAI_API_KEY=openai_key -- ./my-client  # ok: secret injected, output redacted
opq get  openai_key | cat                                # blocked: never plaintext to a pipe
opq mcp                                                  # MCP server over stdio for AI agents
```

The agent calls `opq exec` (or the `run_with_secrets` MCP tool); `opq` injects the secret as an env var into the child, scans the child's output, and replaces the value with `[REDACTED:VAR]` before it reaches the agent. Raw and common base64/hex forms are redacted. A malicious consuming program can still encode secrets in output or exfiltrate them when network access is granted. For untrusted agents, use the [operator-owned policy proxy example](examples/policy-proxy/README.md) to expose fixed operations instead of arbitrary commands. There is deliberately **no** `get_secret_value` MCP tool.

## Install

```sh
brew install coreaiutils/tap/opq                  # Homebrew (macOS & Linux)
go install github.com/coreaiutils/opq/v2@latest   # or via the Go toolchain
```

Verify your backend, sandbox, audit log, and policy state in one step:

```sh
opq doctor
```

Backends by platform (see [Backends](docs/src/appendix/backends.md) for configuration, environment variables, and limits):

- **Linux:** Secret Service keyring by default, plus HashiCorp Vault (`--backend vault`) and Proton Pass (`--backend proton-pass`, read-only).
- **macOS:** pure-Go binary with built-in Seatbelt (`sandbox-exec`) sandbox using `--backend vault` or `--backend proton-pass` (local macOS Keychain storage is not supported).

The MCP sandbox is implemented on both Linux (via **bubblewrap**, `bwrap`) and macOS (via `sandbox-exec` / Seatbelt, built in); other platforms accept only `--sandbox=none`.

## Quick Start

Try it locally in 30 seconds on a writable backend (Linux Secret Service out of the box, or a local HashiCorp Vault dev server with `OPQ_BACKEND=vault`; `proton-pass` is read-only):

```sh
# 1. Store a secret (reads from stdin or a hidden prompt, never argv)
printf 'super-secret-value' | opq set demo_key

# 2. List stored names (values are never printed)
opq list

# 3. Inject as an env var and watch output redaction work
opq exec -e API=demo_key -- sh -c 'echo "leaked: $API"'
# → leaked: [REDACTED:API]

# 4. Inspect the audit log and clean up
opq audit --tail 5
opq delete demo_key
```

For real credentials, prefer tools and SDKs that read directly from environment variables (`opq exec -e GH_TOKEN=gh_token -- gh api /user`), or pass headers over stdin (such as `curl -K -`) so secret values never expand into command arguments visible in `ps`.

## MCP Setup

Register `opq mcp` as a stdio MCP server in your AI client.

**Claude Code:**

```sh
claude mcp add opq -- opq mcp
```

**Claude Desktop, Cursor, VS Code, and other MCP clients (`mcpServers` JSON):**

```json
{
  "mcpServers": {
    "opq": {
      "command": "opq",
      "args": ["mcp"]
    }
  }
}
```

GUI clients often start with a minimal `PATH`; if the client cannot find `opq`, set `"command"` to the full path from `which opq` (for example `/opt/homebrew/bin/opq` on Apple Silicon macOS or `/usr/local/bin/opq` on Linux / Intel macOS). On macOS or other non-keyring backends, also pass `OPQ_BACKEND` and backend variables in an `"env"` object. See the [MCP setup tutorial](https://coreaiutils.github.io/opq/tutorials/mcp-claude-code.html) for per-client config paths, `"env"` examples, and VS Code's `.vscode/mcp.json` format.

## Claude Code skill

This repo ships a [Claude Code skill](https://docs.claude.com/en/docs/claude-code/skills) ([`opq.skill`](opq.skill)) that teaches an agent to install `opq`, register the MCP server, and use secrets safely. Drop it into any agent harness:

```sh
unzip opq.skill -d ~/.claude/skills/   # → ~/.claude/skills/opq/SKILL.md
```

It activates whenever a task needs a credential (e.g. calling an authenticated API) and guides the agent through name-based credential use with output redaction.

## Documentation

The full documentation lives in the mdbook, published at **<https://coreaiutils.github.io/opq/>** (source under [`docs/`](docs/src/SUMMARY.md)): getting started, tutorials, the complete CLI/MCP reference, and the detailed security model. Build and read it locally:

```sh
mise run docs        # build to docs/book/
mise run docs:serve  # live-reload preview at http://localhost:3000
```

## Upgrading

Stop existing `opq` MCP, policy-proxy, and `exec` processes before upgrading, then restart them with the new binary.

- **macOS users upgrading from v1.5.x or earlier:** local macOS Keychain storage (`vault.enc`, `opq migrate`) has been removed; configure `--backend vault` or `--backend proton-pass` instead (see [Backends](docs/src/appendix/backends.md)).
- **Upgrading from `< v1.3.0`:** older binaries do not understand interrupted policy updates (`UPDATE-PENDING`) and must not access the same backend concurrently.

See the [version and upgrade history](https://coreaiutils.github.io/opq/appendix/version-history.html).

## Development

```sh
mise run check       # vet + test + build
mise run e2e         # full E2E suite (Vault container + MCP + policy-proxy + Proton Pass)
mise run vulncheck   # govulncheck ./...
mise run docs        # build mdbook to docs/book/
```

See [Performance & Security Verification](https://coreaiutils.github.io/opq/appendix/performance-security-verification.html) for race, fuzz, and E2E test details.

## License

[GNU AGPL-3.0](LICENSE).
