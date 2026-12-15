# opq

[![Install with Homebrew](https://img.shields.io/badge/Homebrew-brew%20install%20alexrios%2Ftap%2Fopq-FBB040?logo=homebrew&logoColor=white)](https://github.com/alexrios/homebrew-tap)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

> **Status:** Linux (Secret Service keyring, HashiCorp Vault, Proton Pass) and macOS (pure-Go binary + Seatbelt sandbox with HashiCorp Vault or Proton Pass) supported. Backends: OS keyring (Linux default), HashiCorp Vault, and Proton Pass (read-only).

An **AI-safe secrets CLI**: stores secrets in your OS keyring and lets programs (and AI agents) use them with output redaction against accidental disclosure. Invoked as `opq`.

```sh
opq exec --env OPENAI_API_KEY=openai_key -- ./my-client  # ok: secret injected, output redacted
opq get  openai_key | cat                                # blocked: never plaintext to a pipe
opq mcp                                                  # MCP server over stdio for AI agents
```

The agent calls `opq exec` (or the `run_with_secrets` MCP tool); `opq` injects the secret as an env var into the child, scans the child's output, and replaces the value with `[REDACTED:VAR]` before it reaches the agent. Raw and common base64/hex forms are redacted. A malicious consuming program can still encode secrets in output or exfiltrate them when network access is granted. For untrusted agents, use the [operator-owned policy proxy example](examples/policy-proxy/README.md) to expose fixed operations instead of arbitrary commands. There is deliberately **no** `get_secret_value` MCP tool.

## Install

```sh
brew install alexrios/tap/opq               # Homebrew (macOS & Linux)
go install github.com/alexrios/opq@latest   # or via the Go toolchain
```

Verify your backend, sandbox, audit log, and policy state in one step:

```sh
opq doctor
```

Backends by platform:

- **Linux:** OS keyring via an unlocked Secret Service session (gnome-keyring / KWallet / KeePassXC), plus HashiCorp Vault (`--backend vault`) and Proton Pass (`--backend proton-pass`, read-only).
- **macOS:** pure-Go binary with Seatbelt (`sandbox-exec`) sandbox using `--backend vault` (HashiCorp Vault) or `--backend proton-pass` (Proton Pass, read-only). Local macOS Keychain storage is not supported; set `OPQ_BACKEND=vault` or `OPQ_BACKEND=proton-pass` (or pass `--backend`).

The MCP sandbox is implemented on both Linux (via **bubblewrap**, `bwrap`) and macOS (via `sandbox-exec` / Seatbelt, built in); other platforms accept only `--sandbox=none`.

## Quick Start

Try it offline in 30 seconds — no API key or network required:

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

GUI clients often start with a minimal `PATH`; if the client cannot find `opq`, set `"command"` to the full path from `which opq` (for example `/opt/homebrew/bin/opq`). See the [MCP setup tutorial](https://alexrios.github.io/opq/tutorials/mcp-claude-code.html) for per-client config file paths and VS Code's `.vscode/mcp.json` format.

## Claude Code skill

This repo ships a [Claude Code skill](https://docs.claude.com/en/docs/claude-code/skills) ([`opq.skill`](opq.skill)) that teaches an agent to install `opq`, register the MCP server, and use secrets safely. Drop it into any agent harness:

```sh
unzip opq.skill -d ~/.claude/skills/   # → ~/.claude/skills/opq/SKILL.md
```

It activates whenever a task needs a credential (e.g. calling an authenticated API) and guides the agent through name-based credential use with output redaction.

## Documentation

The full documentation lives in the mdbook, published at **<https://alexrios.github.io/opq/>** (source under [`docs/`](docs/src/SUMMARY.md)): getting started, tutorials, the complete CLI/MCP reference, and the detailed security model. Build and read it locally:

```sh
mise run docs        # build to docs/book/
mise run docs:serve  # live-reload preview at http://localhost:3000
```

## Upgrade to v1.3.0

Stop existing `opq` MCP, policy-proxy, and `exec` processes before upgrading, then restart them with the new binary. Older binaries do not understand interrupted policy updates and must not access the same keyring concurrently. See the [release and upgrade notes](https://alexrios.github.io/opq/appendix/version-history.html#v130).

## Development

```sh
mise run check       # vet + test + build
mise run vulncheck   # govulncheck ./...
```

## License

[GNU AGPL-3.0](LICENSE).
