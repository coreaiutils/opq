# Installation

## Install with Homebrew

```sh
brew install coreaiutils/tap/opq
```

Installs a prebuilt binary from the
[`coreaiutils/homebrew-tap`](https://github.com/coreaiutils/homebrew-tap) tap, on macOS (Apple
Silicon or Intel) and Linux. No Go toolchain required.

## Install with `go install`

```sh
go install github.com/coreaiutils/opq/v2@latest
```

The installed binary is named `opq` (Go strips the `/v2` major-version suffix and names the
binary after the module). Put your `$GOBIN` (or `$GOPATH/bin`) on `$PATH`.

## Build from source

```sh
git clone https://github.com/coreaiutils/opq
cd opq
go build -o opq .          # or: mise run build  → dist/opq
```

## Verifying the install

Run `opq doctor` to verify the binary, configured secret backend, OS sandbox, audit log directory,
and policy state in a single read-only check (it never reads secret values):

```sh
opq doctor
```

Use `opq doctor --json` for machine-readable output in CI or provisioning scripts.
`doctor` exits `0` when all critical checks pass (`OK` or `WARN`) and `1` if any
critical check reports `FAIL`.

You can also inspect the version and binary path directly:

```sh
opq --version
which opq          # confirm the right binary is on PATH
```

If `opq doctor` reports a D-Bus or Secret Service error on Linux, your keyring session is
not unlocked. On a desktop, log into a graphical session so the keyring unlocks
automatically. On a headless host, container, or WSL there is usually no session keyring
yet: start one with `gnome-keyring-daemon --unlock` (or wrap the command in
`dbus-run-session -- opq ...`), or install KeePassXC and enable its Secret Service
integration. `opq` needs an unlocked libsecret provider and will not fall back to a
plaintext file. For HashiCorp Vault (`VAULT_ADDR`, `VAULT_TOKEN`, ACL policies) or Proton
Pass (`pass-cli` auth, `OPQ_PROTON_VAULT`) errors reported by `opq doctor`, see
[Backends](../appendix/backends.md).

## Shell completion

Generate completion scripts for `bash`, `zsh`, or `fish` with `opq completion`. Tab
completion covers all subcommands, flags, and dynamic secret names (fetched via
`opq list`, so values are never read):

```sh
# Bash (~/.bashrc)
eval "$(opq completion bash)"

# Zsh (~/.zshrc)
eval "$(opq completion zsh)"

# Fish
opq completion fish > ~/.config/fish/completions/opq.fish
```

## Install the Claude Code skill

For agent-driven workflows, this repo ships a
[Claude Code skill](https://docs.claude.com/en/docs/claude-code/skills) that teaches an
agent to install `opq`, register the MCP server, and reference existing credentials by
name with output redaction. The skill is bundled as
[`opq.skill`](https://github.com/coreaiutils/opq/blob/main/opq.skill) (a ZIP); install it
into any harness by unpacking it under your skills directory:

```sh
unzip opq.skill -d ~/.claude/skills/   # → ~/.claude/skills/opq/SKILL.md
```

The skill activates automatically whenever a task needs a credential (for example,
calling an authenticated API) and walks the agent through the name-based credential workflow:
`run_with_secrets` over MCP and `opq exec` on the CLI. It complements the binary install
above; the agent still needs the `opq` binary on `PATH` (the skill covers installing
it).

## Requirements

`opq` runs on Linux and macOS. On a standard Linux desktop session, the default Secret Service
keyring works out of the box. On macOS, `opq` is a pure-Go binary with the built-in Seatbelt
sandbox and uses `--backend vault` or `--backend proton-pass`. The requirements below matter
mainly for headless servers, containers, WSL, locked-down hosts, and macOS backend setup.

### Linux

| Requirement | Why | Notes |
| --- | --- | --- |
| An unlocked Secret Service session | Where secrets are stored. | gnome-keyring, KWallet, or KeePassXC (anything that speaks libsecret over D-Bus). |
| bubblewrap (`bwrap`) ≥ 0.5.0 | The MCP subprocess sandbox and `opq exec --sandbox`. | `apt install bubblewrap` / `dnf install bubblewrap` / `pacman -S bubblewrap`. `opq mcp` will not start without it. |
| Unprivileged user namespaces | bubblewrap needs them to build the sandbox. | Enabled by default on most distros. |

### macOS

| Requirement | Why | Notes |
| --- | --- | --- |
| A remote secret backend (`vault` or `proton-pass`) | Local macOS Keychain storage is not supported. | Set `OPQ_BACKEND=vault` (HashiCorp Vault KV v2) or `OPQ_BACKEND=proton-pass` (Proton Pass, read-only), or pass `--backend` on each command. See [Backends](../appendix/backends.md). |
| `sandbox-exec` | The MCP subprocess sandbox and `opq exec --sandbox`. | Ships with macOS at `/usr/bin/sandbox-exec`; no install needed. |

`opq` on macOS is pure Go: Homebrew installs and `go install github.com/coreaiutils/opq/v2@latest`
work without CGO or Xcode Command Line Tools. Local macOS Keychain storage was removed
because macOS Keychain's per-binary ACL prompt UX cannot be avoided reliably across upgrades
and agent invocations; configure `--backend vault` or `--backend proton-pass` instead (see
[Backends](../appendix/backends.md) for all environment variables and setup details).

## Troubleshooting: the bubblewrap startup probe

Most desktop users never see this section. It applies only when `opq mcp` refuses to
start on a hardened or headless host.

`opq mcp` runs a no-op namespace probe at startup (`bwrap --ro-bind / / --unshare-net
--unshare-pid --die-with-parent --new-session true`). If AppArmor (Ubuntu 23.10+ ships a
profile on `bwrap`), seccomp, or a kernel without `CONFIG_USER_NS` blocks unprivileged
namespace creation, the server stops with an explicit startup error instead of failing at
the first tool call. `opq doctor` runs the same sandbox probe so you can verify fixes
interactively.

If the probe fails on Ubuntu 23.10+, you likely need to allow `bwrap` in AppArmor or
enable unprivileged user namespaces:

```sh
sysctl kernel.unprivileged_userns_clone 2>/dev/null
cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null
```

## Upgrading from an older release

Stop existing `opq mcp`, policy-proxy, and secret-backed `opq exec` processes before
upgrading, then restart them with the new binary.

- **macOS users upgrading from v1.5.x or earlier:** local macOS Keychain storage
  (`keychain-vault`, `vault.enc`, `opq migrate`) has been removed. Configure
  `OPQ_BACKEND=vault` (HashiCorp Vault KV v2) or `OPQ_BACKEND=proton-pass` (Proton Pass,
  read-only); see [Backends](../appendix/backends.md).
- **Upgrading from `< v1.3.0`:** older clients do not understand interrupted policy
  updates (`UPDATE-PENDING`) and must not run concurrently against the same backend.

See [Version & Hardening History](../appendix/version-history.md) for per-release
upgrade notes.

Next: [Quick Start](./quick-start.md).
