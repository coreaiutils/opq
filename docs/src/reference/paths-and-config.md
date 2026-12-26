# Paths & Configuration

`opq` has little configuration of its own; it relies on your configured secret backend
(Linux Secret Service, HashiCorp Vault, or Proton Pass) and a few well-known paths,
tuned through a small set of environment variables.

## Filesystem paths

| Path | Purpose |
| --- | --- |
| `${XDG_STATE_HOME:-$HOME/.local/state}/opq/audit.log` | The audit log (mode `0600`). |
| `…/opq/audit.log.1` | One historical rotation, kept when the active log passes 10 MiB. |
| `…/opq/audit.lock` | The cross-process audit flock file (never rotated). |
| `<OS-account-home>/.local/state/opq-policy/policy.lock` | Policy/value transaction lock. Its location comes from the OS account database, independently of `HOME` and `XDG_STATE_HOME`. |

With the default `keyring` backend on Linux, secrets are not stored on disk by `opq`; they
live in the OS Secret Service / libsecret collection `opq`. On macOS, local Keychain
storage is not supported: use [HashiCorp Vault or Proton Pass](../appendix/backends.md),
which keep secrets in their own systems.

## Environment variables

### Consumed by `opq`

| Variable | Effect |
| --- | --- |
| `OPQ_I_AM_HUMAN=1` | Required (inline on the command) for `opq get --plaintext` and `opq exec --no-redact`. Part of the human-confirmation gate. |
| `NO_COLOR` | Disables ANSI color emphasis in TTY output (`opq list`, `opq info`, `opq audit`, `opq doctor`); `TERM=dumb` has the same effect. |
| `XDG_STATE_HOME` | Overrides the base directory for the `opq/` audit directory (`audit.log`, `audit.log.1`, `audit.lock`); does **not** move `policy.lock`. |
| `HOME` | Resolves `~/.local/state` and the home-directory socket masks under SandboxNet. |

All `opq`-specific variables use the `OPQ_*` prefix.

### Backend selection

On Linux, `opq` defaults to the Secret Service `keyring` backend; on macOS, set
`--backend` or `OPQ_BACKEND` to `vault` or `proton-pass`. See
[Backends](../appendix/backends.md) for the full configuration reference (Vault ACLs,
Proton Pass setup, and all backend variables).

`OPQ_*`, `VAULT_TOKEN`, and every `PROTON_PASS_*` variable are scrubbed from `opq exec`
child environments so a subprocess cannot read them; see
[Backends: Credential hygiene](../appendix/backends.md#credential-hygiene).

### Honored by the keyring layer

On Linux, the Secret Service backend talks to your session keyring over D-Bus, so the
usual freedesktop variables apply (`DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`). If
`opq list` fails with a D-Bus error, your keyring session is not unlocked; see
[Installation](../getting-started/installation.md#verifying-the-install).

On macOS, `keyring` is not supported; set `OPQ_BACKEND=vault` or `OPQ_BACKEND=proton-pass`
(see [Backends](../appendix/backends.md)).

## Not configurable

By design (see [Design Decisions](../security/design-decisions.md)), there is no config
file: no `opq.toml` or dotfile. The deny-list, sandbox masks, and limits are compiled in
so a writable config cannot weaken them. There is no per-project allowlist; that policy
belongs in a deployment-side
[policy proxy](../tutorials/sandbox-and-hardening.md#the-policy-proxy-pattern). Backends are
selectable at runtime via `--backend`/`OPQ_BACKEND`, but only from a compiled-in allowlist
(`openBackend`); an unknown name is rejected rather than falling back to a file store (see
[Backends](../appendix/backends.md)).

## Building from source

Build-from-source steps are in
[Installation](../getting-started/installation.md#build-from-source). The contributor
workflow (tests, `go vet`, the [`mise`](https://mise.jdx.dev/) task runner, and building
this book) lives in the repo's
[`README.md`](https://github.com/coreaiutils/opq/blob/main/README.md) and the
[Performance and Security Verification](../appendix/performance-security-verification.md)
appendix.
