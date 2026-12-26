# The Sandbox

> Implementation internals. New to opq? Start with the
> [Threat Model](./threat-model.md) for the concepts, or
> [Sandbox & Hardening](../tutorials/sandbox-and-hardening.md) for operator-facing
> controls.

Every subprocess launched through `run_with_secrets` (and `opq exec --sandbox`) runs
inside an OS-native sandbox: [bubblewrap](https://github.com/containers/bubblewrap)
(`bwrap`) on Linux and `sandbox-exec` (Seatbelt) on macOS. The profile enum is in
`sandbox.go`; the Linux argv builder is in `sandbox_linux.go` and the macOS profile
builder in `sandbox_darwin.go`. Most of this page describes the Linux backend; the
[macOS section](#macos-seatbelt) covers how the Seatbelt port maps the same profiles and
where it deliberately diverges.

This page covers each mount and the exploit it closes. Several were confirmed attacks
against earlier versions; the hardening history is in the
[appendix](../appendix/version-history.md).

## Profiles

| Profile | `isolation` | Network | Filesystem |
| --- | --- | --- | --- |
| `SandboxNet` | `"net"` or `"readonly"` (default) | `--unshare-net` | `--ro-bind / /` + socket/audit/`policyDir` masks |
| `SandboxNetAllowed` | `"net"` / `"readonly"` + `allow_network:true` | (no `--unshare-net`) | identical to `SandboxNet` |
| `SandboxFull` | `"full"` | `--unshare-all` | tmpfs `/home` + `/tmp`; minimal ro-binds |
| `SandboxNone` | (n/a) | none | none (CLI default when `--sandbox` is not given) |

`resolveMCPSandbox(allow_network=true)` routes to `SandboxNetAllowed`, not `SandboxNone`:
lifting the network block must never also drop the filesystem masks. The shared posture
between `SandboxNet` and `SandboxNetAllowed` is factored into `sandboxNetArgvCommon` so
the two cannot drift.

## SandboxNet, mount by mount

The default profile builds roughly this argv:

```text
bwrap \
  --ro-bind / /              # whole host, READ-ONLY
  --proc /proc               # private /proc
  --unshare-pid              # private PID namespace
  --unshare-net              # no network route
  --die-with-parent          # child dies if opq dies
  --new-session              # detach from controlling TTY (no TIOCSTI terminal input injection)
  --tmpfs /tmp               # writable scratch that dies with the process
  --tmpfs /run/user          # mask the session bus + runtime dir
  --tmpfs /dev/shm
  --tmpfs <auditDir>         # mask the audit log
  --tmpfs <policyDir>        # mask the policy transaction lock
  ... runtime-socket masks ...
  ... home-dir socket masks ...
```

### --ro-bind / / (read-only host root)

Earlier versions used `--dev-bind / /` (read-write), which allowed a two-call exfil
chain: call 1 wrote the resolved secret to a persistent path like `/var/tmp/.leak`; call
2 ran `cat /var/tmp/.leak` with an empty env, so the per-call redactor
(`len(secrets)==0`) was a pass-through and the plaintext flowed back. Binding the root
read-only kills the persistent write; writable scratch lives in the tmpfs masks, which
die with the process.

### --tmpfs /run/user (D-Bus and keyring mask)

Without this, an AI inside the network-blocked sandbox could reach the session D-Bus
socket at `/run/user/$UID/bus` and recover keyring secrets directly, a confirmed exploit
against v1.1.1. `--unshare-net` does not help here, because AF_UNIX sockets are
filesystem-namespaced, not network-namespaced.

### --tmpfs auditDir (audit-log mask)

Without this, the AI could `cat ~/.local/state/opq/audit.log` and read every
`caller="cli"` entry the [audit filter](./audit-integrity.md) was designed to hide, plus
the `raw_exit` and `elapsed_ms` tokens the message allowlist strips. The directory is
resolved with `filepath.EvalSymlinks` (time-of-check/time-of-use (TOCTOU) defense), `prepareAuditDir` ensures the
mount target exists, and `WrapCommand` fails closed if neither `HOME` nor `XDG_STATE_HOME`
is set.

### Runtime-socket masks

`--ro-bind` blocks write but not `connect(2)`. Without masking the runtime sockets, an AI
under default SandboxNet could `curl --unix-socket /var/run/docker.sock
http://.../containers/create` and, if the operator is in the `docker`/`lxd`/`incus`
group, spawn a privileged container with `-v /:/host` for arbitrary host read; or reach
Avahi over the system D-Bus (`/run/dbus`) and call
`org.freedesktop.Avahi.EntryGroup.AddService` to broadcast the secret as an mDNS TXT
record on the LAN, bypassing `--unshare-net` entirely.

`appendRuntimeSocketMasks` masks every entry in `runtimeSocketDirs` (`/run/dbus`,
`/run/containerd`, `/run/crio`, `/run/podman`, `/run/k3s`, `/run/libvirt`, `/run/lxd`,
`/run/incus`, `/run/avahi-daemon`, `/run/buildkit`) and `runtimeSocketFiles`
(`/run/docker.sock`, `/run/snapd.socket`, `/run/snapd-snap.socket`,
`/var/lib/lxd/unix.socket`, `/var/lib/incus/unix.socket`). Details that matter: entries
are `stat()`-ed at `WrapCommand` time (bwrap 0.11.0 has no `--tmpfs-try`, and `--bind-try`
only skips on a missing source); socket-file masks are emitted before directory tmpfs
masks, so a future file path nested inside a masked dir does not crash bwrap; and
socket-file entries pass an `os.ModeSocket` gate, so a regular file at the same path is
not masked.

### Home-directory credential-agent masks

`appendHomeDirSocketMasks` masks `$HOME/.gnupg` (tmpfs, covering the whole gpg-agent
socket family: `S.gpg-agent`, `.ssh`, `.extra`, `.browser`, `.scdaemon`) and
`$HOME/.docker/run/docker.sock` (`--bind /dev/null`, rootless Docker). Without these, the
same `connect(2)` reachability let an AI sign arbitrary payloads as the operator or drive
rootless Docker. When `$HOME` is unset, the home-dir masks fail open (the broader `/run`
masks still apply) rather than refusing every call. On macOS, Seatbelt similarly skips
`homeCredentialReadDenies` (and non-`/Users` `$HOME` denies under `SandboxFull`) when
`$HOME` is unset or empty.

### The /var/run symlink gotcha

On systemd distros `/var/run` is a symlink to `/run`, so masking `/run/user` also covers
`/var/run/user`. Do not add a second `--tmpfs /var/run/user`: bwrap fails with `Can't
mkdir /var/run/user` when `/var/run` resolves into a now-empty tmpfs. The same `/run`-only
policy applies to the runtime-socket list.

## SandboxFull

`--unshare-all` with explicit ro-binds only (`/usr`, `/etc`, `/lib*`, `/bin`, `/sbin`),
writable tmpfs `/home` and `/tmp`, `--cap-drop ALL`, and forced `HOME=/tmp` with a
minimal `PATH`. Because it tmpfs-masks `/home` and binds nothing else,
it does not need the explicit audit-dir or home-dir socket masks; those paths are not in
the sandbox view. Use it when the subprocess should not see the host filesystem at all.

## Residuals under default SandboxNet

Not masked: custom AF_UNIX sockets the operator placed outside the canonical `/run` tree
and outside `.gnupg` / `.docker/run/` under `$HOME` (for example
`~/.local/share/kwalletd/*.socket`), on-disk remote-backend credentials under `$HOME`
(`~/.vault-token`, `pass-cli` session/config/cache files, or shell dotfiles such as
`~/.bashrc`, `~/.zshrc`, and `~/.profile` that export `VAULT_TOKEN` or `PROTON_PASS_*`;
none of these are registered with the redactor), loopback channels to co-resident
services, timing side-channels, kernel-keyring inheritance, and pre-compromise of host
binaries under `/usr`. Use `isolation="full"`, keep remote-backend tokens out of readable
files in `$HOME`, or isolate the agent under a separate OS principal via
`examples/policy-proxy` rather than relying on piecemeal additions to the mask list.

## macOS (Seatbelt)

On macOS the backend is `sandbox-exec` driving a generated [SBPL](https://reverse.put.as/wp-content/uploads/2011/09/Apple-Sandbox-Guide-v1.0.pdf)
(Sandbox Profile Language) profile. `sandbox-exec` is formally deprecated by Apple but
ships on every release and is the same primitive Chromium, nix, and Homebrew use; there
is no supported CLI replacement. `WrapCommand` resolves the command to an absolute host
path, then runs `sandbox-exec -p <profile> <abs-cmd> <args...>`.

The profiles are `(allow default)` with targeted denies:

| Profile | Network | Filesystem | Credential masks |
| --- | --- | --- | --- |
| `SandboxNet` | `(deny network*)` | `(deny file-write*)` (read-only host) | deny-read and deny Unix-socket connections to `$HOME/.gnupg`, `.ssh`, `.docker/run/docker.sock`, `$SSH_AUTH_SOCK`, `/var/run/docker.sock`, and the state dirs |
| `SandboxNetAllowed` | IP networking allowed; protected Unix sockets denied | identical to `SandboxNet` | identical to `SandboxNet` |
| `SandboxFull` | `(deny network*)` | `(deny file-write*)` + deny-read `/Users`, `/private/var/root`, `/tmp`, `/private/tmp`, `/private/var/tmp`, `/private/var/folders`, and policy dir | (covered by the `/Users` and policy-dir denies) |

`(deny network*)` also blocks AF_UNIX `connect(2)`, so credential agents reachable by
socket are closed under `SandboxNet` without a per-socket bind mask.

Under `SandboxNetAllowed`, file-read restrictions alone do not stop Unix-socket
`connect(2)`. Protected credential, Docker, and state paths also have explicit
`network-outbound` denials with `remote unix-socket` filters. Paths are canonicalized
so symlink aliases cannot reopen the protected endpoint. Custom Unix sockets outside
those paths remain available when network access is allowed. Live socket regressions
check connection refusal alongside positive controls for HTTP and custom local IPC.

The audit-dir path is resolved with `filepath.EvalSymlinks` (the kernel canonicalizes `/tmp -> /private/tmp`
before the Seatbelt check), and `WrapCommand` fails closed if neither `HOME` nor
`XDG_STATE_HOME` resolves, matching the Linux contract.

Two deliberate divergences from the Linux backend:

- **No empty `/tmp` (all writes denied, including `/dev/null`).** Seatbelt can allow or
  deny a path but cannot overlay an empty tmpfs, so where Linux `SandboxNet` gives a
  fresh writable `/tmp`, macOS `(deny file-write*)` denies all writes, including `/tmp`
  and `/dev/null` (so shell idioms such as `2>/dev/null` fail inside the sandbox). This
  is *stronger* against the two-call exfil chain (nothing can be staged for a later call
  to read) but means a subprocess that needs scratch space or `/dev/null` redirection
  fails under the sandbox; run such commands via the CLI with `--sandbox=none` after
  review.
- **`SandboxFull` is allow-default with denies**, not Linux's deny-default
  `--unshare-all` + minimal binds. It delivers the documented guarantee (no network, no
  `$HOME`/`/tmp` reads, read-only FS) but is less hermetic; a deny-default SBPL profile
  that still lets arbitrary binaries dyld-load reliably is far more fragile. As on Linux,
  `SandboxNet` and `SandboxNetAllowed` leave readable files under `$HOME` (such as
  `~/.vault-token`, `pass-cli` state files, and shell dotfiles) exposed; use
  `isolation="full"` or `examples/policy-proxy` under a separate OS principal for
  untrusted agents.

The startup probe is `sandbox-exec -p '(version 1)(allow default)' /usr/bin/true`; a host
where Seatbelt is wedged by Mobile Device Management (MDM) policy fails at startup rather
than at the first tool call.

## Startup probe

`opq mcp` runs a no-op
`bwrap --ro-bind / / --unshare-net --unshare-pid --die-with-parent --new-session true`
probe at startup. If AppArmor, seccomp, or a missing `CONFIG_USER_NS` blocks unprivileged
namespace creation, the server stops with an error naming the failed check instead of
failing at the first tool call. The macOS equivalent is described in the
[macOS section](#macos-seatbelt) above.

## Policy transaction lock

The policy lock directory is resolved from the OS account database rather than
`HOME` or `XDG_STATE_HOME`, so processes using the same keyring share one transaction
lock. Net profiles mask it independently of the audit directory. Full profiles hide
it through their minimal filesystem view, or an explicit mask when the path is
inside an exposed directory. Seatbelt credential masks resolve symlinks and existing
ancestors, matching the canonical paths checked by the kernel.
