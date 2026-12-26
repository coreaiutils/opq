# Threat Model

`opq` prevents direct secret retrieval over MCP and redacts accidental raw, base64,
and hex output from consuming programs. It cannot keep secrets confidential from an
adversarial caller that controls an arbitrary consuming command. This page defines
the boundary and the residual risks.

## In scope

`opq` defends against:

- AI reading plaintext from stdout, error messages, or argv.
- AI piping `opq get` to capture values; refused unless stdout is a TTY (plus the
  [human gate](../reference/cli-commands.md#opq-get)).
- Subprocesses accidentally echoing secrets; output is redacted by default, including
  base64 and hex encodings.
- Shell-history exposure; no secret appears on argv.
- Secret exposure through command arguments; secrets enter the child environment
  without shell interpolation. Environment visibility to same-user or privileged
  processes depends on the OS and is not an end-to-end confidentiality guarantee.
- Swap-out of the primary secret buffers, which use `memguard` locked pages.
  Redaction scratch, transient remote-backend responses (such as `pass-cli` 1.x
  full-vault JSON listings up to 8 MiB before wiping), and the copies required by
  native keyring APIs and `os/exec` may live on the ordinary heap; memory locking is
  not an end-to-end guarantee.
- Intentional network exfiltration via the MCP `run_with_secrets` tool, blocked by
  default. On Linux, every MCP subprocess runs in a network namespace (`--unshare-net`), a
  private PID namespace (`--unshare-pid`), and a private `/proc`, so `curl`, DNS-label
  smuggling, and raw TCP/UDP all fail, and concurrent calls cannot read each other's
  `/proc/<pid>/environ`. On macOS, Seatbelt (`sandbox-exec`) denies the subprocess all
  network access; it does not create PID namespaces or a private `/proc`.

### Sandbox-specific vectors

The default `SandboxNet` profile also closes these (see [The Sandbox](./sandbox.md) for
the exploit behind each):

- D-Bus and keyring access: `/run/user` and the session bus are masked, so the AI cannot
  reach the keyring over `/run/user/$UID/bus`.
- Persistent-write exfil chains: the host root is bound read-only (`--ro-bind / /`), so
  the AI cannot write the secret in one call and `cat` it back in a later empty-secret
  call.
- Container-runtime API access: every Docker/containerd/podman/CRI-O/k3s/libvirt/LXD/
  Incus/Avahi/BuildKit/snapd socket is masked, so the AI cannot
  `curl --unix-socket /var/run/docker.sock` to spawn a privileged container.
- System D-Bus and Avahi mDNS: `/run/dbus` is masked, so the AI cannot broadcast the
  secret as an mDNS TXT record on the LAN.
- Home-directory credential agents: `$HOME/.gnupg` and `$HOME/.docker/run/docker.sock`
  are masked, so the AI cannot sign as the operator or drive rootless Docker.
- `opq exec --no-redact` re-entry: gated like `get --plaintext`, so the AI cannot call
  `run_with_secrets({command:"opq", args:["exec","--no-redact",...]})` to bypass
  redaction.
- Audit-log scraping from inside the sandbox: the audit directory is masked.
- `LD_PRELOAD` / `PATH` / `BASH_ENV` injection: refused via the
  [deny-list](../reference/env-deny-list.md).
- Audit-log tampering and torn reads: appends and tails are flock-serialized across
  processes.

## Out of scope (v1)

`opq` does not defend against:

- Root or kernel attacker. Compromise of the logged-in session or configured backend
  credentials is total compromise. On Linux (Secret Service), any unsandboxed process
  running as the operator's UID can access stored credentials; sandboxed subprocesses
  launched by `opq mcp` or `opq exec --sandbox` are explicitly blocked from reaching
  the D-Bus keyring socket (Linux bubblewrap). On macOS and remote backends (HashiCorp
  Vault or Proton Pass), `VAULT_TOKEN` and `PROTON_PASS_*` are scrubbed from child
  environments, and Seatbelt/bwrap block network and listed credential-agent sockets by
  default; however, under `SandboxNet` and `SandboxNetAllowed`, `$HOME` is mounted
  read-only without masking `~/.vault-token`, `pass-cli` session/config/cache files, or
  shell dotfiles (`~/.bashrc`, `~/.zshrc`, `~/.profile`), and backend master tokens are
  not registered with the redactor. See [Known residual side channels](#known-residual-side-channels).
- Side channels in the legitimate consuming subprocess.
- A malicious subprocess exfiltrating via a non-network path the sandbox does not cover
  (loopback service, kernel keyring, custom Unix socket).
- A tamper-evident audit log. The log is `0600` but not cryptographically signed.
- Exotic encoding evasion of the redactor. Base64 and hex are covered, including
  line-wrapped output; URL percent-encoding, JSON-string escaping, rot13/XOR/base32,
  and arbitrary ciphers are not.
- Terminal-escape exfiltration via the rendering client. `opq` redacts secret values but
  does not strip OSC 52 / DCS escape sequences; clients should sanitize tool output
  before rendering.
- Loopback channels (`curl http://127.0.0.1:6379`, `psql -h 127.0.0.1`). The network
  sandbox blocks egress at the namespace boundary but not loopback to co-resident
  services. Treat loopback as open egress unless you have audited every listening port.
- Process-level resource exhaustion. MCP permits four active runs, caps arguments at
  1 MiB and output at 256 KiB per stream, and bounds subprocess waiting. These are
  operational limits, not CPU/memory quotas or a containment boundary. A hostile child
  can create a new process group; use OS resource isolation and a policy proxy for
  adversarial programs. Native Linux keyring calls cannot be interrupted while in flight;
  HashiCorp Vault HTTP requests and `pass-cli` subprocesses are context-cancellable and
  bounded by a 15-second timeout.
- `allow_network=true` exfil. When the AI opts in (audited as `network_allowed`), there
  is no opq-layer defense against it shipping the secret to an external host. That is the
  contract of the flag.

## Known residual side channels

Reduced, not eliminated:

- Output content, volume, success, and timing remain information channels. Previous
  releases padded output and claimed a reduced length-channel capacity. The padding
  marker exposed the original length exactly, and caller-chosen content defeats padding
  even without a marker. Padding is removed; no information-theoretic bound is claimed.
  Use fixed approved operations and narrow typed responses in a policy proxy.
- Custom Unix sockets the operator placed outside the masked paths
  (`~/.local/share/kwalletd/*.socket`, any AF_UNIX endpoint under `$HOME`). Use
  `isolation="full"` for a restricted filesystem view that hides host `$HOME`.
- On-disk remote-backend credentials under `SandboxNet` / `SandboxNetAllowed`. Because
  `$HOME` is readable under those profiles and backend master credentials (`VAULT_TOKEN`,
  `PROTON_PASS_*`) are not registered with the redactor, a sandboxed child can read
  `~/.vault-token`, `pass-cli` state/config files (or targets of `PROTON_PASS_*_FILE`),
  or shell dotfiles exporting those variables and print them unredacted (or, under
  `allow_network: true`, contact Vault/Proton directly). For untrusted agents using Vault
  or Proton Pass, use `isolation="full"`, keep backend tokens out of readable dotfiles
  and `~/.vault-token`, or isolate the agent under a separate OS principal via
  `examples/policy-proxy`.

## High-risk deployments

For environments fronting an actively adversarial model, front `opq mcp` with a small
policy-enforcing wrapper that allowlists `(command, args pattern, env var set)` tuples per
secret and denies everything else. The opq CLI ships as a low-trust building block by
design. See
[Sandbox & Hardening](../tutorials/sandbox-and-hardening.md#the-policy-proxy-pattern).
