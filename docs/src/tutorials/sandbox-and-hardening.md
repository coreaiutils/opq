# Sandbox & Hardening

Every subprocess launched through the MCP `run_with_secrets` tool runs inside the
OS-native sandbox: `bwrap` (bubblewrap) on Linux, `sandbox-exec` (Seatbelt) on macOS.
This page compares `opq`'s three trust boundaries, then covers the isolation profiles,
the network opt-in, and the policy-proxy pattern for high-risk deployments. The full
bwrap argv, the macOS Seatbelt profiles, and the exploit each mask closes are in
[The Sandbox](../security/sandbox.md).

## Choosing a trust boundary

`opq` supports three deployment tiers depending on how much you trust the caller
invoking commands with your secrets:

<figure class="opq-diagram">
<svg role="img" aria-labelledby="tb-title tb-desc" viewBox="0 0 720 278" xmlns="http://www.w3.org/2000/svg">
  <title id="tb-title">opq Trust-Boundary Comparison</title>
  <desc id="tb-desc">Comparison of three deployment models: CLI opq exec for trusted humans, MCP Sandbox for semi-trusted coding agents, and an operator-owned Policy Proxy for untrusted or adversarial agents.</desc>
  <defs>
    <marker id="tb-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" class="svg-arrow-head"/>
    </marker>
  </defs>
  <rect x="10" y="10" width="700" height="78" rx="8" class="svg-lane"/>
  <text x="22" y="26" class="svg-accent-note">1. CLI opq exec: Trusted human workflow</text>
  <rect x="22" y="34" width="116" height="44" rx="6" class="svg-box-note"/>
  <text x="80" y="53" text-anchor="middle" class="svg-title">Human</text>
  <text x="80" y="68" text-anchor="middle" class="svg-sub">CLI caller</text>
  <line x1="138" y1="56" x2="155" y2="56" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="158" y="34" width="150" height="44" rx="6" class="svg-box-note"/>
  <text x="233" y="53" text-anchor="middle" class="svg-title">opq exec</text>
  <text x="233" y="68" text-anchor="middle" class="svg-sub">injects &amp; redacts</text>
  <line x1="308" y1="56" x2="325" y2="56" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="328" y="34" width="206" height="44" rx="6" class="svg-box"/>
  <text x="431" y="53" text-anchor="middle" class="svg-title">Arbitrary command</text>
  <text x="431" y="68" text-anchor="middle" class="svg-sub">host FS &amp; net (opt. --sandbox)</text>
  <line x1="534" y1="56" x2="551" y2="56" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="554" y="34" width="144" height="44" rx="6" class="svg-box-note"/>
  <text x="626" y="53" text-anchor="middle" class="svg-title">Redacted stream</text>
  <text x="626" y="68" text-anchor="middle" class="svg-sub">raw · b64 · hex</text>
  <rect x="10" y="100" width="700" height="78" rx="8" class="svg-lane"/>
  <text x="22" y="116" class="svg-accent-warn">2. MCP Sandbox (opq mcp): Semi-trusted coding agent</text>
  <rect x="22" y="124" width="116" height="44" rx="6" class="svg-box-warn"/>
  <text x="80" y="143" text-anchor="middle" class="svg-title">AI Agent</text>
  <text x="80" y="158" text-anchor="middle" class="svg-sub">MCP client</text>
  <line x1="138" y1="146" x2="155" y2="146" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="158" y="124" width="150" height="44" rx="6" class="svg-box-warn"/>
  <text x="233" y="143" text-anchor="middle" class="svg-title">opq mcp</text>
  <text x="233" y="158" text-anchor="middle" class="svg-mono">no get_secret_value</text>
  <line x1="308" y1="146" x2="325" y2="146" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="328" y="124" width="206" height="44" rx="6" class="svg-box-warn"/>
  <text x="431" y="143" text-anchor="middle" class="svg-title">OS Sandbox (bwrap/Seatbelt)</text>
  <text x="431" y="158" text-anchor="middle" class="svg-sub">ro-FS · net off · sockets masked</text>
  <line x1="534" y1="146" x2="551" y2="146" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="554" y="124" width="144" height="44" rx="6" class="svg-box-warn"/>
  <text x="626" y="143" text-anchor="middle" class="svg-title">Redacted output</text>
  <text x="626" y="158" text-anchor="middle" class="svg-sub">256 KiB cap / stream</text>
  <rect x="10" y="190" width="700" height="78" rx="8" class="svg-lane"/>
  <text x="22" y="206" class="svg-accent-tip">3. Policy Proxy: Untrusted / adversarial agent (strongest boundary)</text>
  <rect x="22" y="214" width="116" height="44" rx="6" class="svg-box-tip"/>
  <text x="80" y="233" text-anchor="middle" class="svg-title">AI Agent</text>
  <text x="80" y="248" text-anchor="middle" class="svg-sub">separate OS user</text>
  <line x1="138" y1="236" x2="155" y2="236" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="158" y="214" width="150" height="44" rx="6" class="svg-box-tip"/>
  <text x="233" y="233" text-anchor="middle" class="svg-title">Policy Proxy</text>
  <text x="233" y="248" text-anchor="middle" class="svg-mono">fixed ops, {} args</text>
  <line x1="308" y1="236" x2="325" y2="236" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="328" y="214" width="206" height="44" rx="6" class="svg-box-tip"/>
  <text x="431" y="233" text-anchor="middle" class="svg-title">Private opq mcp + Sandbox</text>
  <text x="431" y="248" text-anchor="middle" class="svg-sub">operator-approved binary only</text>
  <line x1="534" y1="236" x2="551" y2="236" class="svg-edge" marker-end="url(#tb-arrow)"/>
  <rect x="554" y="214" width="144" height="44" rx="6" class="svg-box-tip"/>
  <text x="626" y="233" text-anchor="middle" class="svg-title">Status only</text>
  <text x="626" y="248" text-anchor="middle" class="svg-mono">succeeded · timed_out</text>
</svg>
<figcaption>Progression of containment across <code>opq</code> deployment tiers, from local developer convenience to fixed-operation policy isolation.</figcaption>
</figure>

| Property | CLI `opq exec` | MCP Sandbox (`opq mcp`) | Policy Proxy (`examples/policy-proxy`) |
| --- | --- | --- | --- |
| **Caller picks command & args?** | Yes | Yes (audited) | No: operator-fixed per named tool (`{}` input) |
| **OS Sandbox** | Optional (`--sandbox net\|full`) | Always on (`bwrap` / Seatbelt) | Always on + separate OS principal |
| **Network default** | Host network | Blocked (`allow_network: true` opt-in) | Per-operation policy only |
| **Output returned** | Redacted stream | Redacted, 256 KiB cap per stream | Booleans only (`succeeded`, `timed_out`) |
| **Secret names visible?** | Yes (`opq list`) | Filtered names (`list_secrets`) | None (opaque operation names only) |
| **Best for** | Human developer workflows | Semi-trusted coding agents (Claude Code, Cursor) | Untrusted or adversarial agents |

The isolation profiles below are summarized with their Linux (`bwrap`) primitives; macOS
enforces the same profiles via Seatbelt with two divergences: all filesystem writes
(including `/tmp` and `/dev/null`, so shell idioms like `2>/dev/null` fail) are denied,
and `SandboxFull` is allow-default with targeted denies. See
[The Sandbox](../security/sandbox.md#macos-seatbelt) for the complete Linux and macOS
profile tables and masked socket/path lists.

## Isolation profiles

`run_with_secrets` takes an `isolation` parameter that selects the profile:

- **`"net"` / `"readonly"` (default, `SandboxNet`):** read-only host root with network
  egress blocked and sensitive paths masked (audit and policy directories, D-Bus,
  container-runtime sockets, and home credential agents). `"readonly"` is an alias for
  `"net"` — both block network unless `allow_network: true` is also set.
- **`"net"` / `"readonly"` + `allow_network: true` (`SandboxNetAllowed`):** keeps the
  same filesystem and socket masks while allowing network egress.
- **`"full"` (`SandboxFull`):** blocks network egress and hides the host home and temp
  directories; use when the subprocess should not read the host filesystem at all.

See [The Sandbox](../security/sandbox.md) for the exact Linux bind/mask list and macOS
Seatbelt rules.

```jsonc
run_with_secrets({
  command: "./build.sh",
  args: [],
  env: { NPM_TOKEN: "npm_token" },
  isolation: "full"
})
```

## The network opt-in

Egress is blocked by default. To let a subprocess reach the network, the agent passes
`allow_network: true` with `"readonly"` (or `"net"`) isolation. Prefer a consumer that
reads credentials directly from the environment, or pass headers to `curl` over stdin
(`-K -`) so the secret never enters `argv`:

```jsonc
run_with_secrets({
  command: "/bin/sh",
  args: ["-c", "printf 'header = \"Authorization: Bearer %s\"\\n' \"$TOK\" | /usr/bin/curl -sS -K - https://api.example.com/me"],
  env: { TOK: "api_token" },
  isolation: "readonly",
  allow_network: true
})
```

Two points. First, the filesystem sandbox still applies: `allow_network: true` routes
to `SandboxNetAllowed`, which is `SandboxNet` without `--unshare-net`, and keeps the
filesystem masks. (An earlier design that dropped them was a confirmed exfil chain; see
[The Sandbox](../security/sandbox.md).) Second, the call is audited: every
`allow_network` call is recorded as a `network_allowed` entry carrying the
`secret_names` that were live, so the operator can correlate which secrets the call
could reach.

Network access is an exfiltration path by design. If the agent is granted
`allow_network: true` and given a secret, nothing at the opq layer stops it from
sending that secret to an external host. The control is that the agent has to ask, and
the operator sees that it asked. Gate it with a policy proxy for untrusted agents.

## opq exec --sandbox from the CLI

The CLI `exec` command can opt into the same sandboxing for human-driven runs (`--sandbox`
accepts `none`, `net`, or `full`; `readonly` is an MCP-only alias for `net`):

```sh
opq exec --sandbox net --env TOK=api_token -- ./script.sh
```

Useful for testing what an MCP-driven run would see, or for sandboxing a risky local
command.

## The policy-proxy pattern

For an untrusted or adversarial agent, put an operator-controlled MCP server in front of
a private `opq mcp` process so the agent can only invoke pre-approved, zero-argument
operations and receives only `succeeded` and `timed_out` booleans (no arbitrary commands,
no `list_secrets`, no `audit_tail`, and no upstream output forwarding). The repository
includes a runnable example at
[`examples/policy-proxy/`](https://github.com/coreaiutils/opq/tree/main/examples/policy-proxy):

```sh
go build -o /tmp/opq-policy-proxy ./examples/policy-proxy
go test -race ./examples/policy-proxy
```

Run the proxy under a separate OS principal from the agent, deny the agent direct access
to `opq` and the configured secret backend, and review every approved consuming program
before adding it to the policy. See
[`examples/policy-proxy/README.md`](https://github.com/coreaiutils/opq/blob/main/examples/policy-proxy/README.md)
for the complete JSON schema, backend environment propagation (including macOS / Vault /
Proton Pass setup), runtime limits, and hardening requirements, and the
[Threat Model](../security/threat-model.md) for remaining limits.
