# Fixed-operation MCP policy proxy

This opt-in example exposes only operations approved by the operator. An agent chooses
an operation name and supplies `{}`. It cannot choose a command, arguments, secret
mapping, timeout, network permission, or isolation profile. The proxy privately calls
`opq mcp` and returns only `succeeded` and `timed_out` booleans. Upstream output,
errors, metadata, and secret names are never forwarded.

The supplied policy approves no operations. The example is a deployment wrapper;
it does not add policy files to the opq CLI.

## Build and configure

From the repository root:

```sh
go build -o /tmp/opq-policy-proxy ./examples/policy-proxy
go test -race ./examples/policy-proxy
```

An operator installs the binary and a policy outside every directory the agent can
modify. For example, on a Unix host with an operator-managed `/usr/local/libexec`:

```sh
sudo install -d -m 0755 /usr/local/libexec /etc/opq-policy-proxy
sudo install -o root -m 0755 /tmp/opq-policy-proxy /usr/local/libexec/opq-policy-proxy
sudo install -o root -m 0644 examples/policy-proxy/policy.example.json /etc/opq-policy-proxy/policy.json
```

Set `opq` in the policy to the absolute path of a trusted opq binary (v1.3.0 or later). Protect
that binary, every approved program, their parent directories, scripts, libraries,
and configuration from agent writes. The JSON stores names and fixed arguments,
never credential values. Provision credentials separately through your configured
secret backend (Linux Secret Service keyring, HashiCorp Vault, or Proton Pass).

The proxy launches `<opq> mcp` without a `--backend` flag; backend selection and
remote-backend credentials are inherited from the proxy process's environment
(`OPQ_BACKEND`, `VAULT_ADDR`, `VAULT_TOKEN`, `OPQ_VAULT_*`, `OPQ_PROTON_*`). On macOS
(where local Keychain storage is unsupported and the default `keyring` backend fails
closed), set `OPQ_BACKEND=vault` or `OPQ_BACKEND=proton-pass` plus the backend
variables in the proxy's environment. Because the proxy's environment carries backend
master credentials, isolate the agent under a separate OS principal so it cannot
inspect the proxy process environment or invoke the backend directly.

Run the proxy as the trusted principal that holds access to the configured secret backend:

```sh
/usr/local/libexec/opq-policy-proxy --config /etc/opq-policy-proxy/policy.json
```

Register that command as the agent's stdio MCP server. Do not also expose the upstream
`opq mcp`, unrestricted `opq exec`, or another route to the secret backend. An agent with
unrestricted shell access as the same OS principal can bypass this wrapper. Separate
the agent's OS permissions and tools from the trusted proxy's authority when that
threat is in scope. The `--config` permission check only verifies that the target is a
regular file not writable by group or others (`mode & 0o022 == 0`); it does not check
parent-directory ownership or reject symlinks, so protect the full path. A file
permission check alone cannot establish principal separation.

## Approve a fixed operation

The operator can replace the empty `operations` array with a reviewed operation. This
example performs a local smoke check and uses no credentials:

```json
{
  "opq": "/usr/local/bin/opq",
  "operations": [
    {
      "name": "local_probe",
      "description": "Run a local smoke check without credentials.",
      "command": "/usr/bin/true",
      "args": [],
      "env": {},
      "timeout_seconds": 5,
      "allow_network": false,
      "isolation": "full"
    }
  ]
}
```

The agent sees only the `local_probe` tool and calls it with `{}`. Each operation may
include an optional `description` (up to 512 bytes; printable characters, spaces, and
tabs only) to help the agent pick the right tool; the proxy appends `"Takes no arguments;
returns status only."` to keep the contract explicit. For an authenticated
operation, use a protected consumer program that reads the credential directly from
its environment, then set an exact mapping such as `"env": {"API_TOKEN":"provider_token"}`.
Keep endpoint and request behavior fixed in that reviewed program or its protected
configuration. Secret names are references; never put values in `args` or the policy.

The parser rejects unknown and duplicate JSON fields, duplicate operation names,
relative executable paths, invalid descriptions or environment mappings, and unsupported
limits or isolation combinations, naming the specific operation and field in the error.
`run_with_secrets`, `list_secrets`, and `audit_tail` are reserved
names. Calls with any arguments are rejected by both the closed input schema and a
runtime check. Two operations can run concurrently; excess calls fail immediately.
Each operation has its own 1–600 second deadline. Upstream initialization is bounded
at ten seconds; if upstream startup fails (such as a missing or non-executable `opq`
binary, a failed OS sandbox probe, an invalid `OPQ_BACKEND` value, or a handshake
timeout), the proxy emits a sanitized diagnostic hint (never raw upstream stderr) so
operators can troubleshoot with `opq doctor`. Because `opq mcp` opens the secret backend
lazily on secret-backed tool calls rather than at startup, a misconfigured backend (such
as `OPQ_BACKEND` unset on macOS) allows startup and `env: {}` operations to succeed while
secret-backed calls return `{"succeeded": false, "timed_out": false}` (verify backend
connectivity with `opq doctor` in the proxy's environment). Client EOF,
connection failure, and SIGTERM cancel active operation
requests before the server waits for shutdown. The private upstream then receives stdin
EOF so opq can cancel and reap consuming subprocesses; the SDK has a bounded signal
and kill fallback if that upstream does not exit.

## Review the consuming program

A fixed executable and argv do not validate the program's behavior. Network-enabled
operations require `"isolation":"readonly"` (or `"isolation":"net"`) and remain potential egress channels. Review
redirect handling, proxy environment/configuration, DNS and TLS validation, native
configuration loading, plugins, subprocess execution, and writable inputs. Disable
redirects and ambient proxies where the workflow does not require them. The proxy
fixes permission to use the network; it does not implement a destination firewall.

Avoid shell snippets that expand credentials into argv, even with fixed command text.
Use native environment-based authentication in the consuming program. A permitted
script that reads agent-writable files can restore arbitrary behavior, so protect its
inputs or give it a narrower sandbox.

The two returned booleans and request timing still disclose coarse status. Approved
operations must be reviewed to ensure that the status itself does not encode secret
material. This example intentionally provides no raw-output escape hatch.
