#!/usr/bin/env python3
"""Permanent, reproducible End-to-End verification harness for opq.

Stdlib-only Python 3 (zero external pip dependencies).

Subcommands:
  verify  (default) Build opq + examples/policy-proxy into a temp dir, start an
          isolated hashicorp/vault:1.19 dev container on an ephemeral localhost
          port, run all E2E suites with isolated XDG_STATE_HOME, and always
          clean up the container and temp files.
  up      Start an isolated hashicorp/vault:1.19 dev container and wait for
          /v1/sys/health.
  down    Stop and remove the Vault E2E container (idempotent).
  status  Check prerequisites (docker/podman, go, bwrap, pass-cli) and Vault
          container health.
  reset   Recreate the Vault E2E container cleanly (down + up).
"""

import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_VAULT_IMAGE = os.environ.get("OPQ_E2E_VAULT_IMAGE", "hashicorp/vault:1.19")
DEFAULT_CONTAINER_NAME = "opq-e2e-vault"
DEFAULT_PORT = 18200
DEFAULT_ROOT_TOKEN = "opq-e2e-root-token"

POLICY_HCL = """
path "secret/data/opq/*" {
  capabilities = ["read", "create", "update"]
}
path "secret/metadata/opq/*" {
  capabilities = ["read", "delete", "list"]
}
path "secret/metadata/opq" {
  capabilities = ["list"]
}
""".strip()


# ---------------------------------------------------------------------------
# Helpers: container runtime, networking, Vault HTTP API, subprocesses, MCP
# ---------------------------------------------------------------------------


def detect_runtime(preferred=None):
    """Detect docker or podman CLI."""
    candidates = []
    if preferred:
        candidates.append(preferred)
    env_rt = os.environ.get("OPQ_E2E_RUNTIME")
    if env_rt and env_rt not in candidates:
        candidates.append(env_rt)
    for rt in ("docker", "podman"):
        if rt not in candidates:
            candidates.append(rt)
    for rt in candidates:
        if shutil.which(rt):
            return rt
    return None


def pick_free_port():
    """Bind to localhost:0 to find an available ephemeral port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def vault_health(vault_addr, timeout=2.0):
    """Return True if Vault /v1/sys/health responds with HTTP 200."""
    url = vault_addr.rstrip("/") + "/v1/sys/health"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def wait_for_vault(vault_addr, timeout=30.0):
    """Poll /v1/sys/health until HTTP 200 or timeout expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if vault_health(vault_addr, timeout=1.5):
            return True
        time.sleep(0.25)
    return False


def vault_api(vault_addr, method, path, token, payload=None, timeout=5.0):
    """Call Vault HTTP API and return (status_code, parsed_json_dict)."""
    url = vault_addr.rstrip("/") + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("X-Vault-Token", token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {"raw": raw.decode(errors="replace")}
        return e.code, body


def container_exists(runtime, name):
    r = subprocess.run(
        [runtime, "inspect", "--format", "{{.State.Status}}", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if r.returncode != 0:
        return None
    return r.stdout.strip()


def container_port(runtime, name):
    """Return host port mapped to 8200/tcp for a running container, or None."""
    r = subprocess.run(
        [runtime, "port", name, "8200/tcp"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return None
    # e.g. "127.0.0.1:18200"
    line = r.stdout.strip().splitlines()[0]
    try:
        return int(line.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None


def container_down(runtime, name, quiet=False):
    """Stop and remove a container if it exists (idempotent)."""
    r = subprocess.run(
        [runtime, "rm", "-f", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if not quiet:
        if r.returncode == 0:
            print(f"Removed container {name}")
        else:
            print(f"Container {name} not present")


def container_up(runtime, name, port, image, root_token, quiet=False):
    """Start an isolated Vault dev container and wait for /v1/sys/health."""
    if port == 0:
        port = pick_free_port()

    existing = container_exists(runtime, name)
    if existing is not None:
        if not quiet:
            print(f"Removing existing container {name} (state={existing})...")
        container_down(runtime, name, quiet=True)

    cmd = [
        runtime,
        "run",
        "-d",
        "--name",
        name,
        "-p",
        f"127.0.0.1:{port}:8200",
        "-e",
        f"VAULT_DEV_ROOT_TOKEN_ID={root_token}",
        "-e",
        "VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
        image,
    ]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to start Vault container: {r.stderr.strip()}")

    vault_addr = f"http://127.0.0.1:{port}"
    if not wait_for_vault(vault_addr, timeout=30.0):
        logs = subprocess.run(
            [runtime, "logs", name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        ).stdout
        container_down(runtime, name, quiet=True)
        raise RuntimeError(
            f"Vault did not become healthy at {vault_addr} within 30s.\nLogs:\n{logs}"
        )

    if not quiet:
        print(f"Vault container {name} is healthy:")
        print(f"  VAULT_ADDR={vault_addr}")
        print(f"  VAULT_TOKEN={root_token}")
        print("  OPQ_VAULT_ALLOW_INSECURE_HTTP=1")
    return vault_addr, port


def mint_scoped_token(vault_addr, root_token, policy_name="opq-e2e"):
    """Install the exact documented least-privilege policy and mint a non-root token."""
    st, body = vault_api(
        vault_addr,
        "PUT",
        f"/v1/sys/policies/acl/{policy_name}",
        token=root_token,
        payload={"policy": POLICY_HCL},
    )
    if st not in (200, 204):
        raise RuntimeError(f"Failed to create Vault ACL policy: HTTP {st} {body}")

    st, tok_body = vault_api(
        vault_addr,
        "POST",
        "/v1/auth/token/create",
        token=root_token,
        payload={"policies": [policy_name], "no_default_policy": True, "ttl": "1h"},
    )
    if st != 200:
        raise RuntimeError(f"Failed to create scoped Vault token: HTTP {st} {tok_body}")
    return tok_body["auth"]["client_token"], tok_body["auth"]["policies"]


def clean_env(overrides=None):
    """Build a deterministic environment scrubbing ambient OPQ_/VAULT_/PROTON_PASS_ vars."""
    merged = os.environ.copy()
    for k in list(merged.keys()):
        if k.startswith(("OPQ_", "VAULT_", "PROTON_PASS_")):
            del merged[k]
    if overrides:
        merged.update(overrides)
    return merged


def run_opq(opq_bin, args, env=None, stdin_bytes=None, timeout=20):
    return subprocess.run(
        [opq_bin] + args,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(env),
        timeout=timeout,
    )


def mcp_call(proc, req_id, method, params=None):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    proc.stdin.write((json.dumps(msg) + "\n").encode())
    proc.stdin.flush()
    while True:
        raw = proc.stdout.readline()
        if not raw:
            stderr_out = ""
            if proc.stderr:
                try:
                    stderr_out = proc.stderr.read().decode(errors="replace")
                except Exception:
                    pass
            raise RuntimeError(
                f"MCP server closed stdout unexpectedly (stderr={stderr_out!r})"
            )
        resp = json.loads(raw.decode())
        if resp.get("id") == req_id:
            return resp


def mcp_notify(proc, method, params=None):
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    proc.stdin.write((json.dumps(msg) + "\n").encode())
    proc.stdin.flush()


# ---------------------------------------------------------------------------
# Verification harness
# ---------------------------------------------------------------------------


class Recorder:
    def __init__(self):
        self.results = []

    def record(self, area, name, passed, detail="", skipped=False):
        if skipped:
            status = "SKIP"
        else:
            status = "PASS" if passed else "FAIL"
        self.results.append(
            {"area": area, "name": name, "status": status, "detail": detail}
        )
        suffix = f" -- {detail}" if detail else ""
        print(f"[{status}] {area} :: {name}{suffix}", flush=True)

    def counts(self):
        passed = sum(1 for r in self.results if r["status"] == "PASS")
        failed = sum(1 for r in self.results if r["status"] == "FAIL")
        skipped = sum(1 for r in self.results if r["status"] == "SKIP")
        return passed, failed, skipped


def build_binaries(tmpdir):
    """Build opq and examples/policy-proxy into tmpdir."""
    opq_bin = os.path.join(tmpdir, "opq")
    proxy_bin = os.path.join(tmpdir, "opq-policy-proxy")

    print(f"Building opq -> {opq_bin} ...", flush=True)
    r = subprocess.run(
        ["go", "build", "-o", opq_bin, "."],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"go build opq failed:\n{r.stderr}")

    print(f"Building examples/policy-proxy -> {proxy_bin} ...", flush=True)
    r = subprocess.run(
        ["go", "build", "-o", proxy_bin, "./examples/policy-proxy"],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"go build policy-proxy failed:\n{r.stderr}")

    return opq_bin, proxy_bin


def write_proton_shim(tmpdir):
    """Create a controlled fake pass-cli supporting 1.x & 2.x JSON shapes + hostile stderr."""
    shim_path = os.path.join(tmpdir, "fake-pass-cli")
    with open(shim_path, "w") as f:
        f.write(
            """#!/usr/bin/env python3
import json, os, sys
mode = os.environ.get("FAKE_PASS_MODE", "v2")
args = sys.argv[1:]
if args[:2] == ["item", "list"]:
    if mode == "v1":
        print(json.dumps({"items": [
            {"id": "i1", "share_id": "s1", "content": {"title": "github_token", "password": "MUST_NOT_LEAK_FROM_LIST"}},
            {"id": "i2", "share_id": "s1", "content": {"title": "My Bank Login (Invalid Name)"}},
            {"id": "i3", "share_id": "s1", "content": {"title": "dup_key"}},
            {"id": "i4", "share_id": "s1", "content": {"title": "dup_key"}},
        ]}))
    elif mode == "v2":
        print(json.dumps({"items": [
            {"id": "i1", "share_id": "s1", "title": "github_token"},
            {"id": "i2", "share_id": "s1", "title": "My Bank Login (Invalid Name)"},
            {"id": "i3", "share_id": "s1", "title": "dup_key"},
            {"id": "i4", "share_id": "s1", "title": "dup_key"},
        ]}))
    elif mode == "fail_stderr":
        sys.stderr.write("FATAL SECRET_LEAK_ON_STDERR_XYZ\\n")
        sys.exit(1)
    sys.exit(0)
if args[:2] == ["item", "view"]:
    if mode == "fail_stderr":
        sys.stderr.write("FATAL SECRET_LEAK_ON_STDERR_XYZ\\n")
        sys.exit(1)
    if "--item-id" in args and args[args.index("--item-id") + 1] == "i1":
        sys.stdout.write("ghp_ProtonPassSecretValue999\\n")
        sys.exit(0)
    sys.exit(1)
sys.exit(2)
"""
        )
    os.chmod(shim_path, stat.S_IRWXU)
    return shim_path


def run_verify(args):
    runtime = detect_runtime(args.runtime)
    if not runtime:
        print("ERROR: neither docker nor podman found on PATH", file=sys.stderr)
        return 2
    if not shutil.which("go"):
        print("ERROR: go not found on PATH", file=sys.stderr)
        return 2
    if not shutil.which("bwrap"):
        print("ERROR: bwrap (bubblewrap) not found on PATH", file=sys.stderr)
        return 2

    container_name = (
        args.container_name
        if args.container_name
        else f"opq-e2e-vault-{os.getpid()}-{secrets.token_hex(4)}"
    )
    port = args.port if args.port is not None else 0
    root_token = args.root_token
    image = args.image

    tmpdir = tempfile.mkdtemp(prefix="opq-e2e-")
    xdg_state = os.path.join(tmpdir, "state")
    os.makedirs(xdg_state, exist_ok=True)
    base_env = {"XDG_STATE_HOME": xdg_state}

    started_container = False

    def cleanup():
        nonlocal started_container
        if started_container:
            container_down(runtime, container_name, quiet=True)
            started_container = False
        shutil.rmtree(tmpdir, ignore_errors=True)

    def handle_signal(signum, _frame):
        cleanup()
        sys.exit(128 + signum)

    prev_sigint = signal.signal(signal.SIGINT, handle_signal)
    prev_sigterm = signal.signal(signal.SIGTERM, handle_signal)

    rec = Recorder()
    try:
        opq_bin, proxy_bin = build_binaries(tmpdir)

        print(f"Starting isolated Vault container ({image})...", flush=True)
        vault_addr, bound_port = container_up(
            runtime, container_name, port, image, root_token, quiet=True
        )
        started_container = True
        print(f"Vault ready at {vault_addr} (container={container_name})\n", flush=True)

        # ------------------------------------------------------------------
        # SUITE A: Backend Selector & Guards
        # ------------------------------------------------------------------
        r = run_opq(opq_bin, ["--backend", "bogus", "list"], env=base_env)
        rec.record(
            "Selector",
            "reject unknown --backend flag",
            r.returncode != 0,
            f"rc={r.returncode}",
        )

        r = run_opq(opq_bin, ["list"], env={**base_env, "OPQ_BACKEND": "bogus"})
        rec.record(
            "Selector",
            "reject unknown OPQ_BACKEND env",
            r.returncode != 0,
            f"rc={r.returncode}",
        )

        r = run_opq(
            opq_bin,
            ["--backend", "vault", "list"],
            env={**base_env, "VAULT_ADDR": vault_addr, "VAULT_TOKEN": root_token},
        )
        rec.record(
            "Vault-Guard",
            "reject http:// VAULT_ADDR without opt-in",
            r.returncode != 0 and b"https" in r.stderr.lower(),
            r.stderr.decode(errors="replace").strip(),
        )

        r = run_opq(
            opq_bin,
            ["--backend", "vault", "list"],
            env={
                **base_env,
                "VAULT_ADDR": vault_addr,
                "OPQ_VAULT_ALLOW_INSECURE_HTTP": "1",
            },
        )
        rec.record(
            "Vault-Guard",
            "reject missing VAULT_TOKEN",
            r.returncode != 0 and b"VAULT_TOKEN" in r.stderr,
            r.stderr.decode(errors="replace").strip(),
        )

        scoped_token, policies = mint_scoped_token(vault_addr, root_token)
        rec.record(
            "Vault-Policy",
            "mint least-privilege token (exact documented ACL)",
            policies == ["opq-e2e"],
            f"policies={policies}",
        )

        vault_env = {
            **base_env,
            "OPQ_BACKEND": "vault",
            "VAULT_ADDR": vault_addr,
            "VAULT_TOKEN": scoped_token,
            "OPQ_VAULT_ALLOW_INSECURE_HTTP": "1",
        }

        r = run_opq(
            opq_bin,
            ["--backend", "vault", "list"],
            env={**vault_env, "OPQ_BACKEND": "proton-pass"},
        )
        rec.record(
            "Selector",
            "--backend flag overrides OPQ_BACKEND env",
            r.returncode == 0,
            f"rc={r.returncode}",
        )

        # ------------------------------------------------------------------
        # SUITE B: Vault Least-Privilege Full CLI Lifecycle
        # ------------------------------------------------------------------
        secret_val = b"sk-live-e2e-SuperSecretValue-987654321"
        r = run_opq(
            opq_bin,
            ["set", "api_key", "--ttl", "1h"],
            env=vault_env,
            stdin_bytes=secret_val,
        )
        rec.record(
            "Vault-CLI",
            "set secret with --ttl 1h (scoped token)",
            r.returncode == 0,
            r.stderr.decode(errors="replace").strip(),
        )

        r = run_opq(
            opq_bin,
            ["set", "api_key", "--no-clobber"],
            env=vault_env,
            stdin_bytes=b"other",
        )
        rec.record(
            "Vault-CLI",
            "set --no-clobber refuses overwrite",
            r.returncode != 0,
            r.stderr.decode(errors="replace").strip(),
        )

        r_nul = run_opq(
            opq_bin,
            ["set", "nul_secret"],
            env=vault_env,
            stdin_bytes=b"\x00\x01bad",
        )
        rec.record(
            "Vault-Guard",
            "set rejects NUL bytes at source",
            r_nul.returncode != 0 and b"NUL" in r_nul.stderr,
            r_nul.stderr.decode(errors="replace").strip(),
        )

        bin_val = b"utf8-\xc3\xa9-special-!@#$-secret"
        r = run_opq(opq_bin, ["set", "bin_secret"], env=vault_env, stdin_bytes=bin_val)
        rec.record(
            "Vault-CLI",
            "set UTF-8 + special chars secret",
            r.returncode == 0,
            r.stderr.decode(errors="replace").strip(),
        )

        ml_val = b"line1\nline2\n\ttabbed-!@#$%^&*()"
        want_ml_sha = hashlib.sha256(ml_val).hexdigest()
        r_ml_set = run_opq(
            opq_bin, ["set", "ml_secret"], env=vault_env, stdin_bytes=ml_val
        )
        r_ml_exec = run_opq(
            opq_bin,
            [
                "exec",
                "-e",
                "ML=ml_secret",
                "--",
                sys.executable,
                "-c",
                "import hashlib,os; print(hashlib.sha256(os.environ['ML'].encode()).hexdigest())",
            ],
            env=vault_env,
        )
        rec.record(
            "Vault-Integrity",
            "multiline + special chars round-trip exact SHA-256",
            r_ml_set.returncode == 0
            and r_ml_exec.returncode == 0
            and want_ml_sha in r_ml_exec.stdout.decode(errors="replace"),
            r_ml_exec.stdout.decode(errors="replace").strip(),
        )

        r = run_opq(opq_bin, ["list", "--json"], env=vault_env)
        list_ok = False
        if r.returncode == 0:
            items = json.loads(r.stdout.decode())
            names = [it["name"] for it in items]
            list_ok = (
                "api_key" in names
                and "bin_secret" in names
                and "ml_secret" in names
                and not any(n.startswith("meta/") for n in names)
                and secret_val not in r.stdout
            )
        rec.record(
            "Vault-CLI",
            "list --json hides meta/ and secret values",
            list_ok,
            r.stdout.decode(errors="replace").strip()[:160],
        )

        r = run_opq(opq_bin, ["info", "api_key", "--json"], env=vault_env)
        info_ok = False
        if r.returncode == 0:
            info = json.loads(r.stdout.decode())
            info_ok = (
                info.get("name") == "api_key"
                and info.get("backend") == "vault"
                and str(info.get("status", "")).startswith("expires ")
                and info.get("has_value") is True
                and info.get("expires_at") is not None
            )
        rec.record(
            "Vault-CLI",
            "info --json reports vault backend + TTL",
            info_ok,
            r.stdout.decode(errors="replace").strip()[:180],
        )

        exec_env = {
            **vault_env,
            "PROTON_PASS_PASSWORD": "leaked-proton-pw",
            "PROTON_PASS_TOTP": "123456",
            "PROTON_PASS_SSH_KEY_PASSWORD_FILE": "/tmp/fake",
            "OPQ_INTERNAL_TEST": "should-not-leak",
        }
        r = run_opq(
            opq_bin,
            [
                "exec",
                "-e",
                "API=api_key",
                "--",
                "sh",
                "-c",
                'printf "raw=%s b64=%s vt=%s pp=%s pt=%s pf=%s oi=%s va=%s\\n" '
                '"$API" "$(printf %s "$API" | base64)" "$VAULT_TOKEN" '
                '"$PROTON_PASS_PASSWORD" "$PROTON_PASS_TOTP" "$PROTON_PASS_SSH_KEY_PASSWORD_FILE" '
                '"$OPQ_INTERNAL_TEST" "$VAULT_ADDR"',
            ],
            env=exec_env,
        )
        out_s = r.stdout.decode(errors="replace")
        b64_secret = base64.b64encode(secret_val).decode()
        exec_ok = (
            r.returncode == 0
            and "raw=[REDACTED:API]" in out_s
            and "b64=[REDACTED:API]" in out_s
            and secret_val.decode() not in out_s
            and b64_secret not in out_s
            and scoped_token not in out_s
            and "vt= " in out_s
            and "pp= " in out_s
            and "pt= " in out_s
            and "pf= " in out_s
            and "oi= " in out_s
            and f"va={vault_addr}" in out_s
        )
        rec.record(
            "Vault-Exec",
            "redacts raw+b64 & scrubs VAULT_TOKEN/PROTON_PASS_*/OPQ_*",
            exec_ok,
            out_s.strip(),
        )

        for sb in ("net", "full"):
            r = run_opq(
                opq_bin,
                [
                    "exec",
                    f"--sandbox={sb}",
                    "-e",
                    "API=api_key",
                    "--",
                    "sh",
                    "-c",
                    'printf "val=%s len=%d\\n" "$API" "${#API}"',
                ],
                env=vault_env,
            )
            so = r.stdout.decode(errors="replace")
            ok = (
                r.returncode == 0
                and f"len={len(secret_val)}" in so
                and "[REDACTED:API]" in so
                and secret_val.decode() not in so
            )
            rec.record(
                "Vault-Sandbox",
                f"exec --sandbox={sb} with real bwrap",
                ok,
                (so.strip() + " " + r.stderr.decode(errors="replace").strip()).strip(),
            )

        r = run_opq(opq_bin, ["get", "api_key"], env=vault_env)
        rec.record(
            "Vault-Guard",
            "opq get blocked when non-TTY",
            r.returncode != 0 and secret_val not in r.stdout,
            r.stderr.decode(errors="replace").strip(),
        )

        r = run_opq(opq_bin, ["doctor", "--json"], env=vault_env)
        doc_json = json.loads(r.stdout.decode()) if r.stdout else {}
        kr_check = next(
            (c for c in doc_json.get("checks", []) if c.get("name") == "keyring"), {}
        )
        rec.record(
            "Vault-Doctor",
            "opq doctor --json healthy with --backend vault",
            r.returncode == 0
            and str(kr_check.get("status", "")).lower() == "ok"
            and kr_check.get("details", {}).get("backend") == "vault",
            f"rc={r.returncode} status={kr_check.get('status')} summary={kr_check.get('summary')}",
        )

        r_doc_fail = run_opq(
            opq_bin, ["doctor", "--json"], env={**vault_env, "VAULT_TOKEN": "bad-tok"}
        )
        df_json = json.loads(r_doc_fail.stdout.decode()) if r_doc_fail.stdout else {}
        df_kr = next(
            (c for c in df_json.get("checks", []) if c.get("name") == "keyring"), {}
        )
        remed_str = " ".join(df_kr.get("remediation", []))
        rec.record(
            "Vault-Doctor",
            "opq doctor failure remediation is Vault-specific (no D-Bus/gnome-keyring)",
            r_doc_fail.returncode != 0
            and "dbus" not in remed_str.lower()
            and "gnome-keyring" not in remed_str.lower(),
            f"remediation={df_kr.get('remediation')}",
        )

        r = run_opq(opq_bin, ["revoke", "api_key"], env=vault_env)
        st_meta, _ = vault_api(
            vault_addr, "GET", "/v1/secret/metadata/opq/api_key", token=root_token
        )
        r_exec_rev = run_opq(
            opq_bin, ["exec", "-e", "API=api_key", "--", "true"], env=vault_env
        )
        rec.record(
            "Vault-Lifecycle",
            "revoke hard-deletes Vault versions & blocks exec",
            r.returncode == 0 and st_meta == 404 and r_exec_rev.returncode != 0,
            f"revoke_rc={r.returncode} vault_meta={st_meta} exec_rc={r_exec_rev.returncode}",
        )

        r_short = run_opq(
            opq_bin,
            ["set", "short_ttl", "--ttl", "1s"],
            env=vault_env,
            stdin_bytes=b"ephemeral-val",
        )
        time.sleep(1.3)
        r_dry = run_opq(opq_bin, ["prune", "--dry-run"], env=vault_env)
        r_prune = run_opq(opq_bin, ["prune"], env=vault_env)
        st_short, _ = vault_api(
            vault_addr, "GET", "/v1/secret/metadata/opq/short_ttl", token=root_token
        )
        rec.record(
            "Vault-Lifecycle",
            "prune --dry-run and prune hard-delete expired secret",
            r_short.returncode == 0
            and r_dry.returncode == 0
            and b"short_ttl" in r_dry.stdout
            and r_prune.returncode == 0
            and st_short == 404,
            f"dry={r_dry.stdout.decode(errors='replace').strip()!r} vault_meta={st_short}",
        )

        r_del1 = run_opq(opq_bin, ["delete", "bin_secret"], env=vault_env)
        st_del, _ = vault_api(
            vault_addr, "GET", "/v1/secret/metadata/opq/bin_secret", token=root_token
        )
        r_del2 = run_opq(opq_bin, ["delete", "bin_secret"], env=vault_env)
        rec.record(
            "Vault-Lifecycle",
            "delete hard-wipes Vault & second delete returns error",
            r_del1.returncode == 0 and st_del == 404 and r_del2.returncode != 0,
            f"del1={r_del1.returncode} vault_meta={st_del} del2={r_del2.returncode}",
        )

        # ------------------------------------------------------------------
        # SUITE C (part 1): Vault Failure Modes
        # ------------------------------------------------------------------
        st_m, _ = vault_api(
            vault_addr,
            "POST",
            "/v1/sys/mounts/kv1test",
            token=root_token,
            payload={"type": "kv", "options": {"version": "1"}},
        )
        r_kv1 = run_opq(
            opq_bin,
            ["set", "k1"],
            env={
                **vault_env,
                "VAULT_TOKEN": root_token,
                "OPQ_VAULT_MOUNT": "kv1test",
            },
            stdin_bytes=b"v1",
        )
        rec.record(
            "Vault-Failure",
            "KV v1 mount rejected cleanly (HTTP 204)",
            st_m in (200, 204) and r_kv1.returncode != 0,
            r_kv1.stderr.decode(errors="replace").strip(),
        )

        st_f, _ = vault_api(
            vault_addr,
            "POST",
            "/v1/secret/data/opq/foreign_key",
            token=root_token,
            payload={"data": {"value": "!!!not-base64!!!"}},
        )
        r_f = run_opq(
            opq_bin, ["exec", "-e", "F=foreign_key", "--", "true"], env=vault_env
        )
        rec.record(
            "Vault-Failure",
            "foreign non-base64 Vault entry fails closed",
            st_f == 200 and r_f.returncode != 0 and b"not-base64" not in r_f.stderr,
            r_f.stderr.decode(errors="replace").strip(),
        )
        vault_api(
            vault_addr, "DELETE", "/v1/secret/metadata/opq/foreign_key", token=root_token
        )

        bad_tok = "hvs.BADTOKEN_NEVER_LEAK_ME"
        r_bad = run_opq(opq_bin, ["list"], env={**vault_env, "VAULT_TOKEN": bad_tok})
        rec.record(
            "Vault-Failure",
            "bad VAULT_TOKEN returns 403 without leaking token",
            r_bad.returncode != 0
            and b"403" in r_bad.stderr
            and bad_tok.encode() not in r_bad.stderr,
            r_bad.stderr.decode(errors="replace").strip(),
        )

        dead_port = pick_free_port()
        r_unreach = run_opq(
            opq_bin,
            ["list"],
            env={**vault_env, "VAULT_ADDR": f"http://127.0.0.1:{dead_port}"},
        )
        rec.record(
            "Vault-Failure",
            "unreachable Vault (connection refused) fails cleanly without token leak",
            r_unreach.returncode != 0 and scoped_token.encode() not in r_unreach.stderr,
            r_unreach.stderr.decode(errors="replace").strip(),
        )

        # ------------------------------------------------------------------
        # SUITE D: Vault Concurrency (10 parallel workers)
        # ------------------------------------------------------------------
        def conc_worker(i):
            name = f"conc_{i}"
            val = f"conc-secret-{i}-xyz".encode()
            rs = run_opq(opq_bin, ["set", name], env=vault_env, stdin_bytes=val)
            if rs.returncode != 0:
                return f"set {name} failed: {rs.stderr.decode(errors='replace')}"
            re_ = run_opq(
                opq_bin,
                ["exec", "-e", f"S={name}", "--", "sh", "-c", 'printf "%s" "$S"'],
                env=vault_env,
            )
            if (
                re_.returncode != 0
                or "[REDACTED:S]" not in re_.stdout.decode(errors="replace")
                or val in re_.stdout
            ):
                return f"exec {name} failed: rc={re_.returncode} out={re_.stdout!r}"
            rd = run_opq(opq_bin, ["delete", name], env=vault_env)
            if rd.returncode != 0:
                return f"delete {name} failed: {rd.stderr.decode(errors='replace')}"
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            errs = [e for e in ex.map(conc_worker, range(10)) if e is not None]
        rec.record(
            "Vault-Concurrency",
            "10 parallel set/exec/delete workers",
            len(errs) == 0,
            f"errors={errs[:2]}",
        )

        # ------------------------------------------------------------------
        # SUITE E: Real `opq mcp` over stdio JSON-RPC (Vault + bwrap)
        # ------------------------------------------------------------------
        mcp_secret_val = b"mcp-vault-super-secret-42"
        r = run_opq(
            opq_bin, ["set", "mcp_secret"], env=vault_env, stdin_bytes=mcp_secret_val
        )
        if r.returncode != 0:
            raise RuntimeError(
                f"Failed to set mcp_secret: {r.stderr.decode(errors='replace')}"
            )

        mcp_proc = subprocess.Popen(
            [opq_bin, "--backend", "vault", "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(vault_env),
        )
        try:
            mcp_call(
                mcp_proc,
                1,
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-test", "version": "1.0"},
                },
            )
            mcp_notify(mcp_proc, "notifications/initialized")

            tools_r = mcp_call(mcp_proc, 2, "tools/list", {})
            tool_names = [t["name"] for t in tools_r.get("result", {}).get("tools", [])]
            rec.record(
                "Vault-MCP",
                "tools/list has list_secrets, run_with_secrets, audit_tail and NO get_secret_value",
                "list_secrets" in tool_names
                and "run_with_secrets" in tool_names
                and "audit_tail" in tool_names
                and "get_secret_value" not in tool_names,
                f"tools={tool_names}",
            )

            ls_r = mcp_call(
                mcp_proc, 3, "tools/call", {"name": "list_secrets", "arguments": {}}
            )
            ls_text = json.dumps(ls_r)
            rec.record(
                "Vault-MCP",
                "list_secrets returns mcp_secret without value",
                "mcp_secret" in ls_text and mcp_secret_val.decode() not in ls_text,
                ls_text[:160],
            )

            run_r = mcp_call(
                mcp_proc,
                4,
                "tools/call",
                {
                    "name": "run_with_secrets",
                    "arguments": {
                        "command": "sh",
                        "args": ["-c", 'printf "s=%s vt=%s" "$S" "$VAULT_TOKEN"'],
                        "env": {"S": "mcp_secret"},
                    },
                },
            )
            run_text = json.dumps(run_r)
            rec.record(
                "Vault-MCP",
                "run_with_secrets (sandbox=full) redacts secret & hides VAULT_TOKEN",
                run_r.get("result", {}).get("isError") is not True
                and "[REDACTED:S]" in run_text
                and mcp_secret_val.decode() not in run_text
                and scoped_token not in run_text
                and "vt=" in run_text,
                run_text[:220],
            )

            miss_r = mcp_call(
                mcp_proc,
                5,
                "tools/call",
                {
                    "name": "run_with_secrets",
                    "arguments": {"command": "true", "env": {"S": "does_not_exist"}},
                },
            )
            rev_r = mcp_call(
                mcp_proc,
                6,
                "tools/call",
                {
                    "name": "run_with_secrets",
                    "arguments": {"command": "true", "env": {"S": "api_key"}},
                },
            )
            miss_msg = json.dumps(miss_r.get("result", {})).replace(
                "does_not_exist", "<SECRET>"
            )
            rev_msg = json.dumps(rev_r.get("result", {})).replace("api_key", "<SECRET>")
            rec.record(
                "Vault-MCP",
                "missing vs revoked secret returns identical collapsed error",
                miss_r.get("result", {}).get("isError") is True
                and miss_msg == rev_msg,
                f"miss==rev: {miss_msg == rev_msg}",
            )

            tail_r = mcp_call(
                mcp_proc,
                7,
                "tools/call",
                {"name": "audit_tail", "arguments": {"limit": 10}},
            )
            tail_text = json.dumps(tail_r)
            rec.record(
                "Vault-MCP",
                "audit_tail strips self-entry and leaks no secret/token",
                mcp_secret_val.decode() not in tail_text
                and scoped_token not in tail_text
                and "audit_tail" not in tail_text,
                f"len={len(tail_text)}",
            )
        finally:
            mcp_proc.terminate()
            mcp_proc.wait(timeout=5)

        # ------------------------------------------------------------------
        # SUITE F: Real `examples/policy-proxy` over stdio JSON-RPC (Vault)
        # ------------------------------------------------------------------
        policy_path = os.path.join(tmpdir, "policy.json")
        policy_cfg = {
            "opq": opq_bin,
            "operations": [
                {
                    "name": "check_vault_secret",
                    "description": "Verify Vault secret is injected without leaking stdout.",
                    "command": "/bin/sh",
                    "args": [
                        "-c",
                        'test -n "$API_SECRET" && printf "LEAK=%s\\n" "$API_SECRET"',
                    ],
                    "env": {"API_SECRET": "mcp_secret"},
                    "timeout_seconds": 10,
                    "allow_network": False,
                    "isolation": "full",
                }
            ],
        }
        with open(policy_path, "w") as f:
            json.dump(policy_cfg, f)
        os.chmod(policy_path, 0o600)

        proxy_proc = subprocess.Popen(
            [proxy_bin, "--config", policy_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(vault_env),
        )
        try:
            mcp_call(
                proxy_proc,
                1,
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-policy-proxy", "version": "1.0"},
                },
            )
            mcp_notify(proxy_proc, "notifications/initialized")

            ptools_r = mcp_call(proxy_proc, 2, "tools/list", {})
            ptool_names = [
                t["name"] for t in ptools_r.get("result", {}).get("tools", [])
            ]
            rec.record(
                "Policy-Proxy",
                "tools/list exposes ONLY approved fixed operation",
                ptool_names == ["check_vault_secret"],
                f"tools={ptool_names}",
            )

            pop_r = mcp_call(
                proxy_proc,
                3,
                "tools/call",
                {"name": "check_vault_secret", "arguments": {}},
            )
            pop_text = json.dumps(pop_r)
            sc = pop_r.get("result", {}).get("structuredContent", {})
            rec.record(
                "Policy-Proxy",
                "approved op executes with Vault secret & leaks zero output/secret/token",
                pop_r.get("result", {}).get("isError") is not True
                and sc.get("succeeded") is True
                and sc.get("timed_out") is False
                and mcp_secret_val.decode() not in pop_text
                and scoped_token not in pop_text
                and "LEAK=" not in pop_text,
                pop_text[:220],
            )

            parg_r = mcp_call(
                proxy_proc,
                4,
                "tools/call",
                {
                    "name": "check_vault_secret",
                    "arguments": {"command": "/bin/sh", "args": ["-c", "id"]},
                },
            )
            parg_rejected = (
                "error" in parg_r or parg_r.get("result", {}).get("isError") is True
            )
            rec.record(
                "Policy-Proxy",
                "rejects unexpected arguments on approved operation",
                parg_rejected,
                json.dumps(parg_r)[:180],
            )

            parb_r = mcp_call(
                proxy_proc,
                5,
                "tools/call",
                {
                    "name": "run_with_secrets",
                    "arguments": {"command": "/bin/sh", "args": ["-c", "id"]},
                },
            )
            parb_rejected = (
                "error" in parb_r or parb_r.get("result", {}).get("isError") is True
            )
            rec.record(
                "Policy-Proxy",
                "rejects arbitrary/unapproved tool call (run_with_secrets)",
                parb_rejected,
                json.dumps(parb_r)[:180],
            )
        finally:
            proxy_proc.terminate()
            proxy_proc.wait(timeout=5)

        # ------------------------------------------------------------------
        # SUITE C (part 2): Vault Restart Recovery
        # ------------------------------------------------------------------
        r_stop = subprocess.run(
            [runtime, "stop", container_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        r_down_list = run_opq(opq_bin, ["list"], env=vault_env)
        r_start = subprocess.run(
            [runtime, "start", container_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        healthy_after = wait_for_vault(vault_addr, timeout=30.0)
        # Dev-mode Vault uses in-memory storage, so re-mint ACL policy & token after restart.
        recovered_ok = False
        recovery_detail = ""
        if healthy_after:
            new_tok, _ = mint_scoped_token(vault_addr, root_token)
            rec_env = {**vault_env, "VAULT_TOKEN": new_tok}
            rs1 = run_opq(
                opq_bin,
                ["set", "after_restart"],
                env=rec_env,
                stdin_bytes=b"recovered-secret-val",
            )
            re1 = run_opq(
                opq_bin,
                [
                    "exec",
                    "-e",
                    "R=after_restart",
                    "--",
                    "sh",
                    "-c",
                    'printf "r=%s" "$R"',
                ],
                env=rec_env,
            )
            rd1 = run_opq(opq_bin, ["doctor", "--json"], env=rec_env)
            recovered_ok = (
                rs1.returncode == 0
                and re1.returncode == 0
                and "r=[REDACTED:R]" in re1.stdout.decode(errors="replace")
                and b"recovered-secret-val" not in re1.stdout
                and rd1.returncode == 0
            )
            recovery_detail = f"stop_rc={r_stop.returncode} down_list_rc={r_down_list.returncode} start_rc={r_start.returncode} set={rs1.returncode} exec={re1.returncode} doctor={rd1.returncode}"
        else:
            recovery_detail = "Vault did not recover after restart"
        rec.record(
            "Vault-Recovery",
            "container stop -> transient failure -> start -> clean recovery",
            r_stop.returncode == 0
            and r_down_list.returncode != 0
            and scoped_token.encode() not in r_down_list.stderr
            and r_start.returncode == 0
            and healthy_after
            and recovered_ok,
            recovery_detail,
        )

        # ------------------------------------------------------------------
        # SUITE G: Proton Pass (real pass-cli if present + 1.x/2.x shim)
        # ------------------------------------------------------------------
        if shutil.which("pass-cli"):
            r_real_pp = run_opq(
                opq_bin,
                ["--backend", "proton-pass", "list"],
                env={**base_env, "OPQ_PROTON_VAULT": "Personal"},
            )
            rec.record(
                "Proton-Real",
                "real pass-cli unauthenticated fails closed without stderr leak",
                r_real_pp.returncode != 0
                and b"pass-cli item list failed" in r_real_pp.stderr,
                r_real_pp.stderr.decode(errors="replace").strip(),
            )
        else:
            rec.record(
                "Proton-Real",
                "real pass-cli unauthenticated fails closed",
                True,
                "pass-cli not found on PATH",
                skipped=True,
            )

        shim_path = write_proton_shim(tmpdir)
        pp_env = {}
        for mode in ("v1", "v2"):
            pp_env = {
                **base_env,
                "OPQ_BACKEND": "proton-pass",
                "OPQ_PROTON_PASS_CLI": shim_path,
                "OPQ_PROTON_VAULT": "DevVault",
                "FAKE_PASS_MODE": mode,
                "PROTON_PASS_PASSWORD": "scrub-me-pw",
                "PROTON_PASS_TOTP": "999888",
                "PROTON_PASS_PERSONAL_ACCESS_TOKEN": "pat-scrub-me",
            }
            r_ls = run_opq(opq_bin, ["list", "--json"], env=pp_env)
            ls_items = json.loads(r_ls.stdout.decode()) if r_ls.returncode == 0 else []
            ls_names = [x["name"] for x in ls_items]
            rec.record(
                f"Proton-{mode}",
                "list filters invalid names & deduplicates",
                r_ls.returncode == 0 and ls_names == ["dup_key", "github_token"],
                f"names={ls_names}",
            )

            r_info = run_opq(opq_bin, ["info", "github_token", "--json"], env=pp_env)
            inf = json.loads(r_info.stdout.decode()) if r_info.returncode == 0 else {}
            rec.record(
                f"Proton-{mode}",
                "info --json reports proton-pass active",
                r_info.returncode == 0
                and inf.get("backend") == "proton-pass"
                and inf.get("status") == "active",
                r_info.stdout.decode(errors="replace").strip()[:160],
            )

            r_ex = run_opq(
                opq_bin,
                [
                    "exec",
                    "-e",
                    "GH=github_token",
                    "--",
                    "sh",
                    "-c",
                    'printf "gh=%s pw=%s totp=%s pat=%s" "$GH" "$PROTON_PASS_PASSWORD" "$PROTON_PASS_TOTP" "$PROTON_PASS_PERSONAL_ACCESS_TOKEN"',
                ],
                env=pp_env,
            )
            exo = r_ex.stdout.decode(errors="replace")
            rec.record(
                f"Proton-{mode}",
                "exec redacts secret & scrubs all PROTON_PASS_* vars",
                r_ex.returncode == 0
                and "gh=[REDACTED:GH]" in exo
                and "ghp_ProtonPassSecretValue999" not in exo
                and "pw= totp= pat=" in exo,
                exo.strip(),
            )

        r_dup = run_opq(
            opq_bin, ["exec", "-e", "D=dup_key", "--", "true"], env=pp_env
        )
        rec.record(
            "Proton-Guard",
            "ambiguous duplicate title fails closed",
            r_dup.returncode != 0 and b"ambiguous" in r_dup.stderr,
            r_dup.stderr.decode(errors="replace").strip(),
        )

        for cmd_name, cmd_args, stdin_b in [
            ("set", ["set", "x"], b"val"),
            ("delete", ["delete", "github_token"], None),
            ("revoke", ["revoke", "github_token"], None),
        ]:
            ro = run_opq(opq_bin, cmd_args, env=pp_env, stdin_bytes=stdin_b)
            rec.record(
                "Proton-RO",
                f"{cmd_name} fails with read-only error",
                ro.returncode != 0 and b"read-only" in ro.stderr.lower(),
                ro.stderr.decode(errors="replace").strip(),
            )

        r_err = run_opq(
            opq_bin, ["list"], env={**pp_env, "FAKE_PASS_MODE": "fail_stderr"}
        )
        rec.record(
            "Proton-Guard",
            "hostile stderr discarded on pass-cli failure",
            r_err.returncode != 0 and b"SECRET_LEAK_ON_STDERR_XYZ" not in r_err.stderr,
            r_err.stderr.decode(errors="replace").strip(),
        )

        r_pdoc = run_opq(opq_bin, ["doctor", "--json"], env=pp_env)
        pdoc = json.loads(r_pdoc.stdout.decode()) if r_pdoc.stdout else {}
        pkr = next(
            (c for c in pdoc.get("checks", []) if c.get("name") == "keyring"), {}
        )
        rec.record(
            "Proton-Doctor",
            "opq doctor --json with --backend proton-pass",
            r_pdoc.returncode == 0
            and pkr.get("details", {}).get("backend") == "proton-pass",
            f"rc={r_pdoc.returncode} summary={pkr.get('summary')}",
        )

        pmcp = subprocess.Popen(
            [opq_bin, "--backend", "proton-pass", "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(pp_env),
        )
        try:
            mcp_call(
                pmcp,
                1,
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-proton", "version": "1.0"},
                },
            )
            mcp_notify(pmcp, "notifications/initialized")
            prun = mcp_call(
                pmcp,
                2,
                "tools/call",
                {
                    "name": "run_with_secrets",
                    "arguments": {
                        "command": "sh",
                        "args": ["-c", 'printf "gh=%s" "$GH"'],
                        "env": {"GH": "github_token"},
                    },
                },
            )
            ptxt = json.dumps(prun)
            rec.record(
                "Proton-MCP",
                "run_with_secrets (sandbox=full) works & redacts",
                prun.get("result", {}).get("isError") is not True
                and "[REDACTED:GH]" in ptxt
                and "ghp_ProtonPassSecretValue999" not in ptxt,
                ptxt[:220],
            )
        finally:
            pmcp.terminate()
            pmcp.wait(timeout=5)

        # ------------------------------------------------------------------
        # SUITE H: Audit Log Hygiene & Shell Completions
        # ------------------------------------------------------------------
        audit_path = os.path.join(xdg_state, "opq", "audit.log")
        audit_raw = open(audit_path, "rb").read() if os.path.exists(audit_path) else b""
        leaks = [
            tok
            for tok in [
                secret_val,
                mcp_secret_val,
                b"ghp_ProtonPassSecretValue999",
                b"recovered-secret-val",
                scoped_token.encode(),
                root_token.encode(),
                b"SECRET_LEAK_ON_STDERR_XYZ",
                b"scrub-me-pw",
            ]
            if tok in audit_raw
        ]
        rec.record(
            "Audit-Hygiene",
            "audit.log contains zero secrets, tokens, or stderr leaks",
            len(audit_raw) > 0 and len(leaks) == 0,
            f"bytes={len(audit_raw)} leaks={len(leaks)}",
        )

        for sh_name, needle in (
            ("bash", b"--backend"),
            ("zsh", b"--backend"),
            ("fish", b"-l backend"),
        ):
            rc_c = run_opq(opq_bin, ["completion", sh_name], env=base_env)
            has_backend = (
                needle in rc_c.stdout and b"keyring vault proton-pass" in rc_c.stdout
            )
            no_migrate = b"migrate" not in rc_c.stdout.lower()
            rec.record(
                "Completion",
                f"opq completion {sh_name} includes --backend & excludes migrate",
                rc_c.returncode == 0 and has_backend and no_migrate,
                f"has_backend={has_backend} no_migrate={no_migrate}",
            )

        passed, failed, skipped = rec.counts()
        total = len(rec.results)
        print(
            f"\n=== E2E SUMMARY: {passed}/{total} PASSED, {failed} FAILED, {skipped} SKIPPED ===",
            flush=True,
        )
        return 1 if failed else 0
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)
        cleanup()


# ---------------------------------------------------------------------------
# Lifecycle subcommands: up, down, status, reset
# ---------------------------------------------------------------------------


def cmd_up(args):
    runtime = detect_runtime(args.runtime)
    if not runtime:
        print("ERROR: neither docker nor podman found on PATH", file=sys.stderr)
        return 2
    name = args.container_name or DEFAULT_CONTAINER_NAME
    port = args.port if args.port is not None else DEFAULT_PORT
    container_up(runtime, name, port, args.image, args.root_token)
    return 0


def cmd_down(args):
    runtime = detect_runtime(args.runtime)
    if not runtime:
        print("ERROR: neither docker nor podman found on PATH", file=sys.stderr)
        return 2
    name = args.container_name or DEFAULT_CONTAINER_NAME
    container_down(runtime, name)
    return 0


def cmd_reset(args):
    runtime = detect_runtime(args.runtime)
    if not runtime:
        print("ERROR: neither docker nor podman found on PATH", file=sys.stderr)
        return 2
    name = args.container_name or DEFAULT_CONTAINER_NAME
    port = args.port if args.port is not None else DEFAULT_PORT
    container_down(runtime, name)
    container_up(runtime, name, port, args.image, args.root_token)
    return 0


def cmd_status(args):
    runtime = detect_runtime(args.runtime)
    name = args.container_name or DEFAULT_CONTAINER_NAME

    print("Prerequisites:")
    ok = True
    for label, binary, required in (
        ("container runtime", runtime, True),
        ("go", shutil.which("go"), True),
        ("bwrap", shutil.which("bwrap"), True),
        ("pass-cli (optional)", shutil.which("pass-cli"), False),
    ):
        if binary:
            print(f"  [OK]   {label}: {binary}")
        elif required:
            print(f"  [MISS] {label}: not found on PATH")
            ok = False
        else:
            print(f"  [SKIP] {label}: not found on PATH")

    if runtime:
        img_check = subprocess.run(
            [runtime, "image", "inspect", args.image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        img_state = "cached" if img_check.returncode == 0 else "not pulled yet"
        print(f"  [INFO] vault image ({args.image}): {img_state}")

        print(f"\nVault container ({name}):")
        state = container_exists(runtime, name)
        if state is None:
            print("  state: not running (not created)")
        else:
            port = container_port(runtime, name)
            if port:
                addr = f"http://127.0.0.1:{port}"
                healthy = vault_health(addr)
                print(f"  state: {state}")
                print(f"  addr:  {addr}")
                print(f"  health: {'healthy (HTTP 200)' if healthy else 'unhealthy'}")
            else:
                print(f"  state: {state} (no mapped port)")

    return 0 if ok else 1


def build_parser():
    p = argparse.ArgumentParser(
        prog="scripts/e2e.py",
        description="Reproducible End-to-End verification harness for opq.",
    )
    p.add_argument(
        "--runtime",
        choices=("docker", "podman"),
        default=None,
        help="Container runtime to use (default: auto-detect docker or podman)",
    )
    p.add_argument(
        "--image",
        default=DEFAULT_VAULT_IMAGE,
        help=f"Vault container image (default: {DEFAULT_VAULT_IMAGE})",
    )
    p.add_argument(
        "--container-name",
        default=None,
        help=f"Container name (default: {DEFAULT_CONTAINER_NAME} for up/down/status/reset, unique per run for verify)",
    )
    p.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"Localhost port for Vault (default: {DEFAULT_PORT} for up/reset, ephemeral for verify; 0 = ephemeral)",
    )
    p.add_argument(
        "--root-token",
        default=DEFAULT_ROOT_TOKEN,
        help="Dev root token for Vault container",
    )

    sub = p.add_subparsers(dest="command")
    sub.add_parser("verify", help="Run the full E2E verification suite (default)")
    sub.add_parser("up", help="Start the isolated Vault dev container")
    sub.add_parser("down", help="Stop and remove the Vault dev container")
    sub.add_parser("status", help="Check prerequisites and Vault container health")
    sub.add_parser("reset", help="Recreate the Vault dev container cleanly")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "verify"
    if cmd == "verify":
        return run_verify(args)
    if cmd == "up":
        return cmd_up(args)
    if cmd == "down":
        return cmd_down(args)
    if cmd == "status":
        return cmd_status(args)
    if cmd == "reset":
        return cmd_reset(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
