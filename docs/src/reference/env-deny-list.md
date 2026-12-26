# Environment Deny-List

Injecting a secret into an environment variable is what `opq exec` and
`run_with_secrets` do, but some variable names are read by the dynamic linker, the
shell, or an interpreter at startup to locate code. Injecting into one of those would
turn secret-injection into arbitrary code execution.

`opq` refuses to inject into any name on a deny-list. The same check
(`isBlockedEnvName`) runs for the CLI `--env` path and the MCP `run_with_secrets` path.
Over MCP, a blocked name returns an input-validation error naming the variable
(`env var "<name>" is on the injected-env deny-list ...`) and is recorded as `denied` /
`env_blocked` in the audit log. On the CLI (`opq exec --env`), a blocked name returns
the same error before any backend call and does not write an audit entry. Closing a new
loader-honored escape hatch means adding a deny-list entry, never bypassing the check at
a call site.

This deny-list applies to **injected** variable names (`--env` / MCP `env`). Parent
environment scrubbing for `opq exec` (`OPQ_*`, `VAULT_TOKEN`, `PROTON_PASS_*`) is
separate; see [Backends: Credential hygiene](../appendix/backends.md#credential-hygiene).

## Blocked prefix families

Any name starting with one of these is blocked:

| Prefix | Honored by |
| --- | --- |
| `LD_*` | glibc dynamic linker (`LD_PRELOAD`, `LD_LIBRARY_PATH`, ...) |
| `DYLD_*` | macOS dynamic linker |
| `NSS_*` | Name Service Switch module loading |
| `GIO_*` | GLib I/O module loading |
| `GCONV_*` | glibc charset-conversion module loading |
| `ERL_*` | Erlang runtime startup |
| `BASH_FUNC_*` | Exported bash function definitions (Shellshock-class) |
| `GIT_CONFIG_*` | Git config injection (covers `GIT_CONFIG_GLOBAL`/`_SYSTEM`/`_COUNT`) |

## Blocked exact names (selected)

`env_policy.go` currently blocks **115** exact variable names (across the categories
below) in addition to the **8** prefix families above:

| Category | Names |
| --- | --- |
| Dynamic linker / libc | `GLIBC_TUNABLES`, `LOCALDOMAIN`, `HOSTALIASES`, `RES_OPTIONS`, `MALLOC_TRACE`, `MALLOC_CONF`, `NLSPATH` |
| Shell / interpreter startup | `PATH`, `IFS`, `HOME`, `SHELL`, `TERM`, `TMPDIR`, `TZ`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `VIMINIT`, `INPUTRC` |
| Python / Node.js / Ruby / Perl | `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `NODE_PATH`, `RUBYOPT`, `RUBYLIB`, `PERL5OPT`, `PERL5LIB` |
| Editors and pagers | `EDITOR`, `VISUAL`, `GIT_EDITOR`, `PAGER`, `MANPAGER`, `LESSOPEN` |
| Askpass programs | `SSH_ASKPASS`, `GIT_ASKPASS` |
| JVM and build tooling | `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `JAVA_HOME`, `CLASSPATH`, `MAVEN_OPTS`, `GRADLE_OPTS`, `SBT_OPTS`, `GRADLE_USER_HOME` |
| Go / Rust / Bun | `GOPROXY`, `GOFLAGS`, `RUSTC_WRAPPER`, `RUSTC`, `BUN_OPTIONS` |
| OpenSSL / crypto | `OPENSSL_CONF` |
| Git internals | `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, `GIT_DIR`, `GIT_EXTERNAL_DIFF` |
| Downloaders | `CURL_HOME`, `WGETRC` |
| Terminfo / readline | `TERMINFO`, `TERMINFO_DIRS` |
| Kerberos | `KRB5_CONFIG`, `KRB5CCNAME`, `KRB5_KTNAME` |
| Container runtimes | `DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH`, `BUILDKIT_HOST`, `CONTAINER_HOST` |
| Credential / agent sockets | `SSH_AUTH_SOCK`, `GNUPGHOME` |
| Compilers and build | `CC`, `CXX`, `CMAKE_TOOLCHAIN_FILE` |
| Remote shells | `RSYNC_RSH`, `BORG_RSH` |
| GUI module loaders | `GTK_MODULES`, `QT_PLUGIN_PATH` |
| Other loaders | `PHPRC`, `PHP_INI_SCAN_DIR`, `HGRCPATH`, `RIPGREP_CONFIG_PATH`, plus Lua / R / Julia / Haskell / OCaml / Tcl / Guile / Nix / Scheme / Clojure / Elixir load-path variables |

`PATH` and `TERM` are blocked too: `PATH` is the classic command-resolution hijack, and
`TERM` is denied so an AI cannot influence terminal-escape handling.

The authoritative list is `env_policy.go`. Some near-misses were excluded as too broad;
for example `XDG_CONFIG_HOME` / `XDG_CONFIG_DIRS` would redirect every XDG-compliant
app's config search, so the high-signal config-pointer leaves in that subtree are listed
explicitly instead.
