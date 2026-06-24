package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/alecthomas/kong"
	"github.com/awnumar/memguard"
)

// version is the binary version. It is overridable at link time via
// `-ldflags "-X main.version=..."` (set by the mise build/install tasks). When
// left empty, resolveVersion falls back to the module version Go records for
// `go install module@tag`, then to "dev" for a bare source build.
var version string

type CLI struct {
	Version    kong.VersionFlag `help:"Print the opq version and exit."`
	Backend    string           `name:"backend" default:"keyring" enum:"keyring,vault,proton-pass" env:"OPQ_BACKEND" help:"Secret backend: keyring (default), vault, or proton-pass. Also set by $OPQ_BACKEND."`
	Set        SetCmd           `cmd:"" help:"Store a secret. Reads value from stdin (or TTY prompt if interactive). The value never appears in argv."`
	Get        GetCmd           `cmd:"" help:"Print a secret to stdout (requires --plaintext, OPQ_I_AM_HUMAN=1, a TTY stdout, and TTY name confirmation)."`
	List       ListCmd          `cmd:"" help:"List secret names and their TTL/revocation status. Never prints values."`
	Info       InfoCmd          `cmd:"" help:"Show metadata and TTL/revocation status for a single secret. Never prints values."`
	Delete     DeleteCmd        `cmd:"" help:"Delete a secret (and any TTL/revocation record)."`
	Revoke     RevokeCmd        `cmd:"" help:"Revoke a secret: wipe its value now and leave a revoked tombstone."`
	Prune      PruneCmd         `cmd:"" help:"Delete all expired secrets (use --dry-run to preview)."`
	Exec       ExecCmd          `cmd:"" help:"Run a command with secrets injected as environment variables."`
	Audit      AuditCmd         `cmd:"" help:"Show recent audit-log entries."`
	Doctor     DoctorCmd        `cmd:"" help:"Check keyring, sandbox, audit log, and secret policy health."`
	Migrate    MigrateCmd       `cmd:"" help:"Migrate legacy macOS Keychain secrets into the encrypted local vault."`
	Completion CompletionCmd    `cmd:"" help:"Generate shell completion script for bash, zsh, or fish."`
	MCP        MCPCmd           `cmd:"mcp" help:"Run as a Model Context Protocol server over stdio."`
}

func main() {
	// Indirect through run() so that os.Exit fires AFTER all defers, most
	// importantly memguard.Purge, which zeroes any locked pages still alive.
	// Calling os.Exit directly anywhere deeper would skip those defers and
	// leave secret pages reclaimed-but-not-zeroed.
	os.Exit(run())
}

func run() int {
	defer memguard.Purge()

	cli := CLI{}
	ctx := kong.Parse(&cli,
		kong.Name("opq"),
		kong.Description("opq: AI-safe secrets gatekeeper. Stores secrets in your OS keyring and lets programs use them with output redaction against accidental disclosure."),
		kong.UsageOnError(),
		kong.Vars{"version": resolveVersion()},
	)
	// Long-lived execution paths own cancellation and child cleanup. The global
	// memguard handler exits immediately and would skip their deferred cleanup.
	switch strings.SplitN(ctx.Command(), " ", 2)[0] {
	case "exec", "mcp":
	default:
		memguard.CatchInterrupt()
	}

	// Record the selected backend before any command (or MCP handler goroutine)
	// runs; OpenDefaultBackend reads it. kong has already folded in --backend
	// and $OPQ_BACKEND with flag > env > default("keyring") precedence.
	backendName = cli.Backend
	err := ctx.Run()
	if err == nil {
		return 0
	}
	// Child-process exit codes are wrapped in *exitCodeError so we can
	// unwind through Run()'s defers before exiting; propagate the code
	// here without printing (the child already wrote its own output).
	var ec *exitCodeError
	if errors.As(err, &ec) {
		return ec.code
	}
	fmt.Fprintln(os.Stderr, "opq:", err)
	return 1
}

// resolveVersion reports the binary version, preferring the link-time value,
// then the module version Go embeds for `go install module@tag`, then "dev".
func resolveVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}
