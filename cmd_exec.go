package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

// exitCodeError carries a child exit code to main() without calling os.Exit at
// the deep call site, which would skip the deferred memguard wipes and leave
// secret pages reclaimed-but-not-zeroed. main() unwraps it and exits after the
// defers run.
type exitCodeError struct {
	code int
}

func (e *exitCodeError) Error() string {
	return fmt.Sprintf("child exited with code %d", e.code)
}

// ExitCode returns the exit code main() should propagate to the OS.
func (e *exitCodeError) ExitCode() int { return e.code }

type ExecCmd struct {
	Env      []string `name:"env" short:"e" help:"Inject a secret as an environment variable for the child. Format: VAR=secret_name, or VAR as shorthand for VAR=VAR. Repeatable."`
	NoRedact bool     `name:"no-redact" help:"DISABLE output redaction. HUMAN-ONLY: refuses unless stdout is a TTY AND OPQ_I_AM_HUMAN=1 is set inline AND you retype 'no-redact' on the controlling terminal. Logged loudly to the audit log."`
	Sandbox  string   `name:"sandbox" enum:"none,net,full" default:"none" help:"Subprocess sandbox profile: none (default, no isolation), net (block network, read-only host filesystem), full (block network and deny access to home and temp directories; bubblewrap on Linux, sandbox-exec on macOS)."`
	Command  []string `arg:"" passthrough:"" help:"Command and arguments to run. Use -- to separate from opq flags."`
}

// parseSandboxFlag maps the CLI/MCP string ("none"/"net"/"full") to
// a SandboxProfile. Empty string defaults to SandboxNone.
func parseSandboxFlag(s string) (SandboxProfile, error) {
	switch s {
	case "", "none":
		return SandboxNone, nil
	case "net":
		return SandboxNet, nil
	case "full":
		return SandboxFull, nil
	default:
		return SandboxNone, fmt.Errorf("unknown sandbox profile %q (want none|net|full)", s)
	}
}

// noRedactConfirmInputPrompt is the canonical prompt copy. Exported as a
// constant so tests don't have to mirror it.
const noRedactConfirmInputPrompt = "Type 'no-redact' to confirm release without redaction: "

// noRedactConfirmInputLiteral is the literal string the operator must type
// on the controlling terminal. A fixed literal (rather than the secret name)
// is used because --no-redact is not scoped to a single secret; the flag
// disables the redactor for every secret injected via --env in this run.
const noRedactConfirmInputLiteral = "no-redact"

// errNoRedactGate is returned when any of the layered --no-redact gates
// fail. Run() converts it into the user-facing error and audit message.
var errNoRedactGate = errors.New("no-redact release gate")

// The --no-redact gate (which disables the RedactingWriter) reuses
// checkRetypeGate; it is gated identically to `get --plaintext`. The bypass it
// closes: an AI runs `opq exec --no-redact ...` via run_with_secrets; the outer
// MCP redactor has no secrets registered for the inner argv, so plaintext would
// flow straight back.

func (c *ExecCmd) Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	// Keep the original signals for graceful forwarding while the context stops
	// preparation and starts the bounded shutdown grace period.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	// kong's passthrough captures "--" literally as the first positional;
	// strip it so users can write the conventional `opq exec ... -- cmd`.
	if len(c.Command) > 0 && c.Command[0] == "--" {
		c.Command = c.Command[1:]
	}
	if len(c.Command) == 0 {
		return errors.New("missing command to run (example: opq exec --env OPENAI_API_KEY=openai_api_key -- curl https://api.openai.com)")
	}

	if c.NoRedact {
		// Closing this call's terminal interrupts its confirmation read on signal.
		// Join the callback before returning; no background reader outlives Run.
		var stopTTYClose func() bool
		ttyClosed := make(chan struct{})
		cfg := retypeGateConfig{
			stdoutIsTTY:  term.IsTerminal(int(os.Stdout.Fd())),
			envHumanFlag: os.Getenv(envHumanConfirm),
			openConfirmTTY: func() (io.Reader, io.Writer, io.Closer, error) {
				r, w, closer, err := openControllingTTY()
				if err == nil {
					stopTTYClose = context.AfterFunc(ctx, func() { closer.Close(); close(ttyClosed) })
				}
				return r, w, closer, err
			},
		}
		userReason, auditReason, err := checkRetypeGate(cfg, noRedactConfirmInputPrompt, noRedactConfirmInputLiteral, errNoRedactGate)
		if stopTTYClose != nil && !stopTTYClose() {
			<-ttyClosed
		}
		if err != nil {
			_ = AppendAuditContext(ctx, AuditEvent{
				Action:  ActionDenied,
				Caller:  callerTag(),
				Message: "no_redact_refused:" + auditReason,
			})
			return fmt.Errorf("refusing to run --no-redact (%s). "+
				"This flag is gated to human operators: stdout must be a TTY, "+
				"%s=1 must be set inline on the command (do NOT export it), and you "+
				"must retype 'no-redact' on the controlling terminal", userReason, envHumanConfirm)
		}
	}

	envMappings, err := parseEnvMappings(c.Env)
	if err != nil {
		return err
	}

	profile, err := parseSandboxFlag(c.Sandbox)
	if err != nil {
		return err
	}
	resolvedCmd, err := resolveExecutable(c.Command[0])
	if err != nil {
		return err
	}
	if profile != SandboxNone {
		if err := VerifySandboxAvailable(); err != nil {
			return fmt.Errorf("sandbox=%s requested but unavailable: %w", profile, err)
		}
	}
	execCmd, execArgs, err := WrapCommand(profile, resolvedCmd, c.Command[1:])
	if err != nil {
		return fmt.Errorf("wrap command for sandbox: %w", err)
	}

	var backend Backend
	if len(envMappings) > 0 {
		backend, err = OpenDefaultBackend()
		if err != nil {
			return err
		}
	}

	// Resolve all secrets up front so we fail before spawning anything.
	type resolved struct {
		envName string
		buf     *Buffer
	}
	resolvedSecrets := make([]resolved, 0, len(envMappings))
	cleanup := func() {
		for _, r := range resolvedSecrets {
			r.buf.Destroy()
		}
	}
	defer cleanup()

	for _, m := range envMappings {
		buf, err := resolveSecret(ctx, backend, m.secretName, time.Now().UTC())
		if err != nil {
			_ = AppendAuditContext(ctx, AuditEvent{Action: ActionDenied, SecretName: m.secretName, Caller: callerTag(), Message: sanitizePolicyErr(err)})
			return fmt.Errorf("resolve %s: %w", m.secretName, err)
		}
		resolvedSecrets = append(resolvedSecrets, resolved{envName: m.envName, buf: buf})
		_ = AppendAuditContext(ctx, AuditEvent{Action: ActionExecInject, SecretName: m.secretName, Caller: callerTag()})
	}

	if c.NoRedact {
		// Do NOT log the full argv: shell-style invocations can pass tokens
		// inline (e.g. `sh -c 'curl -H "Auth: sk-..."'`) and that would land
		// in the audit log in plaintext. Log only the binary basename plus
		// an arg-count so the loud `redaction_disabled` entry remains useful
		// for review without leaking caller-controlled values.
		_ = AppendAuditContext(ctx, AuditEvent{
			Action:  ActionRedactionDisabled,
			Caller:  callerTag(),
			Message: fmt.Sprintf("%s (+%d args)", filepath.Base(c.Command[0]), len(c.Command)-1),
		})
	}

	// Build child env after command validation and wrapping have succeeded.
	childEnv := filterParentEnv(os.Environ())
	for _, r := range resolvedSecrets {
		childEnv = append(childEnv, r.envName+"="+string(r.buf.Bytes()))
	}

	cmd := exec.CommandContext(ctx, execCmd, execArgs...)
	configureCLIChildProcess(cmd)
	// The forwarding goroutine sends the original signal. Let WaitDelay bound
	// graceful shutdown instead of racing it with an immediate SIGKILL.
	cmd.Cancel = func() error { return nil }
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin

	var stdoutRW, stderrRW *RedactingWriter
	if !c.NoRedact {
		named := make([]NamedSecret, 0, len(resolvedSecrets))
		for _, r := range resolvedSecrets {
			named = append(named, NamedSecret{Name: r.envName, Value: r.buf.Bytes()})
		}
		stdoutRW, stderrRW = NewRedactingWriterPair(os.Stdout, os.Stderr, named)
		cmd.Stdout = stdoutRW
		cmd.Stderr = stderrRW
		// Destroy after subprocess exits (done below).
		defer stdoutRW.Destroy()
		defer stderrRW.Destroy()
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}

	if err := cmd.Start(); err != nil {
		clearEnvStrings(childEnv)
		childEnv = nil
		cmd.Env = nil
		return fmt.Errorf("start child: %w", err)
	}
	// Start has copied the child env; drop our references to those strings.
	clearEnvStrings(childEnv)
	childEnv = nil
	cmd.Env = nil

	// done lets the signal-forwarding goroutine exit once Wait returns,
	// instead of leaking blocked on sigCh. fwdDone joins the goroutine before
	// Run returns so the deferred signal.Stop cannot race the last forward.
	done := make(chan struct{})
	fwdDone := make(chan struct{})
	go func() {
		defer close(fwdDone)
		forwardSignals(sigCh, done, func(sig os.Signal) { _ = signalChildProcesses(cmd, sig) })
	}()

	waitErr := cmd.Wait()
	stopChildProcesses(cmd)
	close(done)
	<-fwdDone
	if !c.NoRedact {
		_ = stdoutRW.Flush()
		_ = stderrRW.Flush()
	}

	if waitErr != nil {
		// Propagate the child's exit code through a typed error so all
		// defers (mlocked-buffer Destroy, redactor Destroy, signal.Stop,
		// top-level memguard.Purge in main) run before the process exits.
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			return &exitCodeError{code: ee.ExitCode()}
		}
		return waitErr
	}
	return nil
}

// A redirected stdin does not imply a detached CLI. Commands such as ssh and
// sudo can still open /dev/tty for a prompt. Preserve the foreground group when
// a controlling terminal exists, without reading it or displaying a prompt.
func configureCLIChildProcess(cmd *exec.Cmd) {
	_, _, tty, err := openControllingTTY()
	if err == nil {
		tty.Close()
		cmd.WaitDelay = 250 * time.Millisecond
		return
	}
	configureChildProcess(cmd)
}

// forwardSignals relays every signal received on sigCh to signaller until
// done is closed. Looping (rather than returning after one signal) lets a
// second ^C reach a hung child after the first is dropped or ignored.
func forwardSignals(sigCh <-chan os.Signal, done <-chan struct{}, signaller func(os.Signal)) {
	for {
		select {
		case sig := <-sigCh:
			signaller(sig)
		case <-done:
			return
		}
	}
}

type envMapping struct {
	envName    string
	secretName string
}

func parseEnvMappings(specs []string) ([]envMapping, error) {
	out := make([]envMapping, 0, len(specs))
	seen := map[string]bool{}
	for _, s := range specs {
		var envName, secretName string
		if eq := strings.IndexByte(s, '='); eq < 0 {
			if s == "" {
				return nil, fmt.Errorf("invalid --env %q (expected VAR=secret_name or VAR)", s)
			}
			envName, secretName = s, s
		} else {
			if eq == 0 || eq == len(s)-1 {
				return nil, fmt.Errorf("invalid --env %q (expected VAR=secret_name or VAR)", s)
			}
			envName, secretName = s[:eq], s[eq+1:]
		}
		if !validEnvName(envName) {
			return nil, fmt.Errorf("invalid env var name %q", envName)
		}
		if isBlockedEnvName(envName) {
			return nil, fmt.Errorf("env var %q is on the injected-env deny-list (blocks loader/interpreter variables such as PATH, LD_*, BASH_ENV; see https://coreaiutils.github.io/opq/reference/env-deny-list.html); cannot be injected via --env", envName)
		}
		if !validSecretName(secretName) {
			return nil, fmt.Errorf("invalid secret name %q (must match [A-Za-z0-9_.-]{1,128})", secretName)
		}
		if seen[envName] {
			return nil, fmt.Errorf("env var %q specified twice", envName)
		}
		seen[envName] = true
		out = append(out, envMapping{envName: envName, secretName: secretName})
	}
	return out, nil
}

// filterParentEnv drops, from the inherited env, both internal OPQ_* vars and
// the secret credentials opq itself reads to reach a non-keyring backend. The
// latter must never ride into a child: they are not registered with the
// redactor, so a child could echo e.g. $VAULT_TOKEN (the master key to the
// whole store) in the clear. The MCP run path builds its own empty-parent env;
// this guards the CLI exec path, which inherits os.Environ().
func filterParentEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		if strings.HasPrefix(name, "OPQ_") || strings.HasPrefix(name, "PROTON_PASS_") || backendCredentialEnv[name] {
			continue
		}
		out = append(out, e)
	}
	return out
}

// backendCredentialEnv, together with the PROTON_PASS_ prefix scrubbed above,
// names what opq must keep out of any child it spawns. pass-cli reads many
// credential env vars under the PROTON_PASS_ namespace (PROTON_PASS_PASSWORD,
// _TOTP, _SSH_KEY_PASSWORD, _EXTRA_PASSWORD, _PERSONAL_ACCESS_TOKEN, their _FILE
// variants, ...), so the whole namespace is scrubbed by prefix rather than an
// exact list that would silently miss new ones; dropping the few non-secret
// PROTON_PASS_ config vars from a child is harmless. Vault's only secret is
// VAULT_TOKEN (exact match) — VAULT_ADDR / VAULT_NAMESPACE are non-secret config
// a child may legitimately reuse, so VAULT_ is NOT blanket-scrubbed. None of
// these are registered with the redactor, so a child must never inherit them.
// (The MCP run path builds an empty-parent env; this guards the CLI exec path,
// which inherits os.Environ().)
var backendCredentialEnv = map[string]bool{
	"VAULT_TOKEN": true,
}
