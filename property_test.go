package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestProperty_ParseTTLStrictlyPositive verifies that parseTTL never returns a
// non-positive duration with a nil error, including sub-nanosecond fractional
// day/week inputs (CE-1).
func TestProperty_ParseTTLStrictlyPositive(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	validCases := map[string]time.Duration{
		"1ns":  time.Nanosecond,
		"1h":   time.Hour,
		"0.5d": 12 * time.Hour,
		"2w":   14 * 24 * time.Hour,
	}
	for s, want := range validCases {
		got, err := parseTTL(s)
		if err != nil || got != want {
			t.Fatalf("parseTTL(%q) = (%v, %v), want (%v, nil)", s, got, err, want)
		}
	}
	invalidCases := []string{
		"0d", "0w", "-1d", "-0.5w", "1e-15d", "1e-16w", "0.000000000000001d",
		"1e-100d", "1e-300w", "NaNd", "Infd", "-Infw", "1e20d", "106752d",
		"0s", "-1s", "", "abc",
	}
	for _, s := range invalidCases {
		if d, err := parseTTL(s); err == nil {
			t.Fatalf("parseTTL(%q) = (%v, nil), want error", s, d)
		}
	}
	for range 200 {
		exp := rng.IntN(40) - 25 // 1e-25 .. 1e14
		unit := "d"
		if rng.IntN(2) == 0 {
			unit = "w"
		}
		mant := 1.0 + rng.Float64()*8.9
		s := fmt.Sprintf("%.6fe%d%s", mant, exp, unit)
		if d, err := parseTTL(s); err == nil && d <= 0 {
			t.Fatalf("parseTTL(%q) returned non-positive duration %v with nil error", s, d)
		}
	}
}

type hookSyncBackend struct {
	mu      sync.Mutex
	items   map[string][]byte
	onList  func()
	listCnt int
	getCnt  int
}

func newHookSyncBackend() *hookSyncBackend { return &hookSyncBackend{items: map[string][]byte{}} }
func (b *hookSyncBackend) Name() string    { return "hook" }

func (b *hookSyncBackend) Get(_ context.Context, name string) (*Buffer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.getCnt++
	v, ok := b.items[name]
	if !ok {
		return nil, ErrSecretNotFound
	}
	return NewBufferFromBytes(append([]byte(nil), v...))
}

func (b *hookSyncBackend) Set(_ context.Context, name string, value *Buffer) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.items[name] = append([]byte(nil), value.Bytes()...)
	return nil
}

func (b *hookSyncBackend) Delete(_ context.Context, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.items[name]; !ok {
		return ErrSecretNotFound
	}
	delete(b.items, name)
	return nil
}

func (b *hookSyncBackend) List(_ context.Context) ([]string, error) {
	b.mu.Lock()
	b.listCnt++
	cb := b.onList
	b.onList = nil
	keys := make([]string, 0, len(b.items))
	for k := range b.items {
		keys = append(keys, k)
	}
	b.mu.Unlock()
	if cb != nil {
		cb()
	}
	return keys, nil
}

// TestProperty_SetPreconditionsAtomic closes CE-2 (--no-clobber TOCTOU) and
// CE-3 (--keep-ttl reviving a concurrently revoked secret).
func TestProperty_SetPreconditionsAtomic(t *testing.T) {
	origPolicy := policyHomeDir
	tmp := t.TempDir()
	policyHomeDir = func() (string, error) { return tmp, nil }
	t.Cleanup(func() { policyHomeDir = origPolicy })
	t.Setenv("XDG_STATE_HOME", tmp)

	t.Run("no-clobber rejects concurrent create in piped mode", func(t *testing.T) {
		b := newHookSyncBackend()
		r, w := io.Pipe()
		done := make(chan struct{})
		b.onList = func() {
			go func() {
				defer close(done)
				buf, _ := NewBufferFromBytes([]byte("CONCURRENT_WINNER"))
				defer buf.Destroy()
				_ = storeSecret(context.Background(), b, "api_key", buf, nil)
				_, _ = w.Write([]byte("TOCTOU_OVERWRITE"))
				_ = w.Close()
			}()
		}
		err := (&SetCmd{Name: "api_key", NoClobber: true}).runWith(
			context.Background(), b, r, false, io.Discard, false, nil, time.Now,
		)
		<-done
		if err == nil {
			t.Fatal("expected --no-clobber to reject concurrently created secret")
		}
		if got := string(b.items["api_key"]); got != "CONCURRENT_WINNER" {
			t.Fatalf("stored value = %q, want CONCURRENT_WINNER", got)
		}
	})

	t.Run("keep-ttl rejects concurrently revoked secret", func(t *testing.T) {
		b := newHookSyncBackend()
		now := time.Now().UTC()
		initBuf, _ := NewBufferFromBytes([]byte("old"))
		if err := storeSecret(context.Background(), b, "api_key", initBuf, &SecretMeta{
			V: secretMetaVersion, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		initBuf.Destroy()

		r, w := io.Pipe()
		done := make(chan struct{})
		b.onList = func() {
			go func() {
				defer close(done)
				_ = revokeSecret(context.Background(), b, "api_key", now)
				_, _ = w.Write([]byte("revived-value"))
				_ = w.Close()
			}()
		}
		err := (&SetCmd{Name: "api_key", KeepTTL: true}).runWith(
			context.Background(), b, r, false, io.Discard, false, nil, func() time.Time { return now },
		)
		<-done
		if err == nil {
			t.Fatal("expected --keep-ttl to reject concurrently revoked secret")
		}
		var preErr setPreconditionError
		if !errors.As(err, &preErr) {
			t.Fatalf("expected setPreconditionError, got %T: %v", err, err)
		}
		if _, exists := b.items["api_key"]; exists {
			t.Fatal("revoked secret value must remain absent")
		}
		lines, terr := tailAudit(5)
		if terr != nil || len(lines) == 0 {
			t.Fatalf("expected audit entry for precondition refusal: lines=%v err=%v", lines, terr)
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Action != ActionDenied || ev.Message != "precondition_failed" {
			t.Fatalf("unexpected audit entry: %+v (want action=denied msg=precondition_failed)", ev)
		}
	})

	t.Run("storeSecretChecked holds exclusive lock across check and write", func(t *testing.T) {
		b := newHookSyncBackend()
		writerDone := make(chan struct{})
		insideCheck := make(chan struct{})
		releaseCheck := make(chan struct{})
		var hookOnce sync.Once
		b.onList = func() {
			// Skip the initial inspectExistingSecret call; fire only on the
			// second List inside storeSecretChecked under LOCK_EX.
			b.mu.Lock()
			listNum := b.listCnt
			b.mu.Unlock()
			if listNum < 2 {
				b.mu.Lock()
				b.onList = func() {
					hookOnce.Do(func() {
						close(insideCheck)
						<-releaseCheck
					})
				}
				b.mu.Unlock()
			}
		}
		errCh := make(chan error, 1)
		go func() {
			errCh <- (&SetCmd{Name: "locked_key", NoClobber: true}).runWith(
				context.Background(), b, strings.NewReader("FIRST"), false, io.Discard, false, nil, time.Now,
			)
		}()
		select {
		case <-insideCheck:
		case err := <-errCh:
			t.Fatalf("storeSecretChecked returned before reaching locked check: %v", err)
		}
		go func() {
			defer close(writerDone)
			buf, _ := NewBufferFromBytes([]byte("COMPETITOR"))
			defer buf.Destroy()
			_ = storeSecret(context.Background(), b, "locked_key", buf, nil)
		}()
		// Give the competitor a chance to block on LOCK_EX, then verify it
		// cannot complete while storeSecretChecked holds the lock.
		select {
		case <-writerDone:
			t.Fatal("concurrent storeSecret bypassed exclusive lock held by storeSecretChecked")
		case <-time.After(30 * time.Millisecond):
		}
		close(releaseCheck)
		if err := <-errCh; err != nil {
			t.Fatalf("storeSecretChecked failed: %v", err)
		}
		<-writerDone
		// Because storeSecretChecked held LOCK_EX across check and write,
		// COMPETITOR ran strictly after FIRST and is the final stored value.
		if got := string(b.items["locked_key"]); got != "COMPETITOR" {
			t.Fatalf("final stored value = %q, want COMPETITOR (serialized after FIRST)", got)
		}
	})
}

// TestProperty_RedactShortFormDoesNotLeakAcrossNewline closes CE-4 while
// preserving interactive line release for 1-byte EOL coincidences.
func TestProperty_RedactShortFormDoesNotLeakAcrossNewline(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 13))
	for range 100 {
		raw := make([]byte, 4+rng.IntN(2)) // 4 or 5 bytes -> RawStdEncoding len 6 or 7 (<= fragmentMinLen)
		for i := range raw {
			raw[i] = byte('a' + rng.IntN(26))
		}
		enc := base64.RawStdEncoding.EncodeToString(raw)
		for split := 2; split < len(enc); split++ {
			for _, write1 := range []string{
				enc[:split-1] + "\n" + enc[split-1:split],
				enc[:split] + "\n",
			} {
				var out bytes.Buffer
				rw := NewRedactingWriter(&out, []NamedSecret{{Name: "K", Value: raw}})
				_, _ = rw.Write([]byte(write1))
				if got := out.String(); len(got) > 0 {
					rw.Destroy()
					t.Fatalf("raw=%q enc=%q write1=%q emitted %q before completing short form", raw, enc, write1, got)
				}
				_, _ = rw.Write([]byte(enc[split:]))
				_ = rw.Flush()
				rw.Destroy()
				if got := out.String(); got != "[REDACTED:K]" {
					t.Fatalf("raw=%q enc=%q write1=%q final=%q, want [REDACTED:K]", raw, enc, write1, got)
				}
			}
		}
	}
	// A 1-byte EOL coincidence for a 4-byte secret must still release the line
	// so interactive peers do not deadlock.
	var lineOut bytes.Buffer
	rw := NewRedactingWriter(&lineOut, []NamedSecret{{Name: "K", Value: []byte("test")}})
	_, _ = rw.Write([]byte("build succeeded\n"))
	rw.Destroy()
	if lineOut.String() != "build succeeded\n" {
		t.Fatalf("1-byte EOL match stalled line release: got %q", lineOut.String())
	}
}

// TestProperty_RedactChunkInvarianceAndOverlap verifies chunk-size invariance,
// complete redaction, and Destroy zeroing across repeating secrets, CRLF/LF
// wrapping, and arbitrary write splits.
func TestProperty_RedactChunkInvarianceAndOverlap(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	alphabets := []string{"a", "ab", "aab", "abc"}
	for trial := range 200 {
		pat := alphabets[rng.IntN(len(alphabets))]
		raw := []byte(strings.Repeat(pat, 4+rng.IntN(80))) // always >= encodingMinRawLen (4)
		if rng.IntN(2) == 0 {
			raw = append(raw, 'x')
		}
		enc := base64.StdEncoding.EncodeToString(raw)
		if rng.IntN(2) == 0 {
			enc = base64.RawStdEncoding.EncodeToString(raw)
		}
		sep := "\n"
		if rng.IntN(2) == 0 {
			sep = "\r\n"
		}
		width := 4 + rng.IntN(73)
		var sb strings.Builder
		for i := 0; i < len(enc); i += width {
			if i > 0 {
				sb.WriteString(sep)
			}
			sb.WriteString(enc[i:min(i+width, len(enc))])
		}
		prefix := enc[:min(len(enc), 1+rng.IntN(len(enc)))]
		input := "H:" + prefix + sb.String() + ":T"

		var single bytes.Buffer
		rw1 := NewRedactingWriter(&single, []NamedSecret{{Name: "K", Value: raw}})
		_, _ = rw1.Write([]byte(input))
		_ = rw1.Flush()
		rw1.Destroy()

		var split bytes.Buffer
		rw2 := NewRedactingWriter(&split, []NamedSecret{{Name: "K", Value: raw}})
		var repeatSlices [][]int32
		for pos := 0; pos < len(input); {
			step := 1 + rng.IntN(17)
			_, _ = rw2.Write([]byte(input[pos:min(pos+step, len(input))]))
			pos += step
		}
		_ = rw2.Flush()
		for _, o := range rw2.overlaps {
			if o.repeats != nil {
				repeatSlices = append(repeatSlices, o.repeats)
			}
		}
		secretSlices := make([][]byte, len(rw2.secrets))
		for i := range rw2.secrets {
			secretSlices[i] = rw2.secrets[i].value
		}
		rw2.Destroy()

		// For wrapped forms, redact.go may intentionally release a line ending
		// with fewer than fragmentMinLen (8) matched encoded chars (or a lone
		// newline between overlapping matches) so peers do not stall on
		// interactive line breaks. Check that:
		//   1. The complete encoded form never survives unwrapped.
		//   2. Removing redaction tokens and line breaks from split leaves no
		//      more than fragmentMinLen-1 extra encoded chars relative to single.
		if split.String() != single.String() {
			sOut, pOut := single.String(), split.String()
			if !strings.Contains(sOut, "[REDACTED:K]") || !strings.Contains(pOut, "[REDACTED:K]") {
				t.Fatalf("trial=%d missing redaction token:\n  single=%q\n  split =%q", trial, sOut, pOut)
			}
			sClean := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(sOut, "[REDACTED:K]", ""), "\r", ""), "\n", "")
			pClean := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(pOut, "[REDACTED:K]", ""), "\r", ""), "\n", "")
			if !strings.HasPrefix(pClean, strings.TrimSuffix(sClean, ":T")) || !strings.HasSuffix(pClean, ":T") {
				t.Fatalf("trial=%d unexpected chunk divergence:\n  single=%q\n  split =%q", trial, sOut, pOut)
			}
			if extra := len(pClean) - len(sClean); extra >= fragmentMinLen || extra < 0 {
				t.Fatalf("trial=%d split released %d extra encoded chars (want 0 <= extra < %d):\n  single=%q\n  split =%q", trial, extra, fragmentMinLen, sOut, pOut)
			}
		}
		unwrapped := strings.ReplaceAll(strings.ReplaceAll(split.String(), "\r", ""), "\n", "")
		if strings.Contains(unwrapped, enc) {
			t.Fatalf("trial=%d secret survived in output", trial)
		}
		for _, s := range secretSlices {
			for _, b := range s {
				if b != 0 {
					t.Fatalf("trial=%d secret form slice not zeroed on Destroy", trial)
				}
			}
		}
		for _, rs := range repeatSlices {
			for _, v := range rs {
				if v != 0 {
					t.Fatalf("trial=%d overlap repeat table not zeroed on Destroy", trial)
				}
			}
		}
	}

	// Exact chunk-invariance must hold strictly for raw (unwrapped) secrets.
	for trial := range 100 {
		raw := []byte(strings.Repeat(alphabets[rng.IntN(len(alphabets))], 2+rng.IntN(20)))
		input := "H:" + string(raw[:1+rng.IntN(len(raw)-1)]) + string(raw) + ":T"
		var single, split bytes.Buffer
		rw1 := NewRedactingWriter(&single, []NamedSecret{{Name: "K", Value: raw}})
		_, _ = rw1.Write([]byte(input))
		_ = rw1.Flush()
		rw1.Destroy()
		rw2 := NewRedactingWriter(&split, []NamedSecret{{Name: "K", Value: raw}})
		for pos := 0; pos < len(input); {
			step := 1 + rng.IntN(5)
			_, _ = rw2.Write([]byte(input[pos:min(pos+step, len(input))]))
			pos += step
		}
		_ = rw2.Flush()
		rw2.Destroy()
		if split.String() != single.String() {
			t.Fatalf("raw trial=%d exact chunk invariance violated: single=%q split=%q", trial, single.String(), split.String())
		}
	}

	// Single-byte secret (hasSingleByte fast-path), multi-byte secret
	// (secondMask non-zero before Destroy), and NewRedactingWriterPair
	// refcounted shared-value wipe.
	var pairA, pairB bytes.Buffer
	rwA, rwB := NewRedactingWriterPair(&pairA, &pairB, []NamedSecret{
		{Name: "ONE", Value: []byte("Z")},
		{Name: "MULTI", Value: []byte("SECRETKEY")},
	})
	var zeroMask [256][4]uint64
	if rwA.secondMask == zeroMask || rwB.secondMask == zeroMask {
		t.Fatal("expected secondMask to be populated for multi-byte secret")
	}
	sharedVal := rwA.secrets[1].value
	_, _ = rwA.Write([]byte("aZ\nbSECRETKEY"))
	_ = rwA.Flush()
	rwA.Destroy()
	_, _ = rwB.Write([]byte("cZ\rdSECRETKEY"))
	_ = rwB.Flush()
	rwB.Destroy()
	if pairA.String() != "a[REDACTED:ONE]\nb[REDACTED:MULTI]" || pairB.String() != "c[REDACTED:ONE]\rd[REDACTED:MULTI]" {
		t.Fatalf("pair mismatch: A=%q B=%q", pairA.String(), pairB.String())
	}
	for i, b := range sharedVal {
		if b != 0 {
			t.Fatalf("sharedVal[%d] = %d not wiped after last Destroy", i, b)
		}
	}
	var zeroSingle [256]bool
	if rwA.secondMask != zeroMask || rwA.hasSingleByte != zeroSingle || rwB.secondMask != zeroMask || rwB.hasSingleByte != zeroSingle {
		t.Fatal("Destroy did not zero secondMask or hasSingleByte")
	}
}

// TestProperty_ListSkipsMissingMetaGets verifies O(1) metadata lookups when no
// companion meta/ items exist in backend.List.
func TestProperty_ListSkipsMissingMetaGets(t *testing.T) {
	origPolicy := policyHomeDir
	tmp := t.TempDir()
	policyHomeDir = func() (string, error) { return tmp, nil }
	t.Cleanup(func() { policyHomeDir = origPolicy })
	t.Setenv("XDG_STATE_HOME", tmp)

	b := newHookSyncBackend()
	for i := range 100 {
		b.items[fmt.Sprintf("sec_%03d", i)] = []byte("val")
	}
	if err := (&ListCmd{}).runWith(context.Background(), b, io.Discard, io.Discard, false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if b.listCnt != 1 || b.getCnt != 0 {
		t.Fatalf("expected 1 List and 0 Get calls for metadata-free store, got list=%d get=%d", b.listCnt, b.getCnt)
	}
}

// TestProperty_EnvPolicyNoRedundantEntries verifies blockedEnv contains no
// redundant entries already covered by blockedPrefixes, and filterParentEnv
// scrubs all OPQ_*, PROTON_PASS_*, and VAULT_TOKEN credentials.
func TestProperty_EnvPolicyNoRedundantEntries(t *testing.T) {
	for name := range blockedEnv {
		if !isBlockedEnvName(name) {
			t.Fatalf("isBlockedEnvName(%q) = false", name)
		}
		for _, p := range blockedPrefixes {
			if strings.HasPrefix(name, p) {
				t.Fatalf("redundant blockedEnv entry %q already covered by prefix %q", name, p)
			}
		}
	}
	env := []string{
		"PATH=/usr/bin",
		"VAULT_TOKEN=secret",
		"VAULT_ADDR=https://vault.example",
		"OPQ_BACKEND=vault",
		"OPQ_I_AM_HUMAN=1",
		"PROTON_PASS_PASSWORD=secret",
		"PROTON_PASS_TOTP=123456",
		"PROTON_PASS_NEW_FUTURE_CRED=secret",
	}
	got := filterParentEnv(env)
	want := []string{"PATH=/usr/bin", "VAULT_ADDR=https://vault.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("filterParentEnv = %v, want %v", got, want)
	}
}

// TestProperty_AuditFilterClosedAllowlist verifies non-mcp callers, malformed
// JSON, non-allowlisted key=value / bare tokens, and self-entry nonce skipping.
func TestProperty_AuditFilterClosedAllowlist(t *testing.T) {
	for _, bad := range []string{"", "   ", "{bad json", `{"caller":"mcp"`, "[]", "null"} {
		if out, ok := filterAuditLineForAISkipNonce(bad, "abc"); ok {
			t.Fatalf("malformed/empty line %q leaked through filter: %q", bad, out)
		}
	}
	selfLine := `{"ts":"2026-01-01T00:00:00Z","action":"audit_tail","caller":"mcp","pid":1,"ppid":1,"nonce":"self-nonce"}`
	if out, ok := filterAuditLineForAISkipNonce(selfLine, "self-nonce"); ok {
		t.Fatalf("self-entry leaked through filterAuditLineForAISkipNonce: %q", out)
	}
	if _, ok := filterAuditLineForAISkipNonce(selfLine, "other-nonce"); !ok {
		t.Fatal("prior audit_tail entry with non-matching nonce was incorrectly dropped")
	}
	rng := rand.New(rand.NewPCG(99, 100))
	keys := []string{"raw_exit", "elapsed_ms", "stdout_truncated", "stderr_truncated", "command", "args", "expires_at", "timed_out"}
	gatedActions := []string{ActionMCPRun, ActionNetworkAllowed, ActionSet}
	for range 200 {
		caller := []string{"cli", "mcp", "mcp:s1", "other", ""}[rng.IntN(5)]
		action := gatedActions[rng.IntN(len(gatedActions))]
		var parts []string
		for range 1 + rng.IntN(5) {
			if rng.IntN(3) == 0 {
				parts = append(parts, "baretoken")
			} else {
				k := keys[rng.IntN(len(keys))]
				parts = append(parts, fmt.Sprintf("%s=%d", k, rng.IntN(100)))
			}
		}
		ev := AuditEvent{
			Timestamp: time.Now().UTC(),
			Action:    action,
			Caller:    caller,
			Message:   strings.Join(parts, " "),
		}
		raw, _ := json.Marshal(ev)
		out, ok := filterAuditLineForAI(string(raw))
		if !strings.HasPrefix(caller, "mcp") {
			if ok {
				t.Fatalf("non-mcp caller %q leaked through filter: %s", caller, out)
			}
			continue
		}
		if !ok {
			t.Fatalf("mcp caller %q unexpectedly dropped", caller)
		}
		var parsed AuditEvent
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("filtered output not valid JSON: %v", err)
		}
		if parsed.Message != "" {
			for _, tok := range strings.Fields(parsed.Message) {
				k, _, hasEq := strings.Cut(tok, "=")
				if !hasEq || !aiAuditMessageAllowlist[k] {
					t.Fatalf("disallowed token %q survived filterAuditLineForAI: %s", tok, out)
				}
			}
		}
	}
	// Bare-token taxonomy actions must preserve non-policy tokens for mcp
	// callers, while collapsing policy-state tokens to "not_found" so
	// audit_tail cannot undo the run_with_secrets response collapse (E-1).
	deniedRaw := `{"ts":"2026-01-01T00:00:00Z","action":"denied","caller":"mcp","pid":1,"ppid":1,"msg":"env_blocked"}`
	out, ok := filterAuditLineForAI(deniedRaw)
	if !ok || !strings.Contains(out, `"env_blocked"`) {
		t.Fatalf("expected denied bare token to survive, got ok=%v out=%s", ok, out)
	}
	for _, stateTok := range []string{"secret_revoked", "secret_expired", "not_found"} {
		line := fmt.Sprintf(`{"ts":"2026-01-01T00:00:00Z","action":"denied","secret_name":"k","caller":"mcp","pid":1,"ppid":1,"msg":%q}`, stateTok)
		got, ok := filterAuditLineForAI(line)
		if !ok {
			t.Fatalf("expected denied policy entry for %q to survive, got dropped", stateTok)
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(got), &ev); err != nil {
			t.Fatalf("unmarshal filtered denied entry: %v", err)
		}
		if ev.Message != "not_found" {
			t.Fatalf("policy-state token %q leaked as %q in AI audit view (want not_found)", stateTok, ev.Message)
		}
	}
}

// TestProperty_BufferNULWipesAndRejects verifies NUL-bearing secrets are both
// rejected and wiped in place.
func TestProperty_BufferNULWipesAndRejects(t *testing.T) {
	rng := rand.New(rand.NewPCG(123, 456))
	for range 100 {
		n := 1 + rng.IntN(128)
		src := make([]byte, n)
		for i := range src {
			src[i] = byte(1 + rng.IntN(254))
		}
		src[rng.IntN(n)] = 0
		if _, err := NewBufferFromBytes(src); !errors.Is(err, ErrSecretContainsNUL) {
			t.Fatalf("want ErrSecretContainsNUL, got %v", err)
		}
		for i, b := range src {
			if b != 0 {
				t.Fatalf("src[%d] = %d not wiped after NUL rejection", i, b)
			}
		}
	}
}

// TestProperty_PolicyStateMachine runs a model-based state-machine check across
// random sequences of Set, SetTTL, SetNoClobber, SetKeepTTL, Revoke, Delete,
// Prune, Resolve, and clock advances.
func TestProperty_PolicyStateMachine(t *testing.T) {
	origPolicy := policyHomeDir
	tmp := t.TempDir()
	policyHomeDir = func() (string, error) { return tmp, nil }
	t.Cleanup(func() { policyHomeDir = origPolicy })

	type modelEntry struct {
		hasValue  bool
		value     string
		revoked   bool
		hasExpiry bool
		expiresAt time.Time
	}
	model := map[string]*modelEntry{}
	b := newHookSyncBackend()
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	names := []string{"a", "b", "c"}
	rng := rand.New(rand.NewPCG(777, 888))

	nowFn := func() time.Time { return now }
	for step := range 300 {
		name := names[rng.IntN(len(names))]
		op := rng.IntN(8)
		me := model[name]
		switch op {
		case 0: // Set (plain or TTL)
			val := fmt.Sprintf("v-%d", step)
			var ttl time.Duration
			if rng.IntN(2) == 0 {
				ttl = time.Duration(1+rng.IntN(5)) * time.Minute
			}
			buf, _ := NewBufferFromBytes([]byte(val))
			_, err := storeSecretChecked(ctx, b, name, buf, ttl, nowFn, false, false)
			buf.Destroy()
			if err != nil {
				t.Fatalf("step %d Set failed: %v", step, err)
			}
			entry := &modelEntry{hasValue: true, value: val}
			if ttl > 0 {
				entry.hasExpiry = true
				entry.expiresAt = now.Add(ttl)
			}
			model[name] = entry
		case 1: // Set --no-clobber
			val := fmt.Sprintf("nc-%d", step)
			buf, _ := NewBufferFromBytes([]byte(val))
			_, err := storeSecretChecked(ctx, b, name, buf, 0, nowFn, true, false)
			buf.Destroy()
			live := me != nil && me.hasValue && !me.revoked && (!me.hasExpiry || now.Before(me.expiresAt))
			if live {
				if err == nil {
					t.Fatalf("step %d --no-clobber unexpectedly overwrote live %q", step, name)
				}
			} else {
				if err != nil {
					t.Fatalf("step %d --no-clobber unexpectedly failed on non-live %q: %v", step, name, err)
				}
				model[name] = &modelEntry{hasValue: true, value: val}
			}
		case 2: // Set --keep-ttl
			val := fmt.Sprintf("kt-%d", step)
			buf, _ := NewBufferFromBytes([]byte(val))
			_, err := storeSecretChecked(ctx, b, name, buf, 0, nowFn, false, true)
			buf.Destroy()
			canKeep := me != nil && me.hasValue && !me.revoked && me.hasExpiry && now.Before(me.expiresAt)
			if canKeep {
				if err != nil {
					t.Fatalf("step %d --keep-ttl unexpectedly failed on %q: %v", step, name, err)
				}
				me.value = val
			} else if err == nil {
				t.Fatalf("step %d --keep-ttl unexpectedly succeeded on %q (model=%+v now=%v)", step, name, me, now)
			}
		case 3: // Revoke
			err := revokeSecret(ctx, b, name, now)
			if me == nil {
				if !errors.Is(err, ErrSecretNotFound) {
					t.Fatalf("step %d Revoke missing %q: got %v", step, name, err)
				}
			} else {
				if err != nil {
					t.Fatalf("step %d Revoke %q: %v", step, name, err)
				}
				me.hasValue = false
				me.value = ""
				me.revoked = true
			}
		case 4: // Delete
			err := deleteSecret(ctx, b, name)
			if me == nil {
				if !errors.Is(err, ErrSecretNotFound) {
					t.Fatalf("step %d Delete missing %q: got %v", step, name, err)
				}
			} else {
				if err != nil {
					t.Fatalf("step %d Delete %q: %v", step, name, err)
				}
				delete(model, name)
			}
		case 5: // Prune (default, leaves revoked)
			_, pruned, err := pruneSecret(ctx, b, name, now, false)
			if err != nil {
				t.Fatalf("step %d Prune %q: %v", step, name, err)
			}
			wantPrune := me != nil && !me.revoked && me.hasExpiry && !now.Before(me.expiresAt)
			if pruned != wantPrune {
				t.Fatalf("step %d Prune %q: got %v, want %v (model=%+v now=%v)", step, name, pruned, wantPrune, me, now)
			}
			if pruned {
				delete(model, name)
			}
		case 6: // Advance clock
			now = now.Add(time.Duration(1+rng.IntN(4)) * time.Minute)
		case 7: // Resolve
			buf, err := resolveSecret(ctx, b, name, now)
			switch {
			case me == nil:
				if !errors.Is(err, ErrSecretNotFound) {
					t.Fatalf("step %d Resolve missing %q: got %v", step, name, err)
				}
			case me.revoked:
				if !errors.Is(err, ErrSecretRevoked) {
					t.Fatalf("step %d Resolve revoked %q: got %v", step, name, err)
				}
			case me.hasExpiry && !now.Before(me.expiresAt):
				if !errors.Is(err, ErrSecretExpired) {
					t.Fatalf("step %d Resolve expired %q: got %v", step, name, err)
				}
			default:
				if err != nil || string(buf.Bytes()) != me.value {
					t.Fatalf("step %d Resolve live %q: err=%v got=%q want=%q", step, name, err, buf.Bytes(), me.value)
				}
				buf.Destroy()
			}
		}
	}
}
