package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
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

// flakyWriter fails the first Write call, then forwards subsequent writes
// to an inner buffer. Used to verify RedactingWriter honors io.Writer's
// "n reflects bytes consumed from p" contract when the downstream fails.
type flakyWriter struct {
	failNext bool
	err      error
	buf      bytes.Buffer
}

func (f *flakyWriter) Write(p []byte) (int, error) {
	if f.failNext {
		f.failNext = false
		return 0, f.err
	}
	return f.buf.Write(p)
}

func TestRedact_Simple(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("sk-12345")}})
	rw.Write([]byte("token: sk-12345\n"))
	rw.Flush()
	if got := buf.String(); got != "token: [REDACTED:K]\n" {
		t.Errorf("got %q", got)
	}
}

func TestRedact_SplitAcrossWrites(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("ABCDEFGH")}})
	rw.Write([]byte("xx ABCD"))
	rw.Write([]byte("EFGH yy"))
	rw.Flush()
	if got := buf.String(); got != "xx [REDACTED:K] yy" {
		t.Errorf("got %q", got)
	}
}

func TestRedact_ByteByByte(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("hello")}})
	for _, b := range []byte("say hello world") {
		rw.Write([]byte{b})
	}
	rw.Flush()
	if got := buf.String(); got != "say [REDACTED:K] world" {
		t.Errorf("got %q", got)
	}
}

func TestRedact_OverlappingLongestWins(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "short", Value: []byte("AB")},
		{Name: "long", Value: []byte("ABCDE")},
	})
	rw.Write([]byte("xx ABCDE yy"))
	rw.Flush()
	if got := buf.String(); got != "xx [REDACTED:long] yy" {
		t.Errorf("got %q", got)
	}
}

func TestRedact_MultipleSecrets(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "A", Value: []byte("foo")},
		{Name: "B", Value: []byte("bar")},
	})
	rw.Write([]byte("foo and bar and foo"))
	rw.Flush()
	if got := buf.String(); got != "[REDACTED:A] and [REDACTED:B] and [REDACTED:A]" {
		t.Errorf("got %q", got)
	}
}

func TestRedact_BinaryPassthrough(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("password")}})
	input := []byte{0x00, 0x01, 0xff, 0xfe, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', 0x00}
	rw.Write(input)
	rw.Flush()
	want := []byte{0x00, 0x01, 0xff, 0xfe, '[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', ':', 'K', ']', 0x00}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("got %q, want %q", buf.Bytes(), want)
	}
}

func TestRedact_NoSecrets(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, nil)
	rw.Write([]byte("no redaction please"))
	rw.Flush()
	if buf.String() != "no redaction please" {
		t.Errorf("got %q", buf.String())
	}
}

func TestRedact_PartialAtEndIsFlushed(t *testing.T) {
	// "AB" is not a complete secret; on Flush it must be emitted verbatim.
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("ABCDEF")}})
	rw.Write([]byte("trailing: AB"))
	if buf.String() != "trailing: " {
		t.Errorf("before flush: got %q", buf.String())
	}
	rw.Flush()
	if buf.String() != "trailing: AB" {
		t.Errorf("after flush: got %q", buf.String())
	}
}

func TestRedact_DownstreamErrorReportsFullConsumption(t *testing.T) {
	// When the downstream writer fails, RedactingWriter has already
	// consumed all of p (some bytes into holdover, others redacted into
	// out). It must report n == len(p) along with the error, per the
	// io.Writer contract. A subsequent successful Write should drain the
	// retained holdover plus the new input correctly.
	boom := errors.New("downstream boom")
	fw := &flakyWriter{failNext: true, err: boom}
	rw := NewRedactingWriter(fw, []NamedSecret{{Name: "K", Value: []byte("ABCDEFGH")}})

	input := []byte("hello world ABCD")
	n, err := rw.Write(input)
	if !errors.Is(err, boom) {
		t.Fatalf("want downstream error, got %v", err)
	}
	if n != len(input) {
		t.Errorf("want n=%d (len(p)), got n=%d", len(input), n)
	}
	// Downstream rejected the first write, so nothing was buffered.
	if fw.buf.Len() != 0 {
		t.Errorf("buf should be empty after first failure, got %q", fw.buf.String())
	}

	// Second write completes the split secret. The retained holdover
	// ("ABCD") plus "EFGH" forms the full secret and must be redacted.
	n2, err := rw.Write([]byte("EFGH done"))
	if err != nil {
		t.Fatalf("second write: %v", err)
	}
	if n2 != len("EFGH done") {
		t.Errorf("second write n=%d", n2)
	}
	if err := rw.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	// The leading "hello world " was in the first write's `out` and was
	// rejected by the downstream writer; per the io.Writer contract the
	// downstream owns what it accepts/rejects, and RedactingWriter does
	// not buffer non-holdover bytes for retry. The holdover ("ABCD") is
	// intentionally retained, so the split secret still gets redacted.
	if got := fw.buf.String(); got != "[REDACTED:K] done" {
		t.Errorf("got %q", got)
	}
}

// TestRedact_OverlappingSecretsAtSamePosition verifies the H3 fix: when two
// registered secrets overlap (S2 starts inside S1's matched region), both are
// redacted. Input "ABCD" with secrets {ABC, BCD}: ABC matches at offset 0 and
// BCD matches at offset 1. The output must contain both redaction tokens; the
// plain bytes C and D must not appear because they are covered by BCD.
func TestRedact_OverlappingSecretsAtSamePosition(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "S1", Value: []byte("ABC")},
		{Name: "S2", Value: []byte("BCD")},
	})
	rw.Write([]byte("ABCD"))
	rw.Flush()
	got := buf.String()
	// Both overlapping secrets must be redacted.
	if !bytes.Contains([]byte(got), []byte("[REDACTED:S1]")) {
		t.Errorf("S1 not redacted; got %q", got)
	}
	if !bytes.Contains([]byte(got), []byte("[REDACTED:S2]")) {
		t.Errorf("S2 not redacted; got %q", got)
	}
	// No raw secret bytes may survive: none of A, B, C, D appear as a lone
	// verbatim sequence outside a redaction token.
	if got != "[REDACTED:S1][REDACTED:S2]" {
		t.Errorf("unexpected output %q; want \"[REDACTED:S1][REDACTED:S2]\"", got)
	}
}

// TestRedact_SecretSelfOverlap verifies that a self-overlapping secret (one
// that overlaps with a copy of itself) is handled correctly. Secret "ABA",
// input "ABABA": matches start at offset 0 (ABA covers 0-2) and offset 2
// (ABA covers 2-4). Both must be redacted.
func TestRedact_SecretSelfOverlap(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "K", Value: []byte("ABA")},
	})
	rw.Write([]byte("ABABA"))
	rw.Flush()
	got := buf.String()
	if got != "[REDACTED:K][REDACTED:K]" {
		t.Errorf("got %q; want \"[REDACTED:K][REDACTED:K]\"", got)
	}
}

// TestRedact_OverlapAcrossSplitWrites verifies that overlapping secrets are
// still both redacted when the input arrives as two separate Write calls that
// straddle the boundary. Write("AB") then Write("CD") with secrets {ABC,BCD}.
func TestRedact_OverlapAcrossSplitWrites(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "S1", Value: []byte("ABC")},
		{Name: "S2", Value: []byte("BCD")},
	})
	rw.Write([]byte("AB"))
	rw.Write([]byte("CD"))
	rw.Flush()
	got := buf.String()
	if got != "[REDACTED:S1][REDACTED:S2]" {
		t.Errorf("got %q; want \"[REDACTED:S1][REDACTED:S2]\"", got)
	}

	// The second secret starts inside bytes already covered by the first.
	buf.Reset()
	rw.Write([]byte("ABC"))
	rw.Write([]byte("D"))
	rw.Flush()
	if got := buf.String(); got != "[REDACTED:S1][REDACTED:S2]" {
		t.Errorf("split after the first match: got %q", got)
	}
}

// TestRedact_NoFalsePositives verifies that substrings of registered secrets
// that do not form a complete secret are not redacted.
func TestRedact_NoFalsePositives(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "K", Value: []byte("ABCDE")},
	})
	rw.Write([]byte("AB XYZ ABCD"))
	rw.Flush()
	got := buf.String()
	if got != "AB XYZ ABCD" {
		t.Errorf("got %q; want unmodified input", got)
	}
}

// truncatingWriter mirrors mcp.cappedWriter's contract: it forwards bytes
// to an inner buffer up to `cap`, then silently drops further bytes and
// reports truncated=true. Used to exercise the RedactingWriter P1-1
// short-circuit without pulling in the MCP package.
type truncatingWriter struct {
	inner     bytes.Buffer
	remaining int
	truncated bool
}

func (t *truncatingWriter) Write(p []byte) (int, error) {
	if t.remaining <= 0 {
		t.truncated = true
		return len(p), nil
	}
	if len(p) <= t.remaining {
		n, err := t.inner.Write(p)
		t.remaining -= n
		return n, err
	}
	take := p[:t.remaining]
	n, err := t.inner.Write(take)
	t.remaining -= n
	t.truncated = true
	if err != nil {
		return n, err
	}
	return len(p), nil
}

func (t *truncatingWriter) Truncated() bool { return t.truncated }

// plainWriter has no Truncated() method; used to confirm RedactingWriter
// still redacts normally when the downstream does not implement the
// optional truncatedReporter interface.
type plainWriter struct{ bytes.Buffer }

// TestRedact_NoTruncatedReporter_UnchangedBehavior confirms that when the
// downstream writer does not implement truncatedReporter, RedactingWriter
// behaves exactly as before: secrets are redacted, holdover works.
func TestRedact_NoTruncatedReporter_UnchangedBehavior(t *testing.T) {
	pw := &plainWriter{}
	rw := NewRedactingWriter(pw, []NamedSecret{{Name: "K", Value: []byte("sk-12345")}})
	if rw.downTrunc != nil {
		t.Fatalf("downTrunc should be nil when downstream lacks Truncated()")
	}
	rw.Write([]byte("hello sk-12345 world"))
	rw.Flush()
	if got := pw.String(); got != "hello [REDACTED:K] world" {
		t.Errorf("got %q", got)
	}
}

// TestRedact_ShortCircuitOnTruncation verifies P1-1: once the downstream
// reports Truncated(), the redactor flips to pass-through and bytes that
// would otherwise be redacted are forwarded verbatim. This is observable
// because the truncatingWriter's inner buffer ALSO drops post-cap bytes,
// so we test by setting the cap larger than the first batch but writing
// the secret in the second batch after manually flipping truncated=true.
func TestRedact_ShortCircuitOnTruncation(t *testing.T) {
	tw := &truncatingWriter{remaining: 1 << 20} // generous cap; we'll flip manually
	rw := NewRedactingWriter(tw, []NamedSecret{{Name: "K", Value: []byte("sekret")}})
	if rw.downTrunc == nil {
		t.Fatalf("downTrunc should be set when downstream implements Truncated()")
	}

	// Pre-flip: secret is redacted normally.
	if _, err := rw.Write([]byte("before sekret\n")); err != nil {
		t.Fatalf("pre-flip write: %v", err)
	}
	if !bytes.Contains(tw.inner.Bytes(), []byte("[REDACTED:K]")) {
		t.Fatalf("pre-flip: expected redaction, got %q", tw.inner.String())
	}

	// Flip the downstream signal and write a fresh secret. The redactor
	// must pass the bytes through verbatim, proving scan() was bypassed.
	tw.truncated = true
	preLen := tw.inner.Len()
	if _, err := rw.Write([]byte("after sekret\n")); err != nil {
		t.Fatalf("post-flip write: %v", err)
	}
	post := tw.inner.Bytes()[preLen:]
	if !bytes.Contains(post, []byte("sekret")) {
		t.Errorf("post-flip: expected raw passthrough (cap not yet hit), got %q", post)
	}
	if bytes.Contains(post, []byte("[REDACTED:K]")) {
		t.Errorf("post-flip: redaction still applied, scan() was not bypassed: %q", post)
	}

	// Subsequent writes must remain in pass-through without re-checking
	// (sanity: even if we cleared truncated, passThrough is sticky).
	tw.truncated = false
	preLen = tw.inner.Len()
	if _, err := rw.Write([]byte("still sekret\n")); err != nil {
		t.Fatalf("third write: %v", err)
	}
	post = tw.inner.Bytes()[preLen:]
	if bytes.Contains(post, []byte("[REDACTED:K]")) {
		t.Errorf("passthrough should be sticky; got %q", post)
	}
}

// TestRedact_HoldoverDiscardedOnTruncation verifies that any holdover bytes
// retained before the truncation flip are discarded (not retained, not
// flushed downstream). The previous Write left "AB" in holdover as a
// possible prefix of "ABCDEFGH"; after truncation, that holdover must be
// dropped, and a subsequent Flush must not emit it.
func TestRedact_HoldoverDiscardedOnTruncation(t *testing.T) {
	tw := &truncatingWriter{remaining: 1 << 20}
	rw := NewRedactingWriter(tw, []NamedSecret{{Name: "K", Value: []byte("ABCDEFGH")}})

	// First write leaves "AB" in holdover (partial prefix of the secret).
	if _, err := rw.Write([]byte("xx AB")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if len(rw.holdover) == 0 {
		t.Fatalf("expected non-empty holdover, got none")
	}

	// Flip and write; the holdover must be dropped, not flushed.
	tw.truncated = true
	preLen := tw.inner.Len()
	if _, err := rw.Write([]byte(" tail")); err != nil {
		t.Fatalf("post-flip write: %v", err)
	}
	if len(rw.holdover) != 0 {
		t.Errorf("holdover should be cleared after truncation flip, got %q", rw.holdover)
	}
	post := tw.inner.Bytes()[preLen:]
	// The "AB" that was in holdover must NOT reappear; only " tail" passes.
	if bytes.Contains(post, []byte("AB")) {
		t.Errorf("holdover bytes leaked downstream: %q", post)
	}
	if string(post) != " tail" {
		t.Errorf("got %q, want %q", post, " tail")
	}

	// Flush must be a no-op (holdover already cleared).
	if err := rw.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
}

func TestRedact_Destroy(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("secret")}})
	rw.Destroy()
	rw.Write([]byte("secret value"))
	rw.Flush()
	// After Destroy the redactor has no secrets, so passthrough.
	if buf.String() != "secret value" {
		t.Errorf("got %q", buf.String())
	}
}

// TestRedact_EncodingBypass_Base64Std locks the gap-#2 close: a subprocess
// that emits the secret base64-encoded (standard alphabet, with padding)
// gets the same `[REDACTED:NAME]` treatment as the raw form. Closing this
// matters because base64 is the single most common accidental encoding for
// secrets: many CLI tools (curl --data-binary @-, openssl enc, jq -r) round
// trip through it.
func TestRedact_EncodingBypass_Base64Std(t *testing.T) {
	raw := []byte("sk-1234567890")
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: raw}})
	encoded := base64.StdEncoding.EncodeToString(raw)
	rw.Write([]byte("token: " + encoded + "\n"))
	rw.Flush()
	got := buf.String()
	if strings.Contains(got, encoded) {
		t.Errorf("base64-std form leaked: %q", got)
	}
	if !strings.Contains(got, "[REDACTED:K]") {
		t.Errorf("expected redaction marker, got %q", got)
	}
}

// TestRedact_EncodingBypass_Base64URL covers URL-safe base64, used by JWT/JWS
// (`-_` alphabet, no `=` padding). A subprocess piping the secret through a
// JWT signer or through `base64 --url` must not leak.
func TestRedact_EncodingBypass_Base64URL(t *testing.T) {
	raw := []byte("sk-abc+def/123")
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: raw}})
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	rw.Write([]byte("jwt: " + encoded + "\n"))
	rw.Flush()
	got := buf.String()
	if strings.Contains(got, encoded) {
		t.Errorf("base64-url-raw form leaked: %q", got)
	}
}

// TestRedact_EncodingBypass_HexLower covers lower-case hex, the Go default
// (`hex.EncodeToString`) and what `openssl rand -hex` / `xxd -p` emit.
func TestRedact_EncodingBypass_HexLower(t *testing.T) {
	raw := []byte("sekret")
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: raw}})
	encoded := hex.EncodeToString(raw)
	rw.Write([]byte("hex: " + encoded + "\n"))
	rw.Flush()
	got := buf.String()
	if strings.Contains(got, encoded) {
		t.Errorf("hex-lower form leaked: %q", got)
	}
}

// TestRedact_EncodingBypass_HexUpper covers upper-case hex, used by some
// hex dumpers and Java's HexFormat.of().formatHex.
func TestRedact_EncodingBypass_HexUpper(t *testing.T) {
	raw := []byte("sekret")
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: raw}})
	encoded := strings.ToUpper(hex.EncodeToString(raw))
	rw.Write([]byte("HEX: " + encoded + "\n"))
	rw.Flush()
	got := buf.String()
	if strings.Contains(got, encoded) {
		t.Errorf("hex-upper form leaked: %q", got)
	}
}

// TestRedact_EncodingBypass_AllFormsAtOnce drives every covered encoding in
// a single stream so the structural expansion in NewRedactingWriter is
// exercised end-to-end.
func TestRedact_EncodingBypass_AllFormsAtOnce(t *testing.T) {
	raw := []byte("sk-1234567890abcdef")
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: raw}})
	parts := []string{
		string(raw),
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
	}
	rw.Write([]byte(strings.Join(parts, " ")))
	rw.Flush()
	got := buf.String()
	for _, p := range parts {
		if strings.Contains(got, p) {
			t.Errorf("encoded form %q leaked through redactor: full output %q", p, got)
		}
	}
}

// TestRedact_EncodingBypass_ShortSecretSkipsEncodedForms verifies the
// encodingMinRawLen floor: a 3-byte secret has its raw form registered
// but no encoded forms; otherwise the 6-char hex "616263" of "abc" would
// false-positive on innocuous logs.
func TestRedact_EncodingBypass_ShortSecretSkipsEncodedForms(t *testing.T) {
	raw := []byte("abc")
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: raw}})
	hexForm := hex.EncodeToString(raw) // "616263"
	// Raw "abc" should still redact.
	// Hex form should pass through verbatim (below the encoding floor).
	rw.Write([]byte("raw=abc hex=" + hexForm))
	rw.Flush()
	got := buf.String()
	if !strings.Contains(got, "[REDACTED:K]") {
		t.Errorf("raw form should still redact for short secrets: %q", got)
	}
	if !strings.Contains(got, hexForm) {
		t.Errorf("hex form of short secret should NOT be registered (false-positive risk); got %q", got)
	}
}

// redactChunked feeds input in fixed-size writes and returns the full output.
func redactChunked(t *testing.T, secret, input string, stride int) string {
	t.Helper()
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte(secret)}})
	defer rw.Destroy()
	for start := 0; start < len(input); start += stride {
		if _, err := rw.Write([]byte(input[start:min(start+stride, len(input))])); err != nil {
			t.Fatal(err)
		}
	}
	if err := rw.Flush(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// The secret's byte offset inside the encoded message, and whatever follows
// it, must not decide whether the base64 is recognized. HTTP Basic auth
// (`user:secret`) and `echo "$K" | base64` are the everyday cases.
func TestRedact_Base64EmbeddedSecret(t *testing.T) {
	encodings := map[string]*base64.Encoding{
		"std": base64.StdEncoding, "raw_std": base64.RawStdEncoding,
		"url": base64.URLEncoding, "raw_url": base64.RawURLEncoding,
	}
	for _, secret := range []string{"fake-12", "fake-123", "fake-1234", "f?ke>>secret~~\xff\xfe+/value"} {
		for _, prefix := range []string{"", "u", "us", "user:", "Bearer "} {
			for _, suffix := range []string{"", "\n", ":x", "@host"} {
				for name, enc := range encodings {
					encoded := enc.EncodeToString([]byte(prefix + secret + suffix))
					// Characters carrying only bits of the secret.
					start := (len(prefix)*8 + 5) / 6
					end := (len(prefix) + len(secret)) * 8 / 6
					core := encoded[start:end]
					for _, stride := range []int{1, 7, 4096} {
						got := redactChunked(t, secret, "Authorization: Basic "+encoded+"\n", stride)
						if strings.Contains(got, core) || !strings.Contains(got, "[REDACTED:K]") {
							t.Errorf("%s prefix=%q suffix=%q secret=%q stride=%d leaked: %q", name, prefix, suffix, secret, stride, got)
						}
					}
				}
			}
		}
	}
}

func TestRedact_MultilineSecretLines(t *testing.T) {
	const secret = "-----BEGIN FAKE KEY-----\nTUlJRmFrZUxpbmVPbmU\r\n  TUlJRmFrZUxpbmVUd28\nshort\n-----END FAKE KEY-----\n"
	for _, tc := range []struct{ name, input, want string }{
		{"whole value is one token", "a " + secret + "z", "a [REDACTED:K]z"},
		{"single line", "x TUlJRmFrZUxpbmVPbmU y", "x [REDACTED:K] y"},
		{"reindented", "    TUlJRmFrZUxpbmVPbmU\n    TUlJRmFrZUxpbmVUd28\n", "    [REDACTED:K]\n    [REDACTED:K]\n"},
		{"json escaped newlines", `{"k":"TUlJRmFrZUxpbmVPbmU\r\n  TUlJRmFrZUxpbmVUd28\n"}`, `{"k":"[REDACTED:K]\r\n  [REDACTED:K]\n"}`},
		{"truncated value", "-----BEGIN FAKE KEY-----\nTUlJRmFrZUxpbmVPbmU\r\ncut", "[REDACTED:K]\n[REDACTED:K]\r\ncut"},
		{"short line stays readable", "a short word", "a short word"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for stride := 1; stride <= len(tc.input); stride++ {
				if got := redactChunked(t, secret, tc.input, stride); got != tc.want {
					t.Fatalf("stride=%d got %q, want %q", stride, got, tc.want)
				}
			}
		})
	}
}

// A complete short match must not be released while a longer secret that
// starts at the same byte can still complete in the next write.
func TestRedact_LongerSecretSplitAfterShorterMatch(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{
		{Name: "short", Value: []byte("ABC")},
		{Name: "long", Value: []byte("ABCDEF")},
	})
	rw.Write([]byte("x ABC"))
	rw.Write([]byte("DEF y"))
	rw.Flush()
	if got := buf.String(); got != "x [REDACTED:long] y" {
		t.Errorf("got %q", got)
	}
}

// wrapText breaks s into lines of width characters, like GNU base64 or xxd -p.
func wrapText(s, eol string, width int) string {
	var b strings.Builder
	for start := 0; start < len(s); start += width {
		b.WriteString(s[start:min(start+width, len(s))])
		b.WriteString(eol)
	}
	return b.String()
}

// sequenceText returns n characters without long repetitions.
func sequenceText(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "%05d-", i*7919%100000)
	}
	return b.String()[:n]
}

func TestRedact_WrappedEncodedSecret(t *testing.T) {
	secret := "fake-" + strings.Repeat("0a1B~?>", 12)
	encoders := map[string]func([]byte) string{
		"base64": base64.StdEncoding.EncodeToString,
		"url":    base64.RawURLEncoding.EncodeToString,
		"hex":    hex.EncodeToString,
	}
	for name, encode := range encoders {
		core := encode([]byte(secret))
		core = core[:len(core)-4] // Trailing characters depend on what follows.
		for _, prefix := range []string{"", "abc", strings.Repeat("p", 54), strings.Repeat("p", 57)} {
			for _, eol := range []string{"\n", "\r\n"} {
				for _, width := range []int{60, 64, 76} {
					input := wrapText(encode([]byte(prefix+secret+"xyz")), eol, width)
					for stride := 1; stride <= width+3; stride++ {
						got := redactChunked(t, secret, input, stride)
						if !strings.Contains(got, "[REDACTED:K]") {
							t.Fatalf("%s prefix=%d width=%d stride=%d not redacted: %q", name, len(prefix), width, stride, got)
						}
						flat := strings.NewReplacer("\r", "", "\n", "").Replace(got)
						for i := 0; i+fragmentMinLen <= len(core); i++ {
							if strings.Contains(flat, core[i:i+fragmentMinLen]) {
								t.Fatalf("%s prefix=%d width=%d stride=%d leaked: %q", name, len(prefix), width, stride, got)
							}
						}
					}
				}
			}
		}
	}
}

// A line whose last characters happen to start an encoded form must reach the
// reader immediately; a peer waiting for that line would otherwise deadlock.
func TestRedact_CompleteLineIsNotHeld(t *testing.T) {
	secret := []byte("fake-secret") // base64 starts with "ZmFr".
	encoded := base64.StdEncoding.EncodeToString(secret)
	unpadded := strings.TrimRight(encoded, "=")
	for _, tc := range []struct{ name, line, next, want, wantAfter string }{
		{"coincidence", "READY Z\n", "next\n", "READY Z\n", "READY Z\nnext\n"},
		{"coincidence crlf", "READY Zm\r\n", "next\n", "READY Zm\r\n", "READY Zm\r\nnext\n"},
		{"next line already started", "READY Zm\nF", "irst\n", "READY Zm\nF", "READY Zm\nFirst\n"},
		{"split just after the start", "x Zm\n", encoded[2:] + "\n", "x Zm\n", "x Zm\n[REDACTED:K]\n"},
		{"unpadded form", unpadded + "\n", "next\n", "[REDACTED:K]\n", "[REDACTED:K]\nnext\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: secret}})
			defer rw.Destroy()
			rw.Write([]byte(tc.line))
			if got := buf.String(); got != tc.want {
				t.Errorf("after line: got %q, want %q", got, tc.want)
			}
			rw.Write([]byte(tc.next))
			rw.Flush()
			if got := buf.String(); got != tc.wantAfter {
				t.Errorf("after next: got %q, want %q", got, tc.wantAfter)
			}
		})
	}
}

// Line breaks inside a complete match must not count as matched characters:
// they would make a longer secret that shares the prefix look already covered.
func TestRedact_WrappedSecretExtendsAnother(t *testing.T) {
	long := sequenceText(400)
	short := long[:300]
	encoded := base64.StdEncoding.EncodeToString([]byte(long))
	tail := encoded[len(short)/3*4:]
	input := wrapText(encoded, "\r\n", 20)
	for cut := range len(input) {
		var buf bytes.Buffer
		rw := NewRedactingWriter(&buf, []NamedSecret{
			{Name: "short", Value: []byte(short)},
			{Name: "long", Value: []byte(long)},
		})
		rw.Write([]byte(input[:cut]))
		rw.Write([]byte(input[cut:]))
		rw.Flush()
		rw.Destroy()
		flat := strings.ReplaceAll(buf.String(), "\r\n", "")
		for i := 0; i+fragmentMinLen <= len(tail); i++ {
			if strings.Contains(flat, tail[i:i+fragmentMinLen]) {
				t.Fatalf("cut=%d leaked: %q", cut, buf.String())
			}
		}
	}
}

// Restarting the comparison on every write would take minutes here.
func TestRedact_LargeSecretByteByByte(t *testing.T) {
	value := sequenceText(maxSecretSize)
	wrapped := wrapText(base64.StdEncoding.EncodeToString([]byte(value)), "\n", 76)
	if got := redactChunked(t, value, wrapped, 1); got != "[REDACTED:K]\n" {
		t.Errorf("got %d bytes starting with %.80q", len(got), got)
	}
}

// A repetitive value matches again from every position of its own output.
// Comparing all of it from each one takes at least 15 seconds here.
func TestRedact_LargeRepetitiveSecret(t *testing.T) {
	for _, unit := range []string{"a", "abcdefg"} {
		value := strings.Repeat(unit, maxSecretSize/len(unit))
		wrapped := wrapText(base64.StdEncoding.EncodeToString([]byte(value)), "\n", 76)
		cut := value[:len(value)-1] + "#" // Diverges at the last byte.
		start := time.Now()
		for _, stride := range []int{64, len(wrapped)} {
			if got := redactChunked(t, value, wrapped, stride); !strings.HasPrefix(got, "[REDACTED:K]") || len(got) > 200 {
				t.Errorf("unit=%q stride=%d: got %d bytes starting with %.80q", unit, stride, len(got), got)
			}
			if got := redactChunked(t, value, cut, stride); got != cut {
				t.Errorf("unit=%q stride=%d: changed output that is not the secret", unit, stride)
			}
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("unit=%q took %v", unit, elapsed)
		}
	}
}

func TestRedact_DestroyWipesRepetitionTables(t *testing.T) {
	value := []byte(strings.Repeat("a", 2*overlapMinLen))
	rw := NewRedactingWriter(io.Discard, []NamedSecret{{Name: "K", Value: value}})
	rw.Write(bytes.Repeat(value, 2))
	var tables [][]int32
	for _, o := range rw.overlaps {
		if o.repeats != nil {
			tables = append(tables, o.repeats)
		}
	}
	if len(tables) == 0 {
		t.Fatal("no repetition table was built")
	}
	rw.Destroy()
	for _, table := range tables {
		if slices.ContainsFunc(table, func(n int32) bool { return n != 0 }) {
			t.Fatal("Destroy did not wipe a repetition table")
		}
	}
}

// What an overlap proves must equal what comparing the output again finds.
func TestRedact_OverlapEqualsFullComparison(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	resumed := 0
	for range 3000 {
		unit := make([]byte, 1+rng.IntN(6))
		for i := range unit {
			unit[i] = "aab"[rng.IntN(3)]
		}
		value := bytes.Repeat(unit, (overlapMinLen+rng.IntN(100))/len(unit)+1)
		secret := &redactSecret{name: "K", value: value, wrapped: rng.IntN(2) == 0}
		var text []byte
		for len(text) < 600 {
			text = append(text, value[:rng.IntN(len(value)+1)]...)
			if rng.IntN(3) == 0 {
				text = append(text, "ab\n"[rng.IntN(3)])
			}
		}
		if secret.wrapped {
			text = []byte(wrapText(string(text), []string{"\n", "\r\n"}[rng.IntN(2)], 5+rng.IntN(80)))
		}
		r := &RedactingWriter{}
		for at, c := range text {
			if c == value[0] {
				want := pendingForm{secret: secret}
				wantAlive := want.advance(text[at:])
				got := pendingForm{secret: secret}
				gotAlive := true
				if r.overlapEnd > at {
					gotAlive = r.resumeOverlap(&got, text, at)
				}
				if got.matched > 0 || !gotAlive {
					resumed++
				}
				gotAlive = gotAlive && got.advance(text[at:])
				if gotAlive != wantAlive || (wantAlive && got != want) {
					t.Fatalf("at=%d value=%q text=%q: got %v %d/%d, want %v %d/%d", at, value, text,
						gotAlive, got.matched, got.pos, wantAlive, want.matched, want.pos)
				}
				if got.matched >= overlapMinLen {
					r.recordOverlap(got, text, at)
				}
			}
		}
	}
	if resumed == 0 {
		t.Fatal("no comparison was resumed from an overlap")
	}
}

// Only single line breaks are skipped, so blank output cannot grow the holdover.
func TestRedact_BlankLinesDoNotAccumulate(t *testing.T) {
	var buf bytes.Buffer
	rw := NewRedactingWriter(&buf, []NamedSecret{{Name: "K", Value: []byte("fake-secret")}})
	defer rw.Destroy()
	rw.Write([]byte("Z"))
	for range 100 {
		rw.Write([]byte("\n"))
	}
	if len(rw.holdover) > 4 {
		t.Errorf("holdover grew to %d bytes", len(rw.holdover))
	}
	rw.Flush()
	if got := buf.String(); got != "Z"+strings.Repeat("\n", 100) {
		t.Errorf("got %q", got)
	}
}

// TestEncodedSecretForms_NoDuplicates locks that the de-dup path in
// NewRedactingWriter eats coincidentally-equal forms (e.g. an input
// where base64-std and base64-url happen to render identically because
// the value uses no `+/` characters). A duplicate would not cause a
// correctness problem but does bloat the per-byte scan loop.
func TestEncodedSecretForms_NoDuplicates(t *testing.T) {
	// Pick a value whose std-base64 and URL-base64 outputs are identical
	// (no `+/` chars in the encoded form). 4 bytes "abcd" -> "YWJjZA==".
	raw := []byte("abcd")
	rw := NewRedactingWriter(&bytes.Buffer{}, []NamedSecret{{Name: "K", Value: raw}})
	seen := make(map[string]int)
	for _, s := range rw.secrets {
		seen[string(s.value)]++
	}
	for v, n := range seen {
		if n > 1 {
			t.Errorf("duplicate registered form %q (count=%d); de-dup missing", v, n)
		}
	}
}

func TestRedact_PairLifetimeAndWiping(t *testing.T) {
	var firstOut, secondOut bytes.Buffer
	source := []byte("fake-pair-secret")
	first, second := NewRedactingWriterPair(&firstOut, &secondOut, []NamedSecret{{Name: "K", Value: source}})
	cached := first.secrets[0].value
	if &cached[0] != &second.secrets[0].value[0] {
		t.Fatal("pair did not share prepared patterns")
	}
	first.Destroy()
	first.Destroy()
	if !bytes.Equal(cached, source) {
		t.Fatal("first destroy wiped patterns still used by second")
	}
	second.Write(source)
	second.Flush()
	if secondOut.String() != "[REDACTED:K]" {
		t.Fatalf("second writer lost redaction: %q", secondOut.String())
	}
	second.Destroy()
	for _, v := range cached {
		if v != 0 {
			t.Fatal("final Destroy did not wipe shared pattern")
		}
	}
	if string(source) != "fake-pair-secret" {
		t.Fatal("constructor changed caller's source")
	}
}

func TestRedact_ScratchWipedAfterWriteAndFlush(t *testing.T) {
	rw := NewRedactingWriter(io.Discard, []NamedSecret{{Name: "K", Value: []byte("fake-secret")}})
	defer rw.Destroy()
	rw.Write([]byte("ordinary fake-sec"))
	for _, b := range rw.holdover[len(rw.holdover):cap(rw.holdover)] {
		if b != 0 {
			t.Fatal("consumed input retains plaintext")
		}
	}
	for _, b := range rw.out[:cap(rw.out)] {
		if b != 0 {
			t.Fatal("output scratch retains plaintext")
		}
	}
	hold := rw.holdover
	if !bytes.Equal(hold, []byte("fake-sec")) {
		t.Fatal("expected retained partial prefix")
	}
	rw.Flush()
	for _, b := range hold {
		if b != 0 {
			t.Fatal("Flush did not wipe partial prefix")
		}
	}
}

func TestRedact_PairConcurrentStreamsAndDestroy(t *testing.T) {
	first, second := NewRedactingWriterPair(io.Discard, io.Discard, []NamedSecret{{Name: "K", Value: []byte("fake-pair-secret")}})
	var wg sync.WaitGroup
	for _, rw := range []*RedactingWriter{first, second} {
		wg.Go(func() {
			defer rw.Destroy()
			for range 100 {
				rw.Write([]byte("fake-pair-secret"))
			}
			rw.Flush()
		})
	}
	wg.Wait()
}

// Arbitrary chunks must never expose a registered complete form. Delimiters
// prevent accidental overlapping matches between the synthetic forms.
func FuzzRedactEncodedChunkBoundaries(f *testing.F) {
	f.Add([]byte("token"), uint8(1), uint8(0))
	f.Add([]byte("overlapping fake prefix"), uint8(7), uint8(60))
	f.Fuzz(func(t *testing.T, seed []byte, chunk, width uint8) {
		if len(seed) > 64 {
			seed = seed[:64]
		}
		raw := append([]byte("fake-"), hex.AppendEncode(nil, seed)...)
		raw = append(raw, "\nline-"...)
		raw = hex.AppendEncode(raw, seed)
		plain, forms := secretForms(raw)
		input := bytes.Join(forms, []byte("|"))
		if width > 0 {
			input = []byte(wrapText(string(input), "\n", int(width)))
		}
		input = append(append(input, '|'), bytes.Join(plain, []byte("|"))...)
		var output bytes.Buffer
		rw := NewRedactingWriter(&output, []NamedSecret{{Name: "K", Value: raw}})
		defer rw.Destroy()
		stride := 1 + int(chunk)%65
		for start := 0; start < len(input); start += stride {
			end := min(start+stride, len(input))
			if _, err := rw.Write(input[start:end]); err != nil {
				t.Fatal(err)
			}
		}
		if err := rw.Flush(); err != nil {
			t.Fatal(err)
		}
		unwrapped := bytes.ReplaceAll(output.Bytes(), []byte("\n"), nil)
		for _, form := range forms {
			if bytes.Contains(unwrapped, form) {
				t.Fatalf("encoded form survived chunked writes")
			}
		}
		for _, form := range plain {
			if bytes.Contains(output.Bytes(), form) {
				t.Fatalf("plain form survived chunked writes")
			}
		}
	})
}

func BenchmarkRedactingWriter(b *testing.B) {
	for _, count := range []int{1, 8, 32} {
		named := make([]NamedSecret, count)
		for i := range named {
			named[i] = NamedSecret{Name: fmt.Sprintf("K%d", i), Value: []byte(fmt.Sprintf("fake-%03d-long-credential-0123456789", i))}
		}
		for _, workload := range []struct {
			name  string
			input []byte
		}{
			{"ordinary", []byte(strings.Repeat("response payload with ordinary text 0123456789\n", 728))},
			{"shared_prefix", []byte(strings.Repeat("fake-000-long-credential-012345678X ", 980))},
		} {
			b.Run(fmt.Sprintf("%s/secrets_%d", workload.name, count), func(b *testing.B) {
				rw := NewRedactingWriter(io.Discard, named)
				defer rw.Destroy()
				rw.Write(workload.input) // Warm reusable scratch before measuring steady state.
				b.ReportAllocs()
				b.SetBytes(int64(len(workload.input)))
				b.ResetTimer()
				for range b.N {
					rw.Write(workload.input)
				}
			})
		}
	}
}

// BenchmarkRedactingWriterLargeSecret prints the largest storable value in small
// writes, which keeps one long partial match pending. Time per byte must not
// depend on the size, even for a value that repeats itself.
func BenchmarkRedactingWriterLargeSecret(b *testing.B) {
	for _, size := range []int{4 << 10, 16 << 10, maxSecretSize} {
		value, repeated := sequenceText(size), strings.Repeat("a", size)
		for _, form := range []struct{ name, value, text string }{
			{"raw", value, value},
			{"wrapped", value, wrapText(base64.StdEncoding.EncodeToString([]byte(value)), "\n", 76)},
			{"repetitive", repeated, wrapText(base64.StdEncoding.EncodeToString([]byte(repeated)), "\n", 76)},
		} {
			b.Run(fmt.Sprintf("%s/%dKiB", form.name, size>>10), func(b *testing.B) {
				rw := NewRedactingWriter(io.Discard, []NamedSecret{{Name: "K", Value: []byte(form.value)}})
				defer rw.Destroy()
				b.SetBytes(int64(len(form.text)))
				for b.Loop() {
					for start := 0; start < len(form.text); start += 64 {
						rw.Write([]byte(form.text[start:min(start+64, len(form.text))]))
					}
					rw.Flush()
				}
			})
		}
	}
}

func BenchmarkRedactingWriterSplitWrites(b *testing.B) {
	for _, count := range []int{1, 8, 32} {
		b.Run(fmt.Sprintf("secrets_%d", count), func(b *testing.B) {
			named := make([]NamedSecret, count)
			for i := range named {
				named[i] = NamedSecret{Name: fmt.Sprintf("K%d", i), Value: []byte(fmt.Sprintf("fake-%03d-long-credential-0123456789", i))}
			}
			input := []byte(strings.Repeat("prefix fake-000-long-credential-0123456789 suffix\n", 128))
			rw := NewRedactingWriter(io.Discard, named)
			defer rw.Destroy()
			writeChunks := func() {
				for start := 0; start < len(input); start += 31 {
					rw.Write(input[start:min(start+31, len(input))])
				}
			}
			writeChunks()
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			b.ResetTimer()
			for range b.N {
				writeChunks()
			}
		})
	}
}
