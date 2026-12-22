package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"sync"
	"sync/atomic"

	"github.com/awnumar/memguard"
)

// RedactingWriter wraps an io.Writer and replaces any registered secret
// value with `[REDACTED:NAME]` before forwarding bytes downstream. It
// preserves a small holdover buffer so secrets split across multiple Write
// calls are still caught.
//
// Concurrency: a single RedactingWriter is safe under one goroutine. Wrap
// stdout and stderr in separate instances and write to each from one
// goroutine, which is the natural pattern with exec.Cmd's pipe wiring.
type RedactingWriter struct {
	mu          sync.Mutex
	w           io.Writer
	secrets     []redactSecret
	holdover    []byte
	released    int // leading holdover bytes already sent downstream
	work        []byte
	out         []byte
	candidates  [256][]redactSecret
	patternRefs *atomic.Int32
	// downTrunc, if set, lets Write short-circuit to pass-through once the
	// downstream starts dropping bytes; otherwise a high-volume producer
	// (`yes`) burns the whole timeout scanning bytes the cap will discard.
	downTrunc   truncatedReporter
	passThrough bool
}

// truncatedReporter is the optional contract a downstream writer implements to
// signal it has begun discarding bytes. Wired by a one-shot assertion in
// NewRedactingWriter. Any interposer between RedactingWriter and the truncating
// sink MUST proxy Truncated() or the short-circuit silently disappears. Today
// only mcp.cappedWriter implements it.
type truncatedReporter interface {
	Truncated() bool
}

type redactSecret struct {
	name  string
	value []byte
	// wrapped marks encoded text, which tools such as base64 and xxd break
	// across lines at a column unrelated to the value.
	wrapped bool
}

// match compares s with the start of b. A complete match returns the number of
// bytes of b it spans. Otherwise partial is how many bytes of s.value matched
// before b ended, or 0 if b diverges.
func (s *redactSecret) match(b []byte) (span, partial int) {
	if !s.wrapped {
		if bytes.HasPrefix(b, s.value) {
			return len(s.value), 0
		}
		if bytes.HasPrefix(s.value, b) {
			return 0, len(b)
		}
		return 0, 0
	}
	pos := 0
	for matched, c := range s.value {
		// Skip one line break only, so blank output cannot grow the holdover.
		if matched > 0 {
			if pos < len(b) && b[pos] == '\r' {
				pos++
				if pos < len(b) && b[pos] != '\n' {
					return 0, 0
				}
			}
			if pos < len(b) && b[pos] == '\n' {
				pos++
			}
		}
		if pos == len(b) {
			return 0, matched
		}
		if b[pos] != c {
			return 0, 0
		}
		pos++
	}
	return pos, 0
}

// hasTruncationShortCircuit reports whether the downstream Truncated()
// short-circuit is wired. Test-only: lets a regression test catch a future
// interposer that fails to proxy Truncated(). Structural check only (downTrunc
// != nil); a behavioral test covers that passThrough actually flips.
func (r *RedactingWriter) hasTruncationShortCircuit() bool {
	return r.downTrunc != nil
}

// NewRedactingWriter copies the given secrets (the caller may destroy the
// sources after) and registers each one's encoded forms too (see
// secretForms), so an accidental base64/hex emission is still redacted
// to the same NAME.
func NewRedactingWriter(w io.Writer, secrets []NamedSecret) *RedactingWriter {
	rw := &RedactingWriter{w: w, patternRefs: new(atomic.Int32)}
	rw.patternRefs.Store(1)
	if tr, ok := w.(truncatedReporter); ok {
		rw.downTrunc = tr
	}
	for _, s := range secrets {
		plain, encoded := secretForms(s.Value)
		for _, form := range plain {
			rw.register(redactSecret{name: s.Name, value: form})
		}
		for _, form := range encoded {
			rw.register(redactSecret{name: s.Name, value: form, wrapped: true})
		}
	}
	return rw
}

// register takes ownership of entry.value, wiping it if already registered.
func (r *RedactingWriter) register(entry redactSecret) {
	first := entry.value[0]
	// Compare bytes directly: map[string] keys would leave immutable secret
	// copies on the garbage-collected heap after Destroy.
	for _, prior := range r.candidates[first] {
		if prior.wrapped == entry.wrapped && bytes.Equal(prior.value, entry.value) {
			memguard.WipeBytes(entry.value)
			return
		}
	}
	r.secrets = append(r.secrets, entry)
	r.candidates[first] = append(r.candidates[first], entry)
}

// NewRedactingWriterPair prepares the secret forms once for two independent
// streams. The caller may destroy the source buffers immediately. Each writer
// must be Destroyed; the last Destroy wipes their shared immutable patterns.
func NewRedactingWriterPair(stdout, stderr io.Writer, secrets []NamedSecret) (*RedactingWriter, *RedactingWriter) {
	first := NewRedactingWriter(stdout, secrets)
	first.patternRefs.Add(1)
	second := &RedactingWriter{w: stderr, secrets: first.secrets,
		candidates: first.candidates, patternRefs: first.patternRefs}
	if tr, ok := stderr.(truncatedReporter); ok {
		second.downTrunc = tr
	}
	return first, second
}

// encodingMinRawLen is the floor below which encoded forms are skipped: a short
// secret's hex/base64 (e.g. 4-char hex of 2 bytes) false-positives on innocuous
// output. The raw form is always registered regardless.
const encodingMinRawLen = 4

// fragmentMinLen is the floor for forms that cover only part of a value (one
// line, or the base64 characters independent of neighboring bytes). Shorter
// fragments collide with ordinary words.
const fragmentMinLen = 8

// secretForms returns the byte sequences to match for a secret. plain holds the
// raw bytes and the lines of a multiline value. encoded holds (for secrets >=
// encodingMinRawLen) base64 std/URL ±padding and hex lower/upper, the encodings a
// tool is likely to emit by accident, plus the base64 of the value inside a larger
// message.
//
// Deliberately NOT covered: URL percent-encoding and JSON escaping (both equal
// the raw for typical alphanumeric keys), arbitrary ciphers (unbounded), and
// entropy heuristics (false-positive prone on real hashes/UUIDs).
func secretForms(raw []byte) (plain, encoded [][]byte) {
	if len(raw) == 0 {
		return nil, nil
	}
	// Always include the raw form, even for tiny secrets; the raw match
	// is the load-bearing one. We only suppress the ENCODED expansions
	// below the length floor.
	plain = append([][]byte{bytes.Clone(raw)}, lineFragments(raw)...)
	if len(raw) < encodingMinRawLen {
		return plain, nil
	}
	// Encode directly to mutable byte slices, so every cached form can be wiped.
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		dst := make([]byte, enc.EncodedLen(len(raw)))
		enc.Encode(dst, raw)
		encoded = append(encoded, dst)
	}
	lower := make([]byte, hex.EncodedLen(len(raw)))
	hex.Encode(lower, raw)
	upper := append([]byte(nil), lower...)
	for i, c := range upper {
		if c >= 'a' && c <= 'f' {
			upper[i] = c - ('a' - 'A')
		}
	}
	encoded = append(encoded, lower, upper)
	return plain, append(encoded, base64Fragments(raw)...)
}

// base64Fragments returns the base64 characters determined by raw alone when it
// is encoded inside a larger message, such as the `user:secret` of HTTP Basic
// auth. Base64 maps 3-byte groups, so the text depends on raw's offset modulo 3.
// Up to one character at each end also carries neighboring bits and cannot be
// matched; it exposes at most 4 bits of the value.
func base64Fragments(raw []byte) [][]byte {
	var forms [][]byte
	for offset := range 3 {
		padded := make([]byte, offset+len(raw))
		copy(padded[offset:], raw)
		start := (offset*8 + 5) / 6
		end := len(padded) * 8 / 6
		if end-start >= fragmentMinLen {
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				dst := make([]byte, enc.EncodedLen(len(padded)))
				enc.Encode(dst, padded)
				forms = append(forms, bytes.Clone(dst[start:end]))
				memguard.WipeBytes(dst)
			}
		}
		memguard.WipeBytes(padded)
	}
	return forms
}

// lineFragments returns the lines of a multiline value, so a PEM key stays
// redacted when a tool indents it, escapes its newlines, or prints part of it.
func lineFragments(raw []byte) [][]byte {
	var forms [][]byte
	for line := range bytes.Lines(raw) {
		if line = bytes.TrimSpace(line); len(line) >= fragmentMinLen {
			forms = append(forms, bytes.Clone(line))
		}
	}
	return forms
}

// NamedSecret pairs a logical name with its value for redactor registration.
// The Value slice is copied internally; the caller retains ownership.
type NamedSecret struct {
	Name  string
	Value []byte
}

func (r *RedactingWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.secrets) == 0 {
		// Pass-through. Holdover stays empty.
		return r.w.Write(p)
	}

	// Once the downstream starts dropping bytes, scanning is wasted CPU; flip
	// to pass-through and drop the holdover (those bytes are past the cap too).
	if !r.passThrough && r.downTrunc != nil && r.downTrunc.Truncated() {
		r.passThrough = true
		if len(r.holdover) > 0 {
			for i := range r.holdover {
				r.holdover[i] = 0
			}
			r.holdover = nil
			r.released = 0
		}
	}
	if r.passThrough {
		return r.w.Write(p)
	}

	// Reuse input/output scratch, wiping the previous backing storage before
	// growing it and the consumed input immediately after scanning.
	r.work = resizeRedactionScratch(r.work, len(r.holdover)+len(p))
	copied := copy(r.work, r.holdover)
	copy(r.work[copied:], p)
	memguard.WipeBytes(r.holdover[:cap(r.holdover)])
	out, hold := r.scan(r.work, false)
	r.holdover = hold
	memguard.WipeBytes(r.work)
	r.out = out
	defer memguard.WipeBytes(r.out[:cap(r.out)])
	if len(out) > 0 {
		if _, err := r.w.Write(out); err != nil {
			// Return len(p): all of p was consumed (some into holdover, some
			// into out). Reporting fewer would invite a retry of bytes we
			// already took; the holdover resumes on the next Write.
			return len(p), err
		}
	}
	return len(p), nil
}

// Flush emits any held-over bytes to the underlying writer. Call this once
// the producer (subprocess) has finished writing, otherwise tail bytes that
// looked like a partial secret prefix will be silently dropped.
func (r *RedactingWriter) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.holdover) == 0 {
		return nil
	}
	out, _ := r.scan(r.holdover, true)
	memguard.WipeBytes(r.holdover[:cap(r.holdover)])
	r.holdover = r.holdover[:0]
	r.released = 0
	r.out = out
	defer memguard.WipeBytes(r.out[:cap(r.out)])
	if len(out) == 0 {
		return nil
	}
	_, err := r.w.Write(out)
	return err
}

// Destroy zeroes the cached secret values. Call when the redactor is no
// longer needed (subprocess exit).
func (r *RedactingWriter) Destroy() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.patternRefs != nil && r.patternRefs.Add(-1) == 0 {
		for i := range r.secrets {
			memguard.WipeBytes(r.secrets[i].value)
			r.secrets[i].value = nil
		}
	}
	r.patternRefs = nil
	r.secrets = nil
	r.candidates = [256][]redactSecret{}
	for _, scratch := range [][]byte{r.holdover, r.work, r.out} {
		memguard.WipeBytes(scratch[:cap(scratch)])
	}
	r.holdover, r.work, r.out = nil, nil, nil
	r.released = 0
}

// scan walks work byte-by-byte, emitting [REDACTED:NAME] for the longest secret
// matching at each position and suppressing bytes inside an already-matched
// region. A tail that could be a secret prefix is held over for the next Write
// (unless finalize, when no more input is coming), even if a shorter form already
// matches there: releasing it early would expose the rest of the longer one.
//
// Encoded forms continue across line breaks, so any line could end in one. A peer
// may be waiting for that line; unless enough of the form matched to rule out a
// coincidence, the tail is released and also kept (r.released) so that the rest of
// the form is still recognized in the next Write.
//
// Two cursors make overlapping secrets work: i tests every position as a
// potential start; emitUpTo tracks how far coverage extends so inner bytes are
// suppressed rather than re-emitted.
func (r *RedactingWriter) scan(work []byte, finalize bool) (out, holdover []byte) {
	out = resizeRedactionScratch(r.out, len(work))[:0]
	emitUpTo := r.released // bytes [0, emitUpTo) are already emitted or covered by a token
	coveredBy := ""
	keepFrom, done := len(work), len(work) // tail to keep, and how much of work is emitted
	for i, c := range work {
		// Find the longest exact match at position i, and the longest form that
		// may still complete there.
		rest := work[i:]
		bestLen := 0 // bytes of work, line breaks included
		bestName := ""
		bestChars, pendingChars := 0, 0 // bytes of the form, line breaks excluded
		pendingLine := true             // every pending form crosses a line break
		candidates := r.candidates[c]
		for j := range candidates {
			s := &candidates[j]
			// Most candidates diverge at the second byte; skip the full comparison.
			if len(rest) > 1 && len(s.value) > 1 && rest[1] != s.value[1] && rest[1] != '\n' && rest[1] != '\r' {
				continue
			}
			span, partial := s.match(rest)
			if span > bestLen {
				bestLen = span
				bestName = s.name
				bestChars = len(s.value)
			}
			if partial > 0 {
				pendingChars = max(pendingChars, partial)
				pendingLine = pendingLine && len(rest) > partial
			}
		}
		if !finalize && pendingChars > 0 {
			keepFrom = min(keepFrom, i)
			if !pendingLine || pendingChars >= max(fragmentMinLen, bestChars+1) {
				done = max(emitUpTo, i)
				break
			}
		}
		// A match inside released bytes was already handled when they were sent.
		if end := i + bestLen; bestLen > 0 && (end > emitUpTo || (i >= r.released && bestName != coveredBy)) {
			out = appendRedactionOutput(out, []byte("[REDACTED:"))
			out = appendRedactionOutput(out, []byte(bestName))
			out = appendRedactionOutput(out, []byte{']'})
			if end > emitUpTo {
				emitUpTo = end
				coveredBy = bestName
			}
			continue
		}
		if i >= emitUpTo {
			out = appendRedactionOutput(out, work[i:i+1])
		}
	}
	if finalize {
		return out, nil
	}
	holdover = resizeRedactionScratch(r.holdover, len(work)-keepFrom)
	copy(holdover, work[keepFrom:])
	r.released = done - keepFrom
	return out, holdover
}

// resizeRedactionScratch never abandons a backing array containing plaintext.
func resizeRedactionScratch(buf []byte, size int) []byte {
	if cap(buf) < size {
		memguard.WipeBytes(buf[:cap(buf)])
		return make([]byte, size)
	}
	return buf[:size]
}

func appendRedactionOutput(buf, value []byte) []byte {
	if len(value) > cap(buf)-len(buf) {
		next := make([]byte, len(buf), max(2*cap(buf), len(buf)+len(value)))
		copy(next, buf)
		memguard.WipeBytes(buf[:cap(buf)])
		buf = next
	}
	return append(buf, value...)
}
