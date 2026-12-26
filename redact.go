package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/bits"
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
	held        heldMatch
	forms       []pendingForm // scratch for scan
	offset      int           // bytes of the stream before holdover
	breaks      int           // line break bytes among them, up to a constant
	countedTo   int           // offset in work up to which scan counted line breaks
	counted     int           // breaks up to countedTo
	overlaps    []overlap
	overlapEnd  int // furthest end in overlaps
	out         []byte
	candidates    [256][]redactSecret
	secondMask    [256][4]uint64 // 2nd-byte presence bitset per first byte (L1-resident)
	hasSingleByte [256]bool      // true if a 1-byte form starts with byte c
	patternRefs   *atomic.Int32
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
	id    int
	name  string
	value []byte
	// wrapped marks encoded text, which tools such as base64 and xxd break
	// across lines at a column unrelated to the value.
	wrapped bool
}

// pendingForm is a form that matched the output so far and may still complete.
type pendingForm struct {
	secret  *redactSecret
	matched int // bytes of secret.value matched
	pos     int // bytes of output they span, line breaks included
}

// advance continues the comparison with b, which starts where the form starts. It
// reports false if b diverges. The form is complete once matched reaches its length.
func (f *pendingForm) advance(b []byte) bool {
	value := f.secret.value
	if !f.secret.wrapped {
		n := commonPrefixLen(b[f.pos:], value[f.matched:])
		f.matched += n
		f.pos += n
		return f.pos == len(b) || f.matched == len(value)
	}
	for f.matched < len(value) {
		next := f.pos
		// Skip one line break only, so blank output cannot grow the holdover.
		if f.matched > 0 {
			if next < len(b) && b[next] == '\r' {
				next++
				if next < len(b) && b[next] != '\n' {
					return false
				}
			}
			if next < len(b) && b[next] == '\n' {
				next++
			}
		}
		if next == len(b) {
			return true
		}
		if b[next] != value[f.matched] {
			return false
		}
		f.matched++
		f.pos = next + 1
		if n := commonPrefixLen(b[f.pos:], value[f.matched:]); n > 0 {
			f.matched += n
			f.pos += n
		}
	}
	return true
}

func commonPrefixLen(a, b []byte) int {
	n := min(len(a), len(b))
	a, b = a[:n], b[:n]
	i := 0
	for ; i+8 <= n; i += 8 {
		if diff := binary.LittleEndian.Uint64(a[i:]) ^ binary.LittleEndian.Uint64(b[i:]); diff != 0 {
			return i + bits.TrailingZeros64(diff)/8
		}
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

// overlapMinLen is the match length from which an overlap is worth recording.
// Shorter matches are cheap to compare again.
const overlapMinLen = 64

// overlap is the match of one form that reaches furthest into the output. A value
// that repeats itself matches again from many positions inside that match.
// Comparing the same output from each one would be quadratic in the value's size.
type overlap struct {
	start   int // offset in the stream
	breaks  int // breaksBefore start
	end     int
	matched int // bytes of the form, line breaks excluded
	// repeats[i] is how many bytes from i on repeat the beginning of the form.
	// It is built when a second long match starts inside the first, so ordinary
	// values never need it.
	repeats []int32
}

// resumeOverlap fills f, which starts at work[i], with what an overlap already
// proves. It reports false if f diverges before the end of that overlap.
func (r *RedactingWriter) resumeOverlap(f *pendingForm, work []byte, i int) bool {
	if f.secret.id >= len(r.overlaps) {
		return true
	}
	o, at := &r.overlaps[f.secret.id], r.offset+i
	if o.repeats == nil || at <= o.start || at >= o.end {
		return true
	}
	skipped := at - o.start
	if f.secret.wrapped {
		skipped -= r.breaksBefore(work, i) - o.breaks
	}
	known := o.matched - skipped
	if int(o.repeats[skipped]) < known {
		return false
	}
	f.matched, f.pos = known, o.end-at
	return true
}

// recordOverlap remembers f, which starts at work[i], if it reaches further than
// the previous matches of the same form.
func (r *RedactingWriter) recordOverlap(f pendingForm, work []byte, i int) {
	if f.secret.id >= len(r.overlaps) {
		size := max(len(r.secrets), f.secret.id+1)
		next := make([]overlap, size)
		copy(next, r.overlaps)
		r.overlaps = next
	}
	o, at := &r.overlaps[f.secret.id], r.offset+i
	if o.repeats == nil && at > o.start && at < o.end {
		o.repeats = prefixRepeats(f.secret.value)
	}
	if end := at + f.pos; end > o.end {
		o.start, o.breaks, o.end, o.matched = at, r.breaksBefore(work, i), end, f.matched
		r.overlapEnd = max(r.overlapEnd, end)
	}
}

// breaksBefore counts the line break bytes before work[i], from an arbitrary
// origin. Within one scan, i must not decrease. Few positions need the count, so
// scan does not keep it for every byte.
func (r *RedactingWriter) breaksBefore(work []byte, i int) int {
	if i == r.countedTo {
		return r.counted
	}
	if i == r.countedTo+1 {
		b := work[r.countedTo]
		if b == '\n' || b == '\r' {
			r.counted++
		}
		r.countedTo = i
		return r.counted
	}
	r.counted += countBreaks(work[r.countedTo:i])
	r.countedTo = i
	return r.counted
}

// consume moves the start of the holdover to work[n].
func (r *RedactingWriter) consume(work []byte, n int) {
	r.offset += n
	// The count only measures distances inside an overlap.
	if r.overlapEnd > r.offset {
		r.breaks += countBreaks(work[:n])
	}
	r.countedTo, r.counted = 0, r.breaks
}

func countBreaks(b []byte) int {
	if len(b) < 32 {
		n := 0
		for _, c := range b {
			if c == '\n' || c == '\r' {
				n++
			}
		}
		return n
	}
	return bytes.Count(b, []byte{'\n'}) + bytes.Count(b, []byte{'\r'})
}

// prefixRepeats returns, for each index of value, how many bytes from there on
// repeat its beginning (the Z function), in linear time.
func prefixRepeats(value []byte) []int32 {
	repeats := make([]int32, len(value))
	start, end := 0, 0 // the repetition that reaches furthest
	for i := 1; i < len(value); i++ {
		n := 0
		if i < end {
			n = min(end-i, int(repeats[i-start]))
		}
		if i+n >= end {
			n += commonPrefixLen(value[i+n:], value[n:])
			start, end = i, i+n
		}
		repeats[i] = int32(n)
	}
	return repeats
}

// formMatch is the longest complete form at one position.
type formMatch struct {
	name  string
	span  int // bytes of output, line breaks included
	chars int // bytes of the form, line breaks excluded
}

// heldMatch lets the next Write resume the comparisons that made scan stop.
// Repeating them from the start would make many small writes of a large secret
// quadratic in its size.
type heldMatch struct {
	at    int // offset in holdover; meaningful only if forms is not empty
	best  formMatch
	forms []pendingForm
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
	entry.id = len(r.secrets)
	if len(entry.value) == 1 {
		r.hasSingleByte[first] = true
	} else {
		c1 := entry.value[1]
		r.secondMask[first][c1>>6] |= 1 << (c1 & 63)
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
	second := &RedactingWriter{
		w:             stderr,
		secrets:       first.secrets,
		candidates:    first.candidates,
		secondMask:    first.secondMask,
		hasSingleByte: first.hasSingleByte,
		patternRefs:   first.patternRefs,
	}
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
			r.held.forms = nil
		}
	}
	if r.passThrough {
		return r.w.Write(p)
	}

	r.holdover = appendRedactionOutput(r.holdover, p)
	out, keepFrom := r.scan(r.holdover, false)
	if keepFrom > 0 {
		kept := copy(r.holdover, r.holdover[keepFrom:])
		memguard.WipeBytes(r.holdover[kept:])
		r.holdover = r.holdover[:kept]
	}
	defer memguard.WipeBytes(out)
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
	memguard.WipeBytes(r.holdover)
	r.holdover = r.holdover[:0]
	r.released = 0
	defer memguard.WipeBytes(out)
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
	r.secondMask = [256][4]uint64{}
	r.hasSingleByte = [256]bool{}
	for _, scratch := range [][]byte{r.holdover, r.out} {
		memguard.WipeBytes(scratch[:cap(scratch)])
	}
	r.holdover, r.out = nil, nil
	r.released = 0
	r.held = heldMatch{}
	r.forms = nil
	for i := range r.overlaps {
		clear(r.overlaps[i].repeats)
	}
	r.overlaps = nil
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
//
// It returns the output, valid until the next scan, and the offset in work from
// which the caller must keep the bytes for the next Write.
func (r *RedactingWriter) scan(work []byte, finalize bool) (out []byte, keepFrom int) {
	out = r.out[:0]
	emitUpTo := r.released // bytes [0, emitUpTo) are already emitted or covered by a token
	coveredBy := ""
	keepFrom = len(work)
	resume := len(r.held.forms) > 0
	forms := r.forms
	litStart := -1
	heldAt := len(work)
	if resume {
		heldAt = r.held.at
	}
	for i := 0; i < len(work); i++ {
		var best formMatch
		if i == heldAt {
			best = r.held.best
			forms, r.held.forms = r.held.forms, forms
			heldAt = len(work)
		} else {
			c0 := work[i]
			candidates := r.candidates[c0]
			if len(candidates) == 0 {
				start := i
				limit := len(work)
				if i < heldAt {
					limit = heldAt
				}
				for i+1 < limit && len(r.candidates[work[i+1]]) == 0 {
					i++
				}
				if i >= emitUpTo && litStart < 0 {
					litStart = max(start, emitUpTo)
				}
				continue
			}
			// Fast 2-byte L1 bitset reject: skips walking the entire candidate
			// slice when (c0, c1) cannot start any registered form.
			checkC1 := i+1 < len(work) && work[i+1] != '\n' && work[i+1] != '\r'
			var c1 byte
			if checkC1 {
				c1 = work[i+1]
				if !r.hasSingleByte[c0] && r.secondMask[c0][c1>>6]&(1<<(c1&63)) == 0 {
					if i >= emitUpTo && litStart < 0 {
						litStart = i
					}
					continue
				}
			}
			// Find the longest exact match at position i, and the longest form that
			// may still complete there.
			forms = forms[:0]
			has8 := i+8 <= len(work)
			var w8 uint64
			if has8 {
				w8 = binary.LittleEndian.Uint64(work[i:])
			}
			checkOverlap := r.overlapEnd > r.offset+i
			for j := range candidates {
				s := &candidates[j]
				// Most candidates diverge at the second byte; unwrapped forms
				// with len >= 8 reject in one 64-bit compare.
				if checkC1 && len(s.value) > 1 && c1 != s.value[1] {
					continue
				}
				// Read directly from s.value (wiped on Destroy) rather than
				// caching an integer prefix inside the slice element, which
				// append() would abandon unwiped on growth.
				if has8 && !s.wrapped && len(s.value) >= 8 && w8 != binary.LittleEndian.Uint64(s.value) {
					continue
				}
				forms = append(forms, pendingForm{secret: s})
				if checkOverlap && !r.resumeOverlap(&forms[len(forms)-1], work, i) {
					forms = forms[:len(forms)-1]
				}
			}
			if len(forms) == 0 {
				if i >= emitUpTo && litStart < 0 {
					litStart = i
				}
				continue
			}
		}
		if litStart >= 0 {
			out = appendRedactionOutput(out, work[litStart:i])
			litStart = -1
		}
		rest := work[i:]
		pending := forms[:0]
		pendingChars := 0
		pendingLine := true // every pending form allows releasing a line
		for _, f := range forms {
			alive := f.advance(rest)
			if f.matched >= overlapMinLen {
				r.recordOverlap(f, work, i)
			}
			switch {
			case !alive:
			case f.matched < len(f.secret.value):
				pending = append(pending, f)
				pendingChars = max(pendingChars, f.matched)
				if len(f.secret.value) <= fragmentMinLen {
					// Short encoded forms (e.g. 6-char RawStdEncoding of a 4-byte
					// secret) must not release a multi-character prefix across
					// a line break, or almost the entire secret leaks before the
					// closing chunk arrives. Keep releasing 1-byte EOL matches
					// so ordinary lines ending in a base64/hex char do not hang.
					if f.matched >= 2 {
						pendingLine = false
					} else {
						pendingLine = pendingLine && len(rest) > f.matched
					}
				} else if f.matched < fragmentMinLen {
					pendingLine = pendingLine && len(rest) > f.matched // crosses a line break
				} else {
					pendingLine = pendingLine && len(rest) > f.pos // stops at a line end
				}
			case f.pos > best.span:
				best = formMatch{name: f.secret.name, span: f.pos, chars: f.matched}
			}
		}
		if !finalize && pendingChars > 0 {
			keepFrom = min(keepFrom, i)
			if !pendingLine || pendingChars >= max(fragmentMinLen, best.chars+1) {
				r.forms = r.held.forms
				r.held = heldMatch{at: i - keepFrom, best: best, forms: pending}
				r.released = max(emitUpTo, i) - keepFrom
				r.consume(work, keepFrom)
				r.out = out
				return out, keepFrom
			}
		}
		// A match inside released bytes was already handled when they were sent.
		if end := i + best.span; best.span > 0 && (end > emitUpTo || (i >= r.released && best.name != coveredBy)) {
			out = appendRedactionOutput(out, []byte("[REDACTED:"))
			out = appendRedactionOutput(out, []byte(best.name))
			out = appendRedactionOutput(out, []byte{']'})
			if end > emitUpTo {
				emitUpTo = end
				coveredBy = best.name
			}
			continue
		}
		if i >= emitUpTo {
			out = appendRedactionOutput(out, work[i:i+1])
		}
	}
	if litStart >= 0 {
		out = appendRedactionOutput(out, work[litStart:])
	}
	r.forms = forms
	r.held.forms = r.held.forms[:0]
	r.released = len(work) - keepFrom
	r.consume(work, keepFrom)
	r.out = out
	return out, keepFrom
}

// appendRedactionOutput never abandons a backing array containing plaintext.
func appendRedactionOutput(buf, value []byte) []byte {
	if len(value) > cap(buf)-len(buf) {
		next := make([]byte, len(buf), max(2*cap(buf), len(buf)+len(value)))
		copy(next, buf)
		memguard.WipeBytes(buf[:cap(buf)])
		buf = next
	}
	return append(buf, value...)
}
