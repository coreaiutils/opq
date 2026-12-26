# The Redactor

> Implementation internals. New to opq? Start with the
> [Threat Model](./threat-model.md) for the concepts.

When a subprocess receives a secret and prints it, `opq` scans the output and replaces
the value with `[REDACTED:VAR]` before returning it. This catches a subprocess that
echoes a secret by accident. It does not stop a subprocess that deliberately encodes
the value in a form `opq` does not recognize (see
[Threat Model](./threat-model.md#out-of-scope-v1)).

The code is `RedactingWriter` in `redact.go`, an `io.Writer` that wraps the downstream
sink.

## Split writes

A subprocess can print a secret one byte at a time, or split it across two `Write`
calls. `RedactingWriter` holds back any output tail that could be the start of a
registered form, so a value that straddles a write boundary is still matched. The tail
is held even when a shorter form already matches there, because the longer one may
complete in the next write. `RedactingWriter` remembers how far each candidate matched
and resumes from there, so the number of writes used to print a large secret does not
multiply the cost. A value that repeats itself, such as thousands of identical
characters, matches again from many positions of its own output. There the redactor uses
the repetitions inside the value (the Z algorithm) instead of comparing the same output
again, so the time stays proportional to the output. This needs a table of 4 bytes per
byte of each form, built only when such a match occurs.

Encoded forms also continue across line breaks (see [Encoded forms](#encoded-forms)), so
the last characters of almost any line could be the start of one. Holding them would
stall a peer that waits for the complete line. When a possible form crosses a line break
with fewer than 8 characters matched, those bytes are released at once and the redactor
remembers them, so the rest of the form is still redacted if it arrives in the next write.
The exception is short encoded forms whose full length is at most 8 characters
(`fragmentMinLen`, such as the 6-character unpadded base64 of a 4-byte secret): once at
least 2 characters match, those bytes are held across line breaks so nearly the entire
secret cannot leak before the closing chunk arrives (1-byte end-of-line matches still
release).

## Overlapping secrets

If two stored secrets overlap (`ABC` and `BCD` are both registered and the subprocess
prints `ABCD`), both are redacted, producing `[REDACTED:S1][REDACTED:S2]`. `scan()` indexes
candidate forms by their first byte, filters `(c0, c1)` misses through an L1-resident
2-byte bitset (`secondMask`, plus `hasSingleByte` for 1-byte forms), and rejects
unwrapped forms with `len >= 8` via a direct 8-byte `binary.LittleEndian.Uint64(s.value)`
compare. Overlap records live in a lazily allocated `[]overlap` slice indexed by form ID.
It uses two cursors: `i` advances one byte per iteration so every position is tested as a
possible secret start, and `emitUpTo` tracks how far the current match extends, so
bytes inside a match that do not begin a new secret are suppressed rather than emitted.
A form fully inside a match of the same secret adds no second token.

## Encoded forms

A subprocess that pipes the secret through `base64` or `xxd` would slip past a
byte-exact matcher. `NewRedactingWriter` registers several encodings of each secret,
all mapped to the same `[REDACTED:NAME]` token:

| Form | Variants |
| --- | --- |
| Raw bytes | the value itself |
| Base64 | standard and URL-safe, padded and unpadded |
| Base64 inside a larger message | the characters determined by the value alone, at each of the 3 byte offsets (HTTP Basic `user:secret`, `echo "$K" \| base64`) |
| Hex | lower- and upper-case |
| Lines of a multiline value | each line, without surrounding whitespace (indented, escaped, or truncated PEM output) |

Stdout and stderr share one prepared, immutable set of forms through
`NewRedactingWriterPair`; the last writer to call `Destroy` wipes the shared bytes.
Each writer owns its streaming state independently. Identical forms register once: a short secret whose standard and URL base64 match does
not register twice. Secrets shorter than 4 bytes (`encodingMinRawLen`) skip the encoded
forms, because their short encoded outputs match innocuous log text too often; the raw
form still registers.

Tools wrap long encoded output: GNU `base64` at 76 columns, `openssl base64` at 64,
`xxd -p` at 60. Base64 and hex forms therefore match with a single line break (LF or
CRLF) between any two characters, and the token replaces the breaks as well. Indented
or otherwise decorated lines of encoded output are not matched.

Embedded base64 and single lines cover only part of a value, so they need at least 8 characters
(`fragmentMinLen`) to avoid matching ordinary words. Shorter lines of a multiline value
are redacted only as part of the whole value. When base64 surrounds the value with other
bytes, the character at each edge mixes both and stays visible, exposing at most 4 bits
per edge.

URL percent-encoding and JSON-string escaping are not registered, since both are no-ops
for typical alphanumeric API keys. Ciphers (rot13, XOR, base32) and entropy heuristics
are not registered either: the first would grow the registered set without a clear
limit, and the second produces false positives on hashes, UUIDs, and tokens.

## Short-circuit on truncation

If the downstream sink reports that it has truncated (it implements
`truncatedReporter { Truncated() bool }`, currently only the MCP `cappedWriter`),
`RedactingWriter` switches to pass-through. Without this, an AI running a high-volume
producer like `yes` would spend the whole MCP timeout in `scan()` over bytes the 256
KiB cap discards anyway.

The check is a one-shot type assertion in `NewRedactingWriter`. An interposer placed
between the redactor and the capped writer has to proxy `Truncated()` or the
short-circuit stops working; a structural test guards this.

## Memory lifetime

The source `Buffer` uses locked memory. The redactor's matching forms and streaming
scratch are mutable byte slices on the ordinary Go heap, so they are **not** covered
by `memguard`'s page locking. Encodings are built directly into byte slices, duplicate
forms are wiped immediately, and consumed input and output scratch are wiped after
each write or flush. Unwrapped 8-byte prefix checks read directly from `s.value` rather
than copying prefix integers into candidate structs, so slice growth via `append` cannot
abandon unwiped prefix bytes on the heap. Replacing scratch storage wipes its old backing
array; `Destroy` wipes the remaining partial prefix, scratch, patterns, lookup masks
(`secondMask`, `hasSingleByte`), and `overlaps` repetition tables.

This reduces plaintext lifetime but does not guarantee that every copy is locked or
wiped. In particular, Go's `os/exec` API requires environment strings, and clearing
references to those strings cannot overwrite their immutable backing storage. The
consuming child also owns its environment and memory. Avoid crash dumps and treat a
compromised parent or child process as outside the redactor's protection.

## Performance

`BenchmarkRedactingWriter` measures ordinary output and adversarial shared prefixes
with 1, 8, and 32 secrets; `BenchmarkRedactingWriterSplitWrites` uses 31-byte writes;
`BenchmarkRedactingWriterLargeSecret` prints values of up to 64 KiB in 64-byte writes,
where throughput must not fall as the value grows.
Candidate indexing avoids checking every form at every byte;
scratch reuse avoids per-write allocation in steady state. Preserve overlap and
streaming guarantees when changing either optimization.

## Tests

`redact_test.go` covers byte-by-byte writes, split writes, overlapping and
self-overlapping secrets, each encoded form, shared-pattern destruction, and scratch
wiping. `property_test.go` covers short-form wrapped newline holds, 1-byte EOL release,
raw/wrapped chunk-size invariants, `NewRedactingWriterPair` refcounted wipes, and
`secondMask`/`hasSingleByte` zeroing. `FuzzRedactEncodedChunkBoundaries` exercises
arbitrary chunk boundaries across registered forms. Changes to `scan()` or form expansion
need to keep those passing.
