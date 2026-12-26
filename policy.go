package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// metaKeyPrefix namespaces a secret's companion policy item. A valid secret
// name can't contain '/', so a "meta/" key never collides with a real secret.
// Callers enumerating keys must account for it: the CLI shows these as status,
// but list_secrets MUST filter them (isMetaKey) so the AI never sees the scheme
// or a revoked tombstone.
const metaKeyPrefix = "meta/"

// secretMetaVersion stamps each SecretMeta; bump only on an incompatible
// JSON-shape change.
const secretMetaVersion = 2

func metaKey(name string) string { return metaKeyPrefix + name }

func isMetaKey(key string) bool { return strings.HasPrefix(key, metaKeyPrefix) }

func secretNameFromMetaKey(key string) (string, bool) {
	if !isMetaKey(key) {
		return "", false
	}
	return key[len(metaKeyPrefix):], true
}

// ErrSecretExpired and ErrSecretRevoked are distinct from ErrSecretNotFound so
// the read paths can report a precise audit taxonomy.
var (
	ErrSecretExpired       = errors.New("secret has expired")
	ErrSecretRevoked       = errors.New("secret has been revoked")
	ErrSecretUpdatePending = errors.New("secret update is incomplete; retry set or delete the secret")
)

// SecretMeta is a secret's policy, stored as a companion keyring item. Times are
// UTC; a zero time means unset. It rides the encrypted keyring (not a sidecar)
// so it is co-located with, and as tamper-resistant as, the secret it governs.
type SecretMeta struct {
	V         int       `json:"v"`
	Pending   bool      `json:"pending,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
}

// IsRevoked reports a revocation tombstone. Nil-safe (no metadata = no policy).
func (m *SecretMeta) IsRevoked() bool { return m != nil && !m.RevokedAt.IsZero() }

// HasExpiry reports whether a TTL is set. Nil-safe.
func (m *SecretMeta) HasExpiry() bool { return m != nil && !m.ExpiresAt.IsZero() }

// IsExpiredAt reports whether the TTL has lapsed; the boundary is inclusive
// (now == ExpiresAt is expired). Nil-safe.
func (m *SecretMeta) IsExpiredAt(now time.Time) bool {
	return m.HasExpiry() && !now.Before(m.ExpiresAt)
}

// loadMeta returns (nil, nil) when a secret has no companion item (legacy and
// policy-free secrets alike), so callers treat nil as "no policy" (the nil-safe
// methods above make that ergonomic).
func loadMeta(ctx context.Context, backend Backend, name string) (*SecretMeta, error) {
	buf, err := backend.Get(ctx, metaKey(name))
	if errors.Is(err, ErrSecretNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer buf.Destroy()
	var m SecretMeta
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		return nil, fmt.Errorf("parse secret metadata for %q: %w", name, err)
	}
	if m.V != 1 && m.V != secretMetaVersion {
		return nil, fmt.Errorf("unsupported secret metadata version %d", m.V)
	}
	return &m, nil
}

// storeMeta writes m to the companion item. The JSON is not secret, but it
// reuses the locked-Buffer storage path to avoid a second write path.
func storeMeta(ctx context.Context, backend Backend, name string, m *SecretMeta) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal secret metadata: %w", err)
	}
	buf, err := NewBufferFromBytes(raw) // copies into locked buffer, wipes raw
	if err != nil {
		return fmt.Errorf("buffer secret metadata: %w", err)
	}
	defer buf.Destroy()
	return backend.Set(ctx, metaKey(name), buf)
}

// deleteMeta is idempotent (a missing item is not an error) so the set and
// delete paths can call it unconditionally to clear any prior policy or
// tombstone.
func deleteMeta(ctx context.Context, backend Backend, name string) error {
	err := backend.Delete(ctx, metaKey(name))
	if errors.Is(err, ErrSecretNotFound) {
		return nil
	}
	return err
}

// resolveSecret is the single read path for plaintext secret values, so TTL and
// revocation are enforced everywhere a value could escape.
// Normal reads are read-only: expiry only refuses; wiping is left to
// revoke/prune. Revoked is checked before expired so a deliberately-killed
// secret reports the precise ErrSecretRevoked.
func resolveSecret(ctx context.Context, backend Backend, name string, now time.Time) (*Buffer, error) {
	started := time.Now()
	// Defense in depth: a valid name can't contain '/', so it can't reach the
	// meta/ namespace. Re-checking here stops a future caller that skips the
	// guard from turning this into a namespace-confusion primitive.
	if !validSecretName(name) {
		return nil, ErrSecretNotFound
	}
	unlock, err := lockPolicy(ctx, false)
	if err != nil {
		return nil, err
	}
	defer unlock()
	buf, _, err := resolveSecretLocked(ctx, backend, name, now, started)
	return buf, err
}

func resolveSecretLocked(ctx context.Context, backend Backend, name string, now, started time.Time) (*Buffer, *SecretMeta, error) {
	meta, err := loadMeta(ctx, backend, name)
	if err != nil {
		return nil, nil, err
	}
	if meta != nil && meta.Pending {
		return nil, meta, ErrSecretUpdatePending
	}
	if meta.IsRevoked() {
		return nil, meta, ErrSecretRevoked
	}
	if meta.IsExpiredAt(now.Add(time.Since(started))) {
		return nil, meta, ErrSecretExpired
	}
	buf, err := backend.Get(ctx, name)
	if err != nil {
		return nil, meta, err
	}
	if err := ctx.Err(); err != nil {
		buf.Destroy()
		return nil, meta, err
	}
	if meta.IsExpiredAt(now.Add(time.Since(started))) {
		buf.Destroy()
		return nil, meta, ErrSecretExpired
	}
	return buf, meta, nil
}

var (
	policyHomeMu     sync.Mutex
	policyHomeVal    string
	policyHomeCached bool
)

func lookupPolicyHomeDirUncached() (string, error) {
	account, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return "", fmt.Errorf("resolve policy lock account: %w", err)
	}
	if !filepath.IsAbs(account.HomeDir) {
		return "", errors.New("OS account has no absolute home directory")
	}
	return account.HomeDir, nil
}

// policyHomeDir comes from the OS account database, never HOME/XDG_STATE_HOME.
// Those environment variables can differ between clients of the same keyring and
// must not create independent policy locks. Successful lookups are cached so
// transient OS account database failures can recover on retry. Indirection is
// only for test fixtures.
var policyHomeDir = func() (string, error) {
	policyHomeMu.Lock()
	defer policyHomeMu.Unlock()
	if policyHomeCached {
		return policyHomeVal, nil
	}
	home, err := lookupPolicyHomeDirUncached()
	if err != nil {
		return "", err
	}
	policyHomeVal = home
	policyHomeCached = true
	return home, nil
}

func policyLockDir() (string, error) {
	home, err := policyHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "opq-policy"), nil
}

// lockPolicy serializes policy/value transactions across processes and goroutines.
// Every acquisition uses a fresh fd so shared readers compete with writers even
// inside one process. Sandbox profiles mask policyLockDir() independently of the
// audit directory, which remains configurable through XDG_STATE_HOME.
func lockPolicy(ctx context.Context, exclusive bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := policyLockDir()
	if err != nil {
		return nil, err
	}
	if err := prepareAuditDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "policy.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("open policy lock: %w", err)
	}
	fail := func(err error) (func(), error) { f.Close(); return nil, err }
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !st.Mode().IsRegular() {
		return fail(errors.New("policy lock is not a regular file"))
	}
	if err := f.Chmod(0600); err != nil {
		return fail(err)
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	for {
		err := syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
		if err == nil {
			return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			return fail(fmt.Errorf("flock policy lock: %w", err))
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fail(ctx.Err())
		case <-timer.C:
		}
	}
}

func storeSecretLocked(ctx context.Context, backend Backend, name string, value *Buffer, meta *SecretMeta) error {
	if err := storeMeta(ctx, backend, name, &SecretMeta{V: secretMetaVersion, Pending: true}); err != nil {
		return fmt.Errorf("prepare secret update: %w", err)
	}
	if err := backend.Set(ctx, name, value); err != nil {
		return fmt.Errorf("store secret (update remains blocked): %w", err)
	}
	return finishStoreMeta(ctx, backend, name, meta)
}

func finishStoreMeta(ctx context.Context, backend Backend, name string, meta *SecretMeta) error {
	var err error
	if meta == nil {
		err = deleteMeta(ctx, backend, name)
	} else {
		err = storeMeta(ctx, backend, name, meta)
	}
	if err != nil {
		return fmt.Errorf("finish secret update (reads remain blocked; retry set or delete): %w", err)
	}
	return nil
}

// storeSecret marks the item unavailable before replacing its value. A process
// crash or backend failure between writes leaves the encrypted pending marker,
// so no reader can mistake an incomplete update for a policy-free credential.
func storeSecret(ctx context.Context, backend Backend, name string, value *Buffer, meta *SecretMeta) error {
	unlock, err := lockPolicy(ctx, true)
	if err != nil {
		return err
	}
	defer unlock()
	return storeSecretLocked(ctx, backend, name, value, meta)
}

// setPreconditionError distinguishes caller/policy precondition refusals
// (--no-clobber, --keep-ttl) from backend storage failures while preserving
// the original error message unchanged.
type setPreconditionError struct{ err error }

func (e setPreconditionError) Error() string { return e.err.Error() }
func (e setPreconditionError) Unwrap() error { return e.err }

// storeSecretChecked re-evaluates --no-clobber and --keep-ttl preconditions
// under the same exclusive policy lock as the write, closing the TOCTOU window
// between inspectExistingSecret and storeSecret. nowFn is sampled post-lock
// (and post-inspect) so production gets fresh wall-clock time while tests with
// deterministic clocks stay exact on inclusive expiry boundaries.
func storeSecretChecked(
	ctx context.Context,
	backend Backend,
	name string,
	value *Buffer,
	ttl time.Duration,
	nowFn func() time.Time,
	noClobber bool,
	keepTTL bool,
) (time.Time, error) {
	unlock, err := lockPolicy(ctx, true)
	if err != nil {
		return time.Time{}, err
	}
	defer unlock()

	var effNow time.Time
	var expiresAt time.Time
	var meta *SecretMeta
	if noClobber || keepTTL {
		existing, err := inspectExistingSecretLocked(ctx, backend, name)
		if err != nil {
			return time.Time{}, err
		}
		effNow = nowFn().UTC()
		keptExpiresAt, err := checkSetPreconditions(name, existing, effNow, noClobber, keepTTL)
		if err != nil {
			return time.Time{}, setPreconditionError{err: err}
		}
		if keepTTL {
			expiresAt = keptExpiresAt
			meta = &SecretMeta{V: secretMetaVersion, CreatedAt: effNow, ExpiresAt: expiresAt}
		}
	} else {
		effNow = nowFn().UTC()
	}
	if meta == nil && ttl > 0 {
		expiresAt = effNow.Add(ttl)
		meta = &SecretMeta{V: secretMetaVersion, CreatedAt: effNow, ExpiresAt: expiresAt}
	}
	if err := storeSecretLocked(ctx, backend, name, value, meta); err != nil {
		return time.Time{}, err
	}
	return expiresAt, nil
}

func deleteSecretLocked(ctx context.Context, backend Backend, name string) error {
	// Delete can recover an unreadable or interrupted metadata record too.
	meta, err := backend.Get(ctx, metaKey(name))
	metaExisted := err == nil
	if meta != nil {
		meta.Destroy()
	}
	if err != nil && !errors.Is(err, ErrSecretNotFound) {
		return err
	}

	valErr := backend.Delete(ctx, name)
	if valErr != nil && !errors.Is(valErr, ErrSecretNotFound) {
		return valErr
	}
	existed := valErr == nil || metaExisted
	if metaExisted {
		if err := deleteMeta(ctx, backend, name); err != nil {
			return err
		}
	}

	if !existed {
		return ErrSecretNotFound
	}
	return nil
}

func deleteSecret(ctx context.Context, backend Backend, name string) error {
	unlock, err := lockPolicy(ctx, true)
	if err != nil {
		return err
	}
	defer unlock()
	return deleteSecretLocked(ctx, backend, name)
}

func revokeSecret(ctx context.Context, backend Backend, name string, now time.Time) error {
	unlock, err := lockPolicy(ctx, true)
	if err != nil {
		return err
	}
	defer unlock()
	// Revocation must still wipe a live value when its policy is unreadable.
	// Metadata only supplies optional timestamps; it must not gate emergency deletion.
	existing, metaErr := loadMeta(ctx, backend, name)
	err = backend.Delete(ctx, name)
	found := err == nil
	if err != nil && !errors.Is(err, ErrSecretNotFound) {
		return err
	}

	if !found && existing == nil {
		if metaErr != nil {
			return fmt.Errorf("value absent; revocation metadata unreadable: %w", metaErr)
		}
		return ErrSecretNotFound
	}
	tomb := &SecretMeta{V: secretMetaVersion, RevokedAt: now}
	if existing != nil {
		tomb.CreatedAt = existing.CreatedAt
		tomb.ExpiresAt = existing.ExpiresAt
	}
	if err := storeMeta(ctx, backend, name, tomb); err != nil {
		return fmt.Errorf("value wiped but revocation record failed: %w", err)
	}
	return nil
}

// pruneSecret checks and deletes under the same lock, so a concurrently re-set
// name cannot be deleted using the previous generation's expiry.
func pruneSecret(ctx context.Context, backend Backend, name string, now time.Time, dryRun bool) (*SecretMeta, bool, error) {
	m, reason, err := pruneSecretWithMode(ctx, backend, name, now, dryRun, false)
	return m, reason == "expired", err
}

// pruneSecretWithMode checks and deletes an expired secret (and, when
// includeRevoked is true, a revoked tombstone) under a single policy lock.
func pruneSecretWithMode(ctx context.Context, backend Backend, name string, now time.Time, dryRun, includeRevoked bool) (*SecretMeta, string, error) {
	unlock, err := lockPolicy(ctx, !dryRun)
	if err != nil {
		return nil, "", err
	}
	defer unlock()
	m, err := loadMeta(ctx, backend, name)
	if err != nil {
		return nil, "", err
	}
	if m != nil && m.Pending {
		return nil, "", ErrSecretUpdatePending
	}
	reason := ""
	switch {
	case m.IsRevoked():
		if !includeRevoked {
			return m, "", nil
		}
		reason = "revoked"
	case m.IsExpiredAt(now):
		reason = "expired"
	default:
		return m, "", nil
	}
	if !dryRun {
		if err := deleteSecretLocked(ctx, backend, name); err != nil {
			return nil, "", err
		}
	}
	return m, reason, nil
}

// collectLogicalAndMetaKeys deduplicates and sorts logical secret names from a
// raw backend keyspace containing both value keys ("foo") and companion policy
// keys ("meta/foo"), and returns a set of names that actually have a meta/ key
// so callers can skip unnecessary loadMeta GETs.
func collectLogicalAndMetaKeys(keys []string) ([]string, map[string]bool) {
	seen := make(map[string]bool, len(keys))
	hasMeta := make(map[string]bool)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		name := k
		if base, ok := secretNameFromMetaKey(k); ok {
			name = base
			hasMeta[base] = true
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, hasMeta
}

// filterVisibleSecretNames drops companion meta/ keys from a raw listing. The
// MCP list_secrets tool MUST use it so the AI never sees the scheme or a revoked
// secret's surviving tombstone.
func filterVisibleSecretNames(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if isMetaKey(k) {
			continue
		}
		out = append(out, k)
	}
	return out
}

// collectLogicalSecretNames deduplicates and sorts logical secret names from a
// raw backend keyspace containing both value keys ("foo") and companion policy
// keys ("meta/foo", including revoked tombstones whose value key was wiped).
func collectLogicalSecretNames(keys []string) []string {
	names, _ := collectLogicalAndMetaKeys(keys)
	return names
}

// sanitizePolicyErr maps a resolveSecret error to a stable audit token,
// extending sanitizeBackendErr with the policy outcomes. Tokens are bare (no
// '=') so they pass the AI-visible message allowlist like the other taxonomy.
func sanitizePolicyErr(err error) string {
	switch {
	case errors.Is(err, ErrSecretRevoked):
		return "secret_revoked"
	case errors.Is(err, ErrSecretExpired):
		return "secret_expired"
	default:
		return sanitizeBackendErr(err)
	}
}

// parseTTL accepts Go durations plus "d"/"w" units, which time.ParseDuration
// lacks; fractional values are allowed ("0.5d"). Must be strictly positive.
func parseTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty ttl")
	}
	if n := len(s); n >= 2 {
		switch s[n-1] {
		case 'd', 'w':
			num, err := strconv.ParseFloat(s[:n-1], 64)
			if err != nil {
				return 0, fmt.Errorf("invalid ttl %q (use forms like 24h, 90m, 7d, 2w)", s)
			}
			base := 24 * time.Hour
			if s[n-1] == 'w' {
				base = 7 * 24 * time.Hour
			}
			// Bound-check in float64 before the int64 conversion: time.Duration
			// of an out-of-range float wraps, which could pass a <=0 check and
			// make now.Add overflow into the past. Also rejects ParseFloat's
			// nan/inf.
			ns := num * float64(base)
			if math.IsNaN(ns) || math.IsInf(ns, 0) || ns <= 0 {
				return 0, fmt.Errorf("ttl must be positive: %q", s)
			}
			if ns >= float64(math.MaxInt64) {
				return 0, fmt.Errorf("ttl %q is too large (max ~292 years)", s)
			}
			d := time.Duration(ns)
			if d <= 0 {
				return 0, fmt.Errorf("ttl must be positive: %q", s)
			}
			return d, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid ttl %q (use forms like 24h, 90m, 7d, 2w)", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("ttl must be positive: %q", s)
	}
	return d, nil
}
