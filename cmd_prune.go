package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"time"
)

type PruneCmd struct {
	DryRun         bool `name:"dry-run" help:"Show what would be pruned without deleting anything."`
	IncludeRevoked bool `name:"include-revoked" help:"Also delete revoked tombstones (normally retained as forensic records)."`
}

// Run sweeps expired secrets, wiping each lapsed value and its policy metadata.
// It is the destructive counterpart to lazy TTL enforcement: `resolveSecret`
// only refuses to RETURN an expired secret (the read path stays read-only), so
// the plaintext lingers in the keyring until `prune` (or `delete`) removes it.
//
// By default, prune targets EXPIRED secrets only and leaves REVOKED tombstones
// intact as a forensic record. Pass --include-revoked to explicitly remove
// revoked tombstones as well.
func (c *PruneCmd) Run() error {
	ctx := context.Background()
	backend, err := OpenDefaultBackend()
	if err != nil {
		return err
	}
	return c.runWith(ctx, backend, os.Stdout, os.Stderr, time.Now().UTC())
}

func (c *PruneCmd) runWith(ctx context.Context, backend Backend, stdout, stderr io.Writer, now time.Time) error {
	keys, err := backend.List(ctx)
	if err != nil {
		return err
	}

	var names []string
	var hasMeta map[string]bool
	if c.IncludeRevoked {
		names, hasMeta = collectLogicalAndMetaKeys(keys)
	} else {
		hasMeta = make(map[string]bool)
		var valueKeys []string
		for _, k := range keys {
			if base, ok := secretNameFromMetaKey(k); ok {
				hasMeta[base] = true
			} else {
				valueKeys = append(valueKeys, k)
			}
		}
		slices.Sort(valueKeys)
		names = slices.Compact(valueKeys)
	}

	pruned := 0
	failed := 0
	for _, n := range names {
		if !hasMeta[n] {
			continue
		}
		m, reason, perr := pruneSecretWithMode(ctx, backend, n, now, c.DryRun, c.IncludeRevoked)
		if perr != nil {
			fmt.Fprintf(stderr, "prune %s: %v\n", n, perr)
			failed++
			continue
		}
		if reason == "" {
			continue
		}
		if c.DryRun {
			if reason == "revoked" {
				fmt.Fprintf(stdout, "would prune %s (revoked %s)\n", n, m.RevokedAt.Format(time.RFC3339))
			} else {
				fmt.Fprintf(stdout, "would prune %s (expired %s)\n", n, m.ExpiresAt.Format(time.RFC3339))
			}
			pruned++
			continue
		}

		_ = AppendAudit(AuditEvent{Action: ActionPrune, SecretName: n, Caller: callerTag()})
		fmt.Fprintf(stdout, "pruned %s\n", n)
		pruned++
	}

	verb := "pruned"
	if c.DryRun {
		verb = "would be pruned"
	}
	fmt.Fprintf(stderr, "%d secret(s) %s\n", pruned, verb)
	if failed > 0 {
		return fmt.Errorf("failed to prune %d secret(s)", failed)
	}
	return nil
}
