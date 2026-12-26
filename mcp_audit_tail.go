// Package main: the audit_tail MCP tool.
//
// Returns recent operator audit entries to the AI, filtered through
// filterAuditLineForAI. The read is itself audited (with a per-call random
// nonce) BEFORE it runs, so an AI scraping operator activity is visible in the
// log; the just-written self-entry is then stripped from the AI's window by
// nonce match (position-independent; see filterAuditLineForAISkipNonce).
package main

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type auditTailInput struct {
	N int `json:"n,omitempty" jsonschema:"Number of trailing MCP audit entries to return (default 20, range 1-200)."`
}

func auditTailInputSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"n": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     mcpMaxAuditTailN,
				"description": "Number of trailing MCP audit entries to return (default 20, range 1-200).",
			},
		},
	}
}

type auditTailOutput struct {
	Entries []string `json:"entries"`
}

// clampAuditTailN caps the requested tail size so audit_tail can't become a
// wholesale-history enumeration channel.
func clampAuditTailN(requested int) int {
	if requested <= 0 {
		return 20
	}
	if requested > mcpMaxAuditTailN {
		return mcpMaxAuditTailN
	}
	return requested
}

func handleAuditTail(ctx context.Context, _ *mcp.CallToolRequest, input auditTailInput) (*mcp.CallToolResult, auditTailOutput, error) {
	ctx, cancel := context.WithTimeout(ctx, mcpDefaultTimeout)
	defer cancel()
	// Over-fetch from the log so that after the MCP-caller filter is applied
	// we still return up to n entries. In the worst case all entries are CLI
	// entries and we return an empty list; that is correct behaviour.
	n := clampAuditTailN(input.N)
	// Record every audit_tail call BEFORE the read, so an AI scraping operator
	// activity is itself visible even if the read then fails. A per-call random
	// nonce tags our self-entry so the strip below finds it regardless of
	// position (a PID match broke under concurrent writers / PID reuse). If
	// crypto/rand fails the nonce is empty and the strip no-ops; the AI sees
	// one bookkeeping row, not a security violation; better than crashing.
	nonce := generateAuditNonce()
	_ = AppendAuditContext(ctx, AuditEvent{
		Action:  ActionAuditTail,
		Caller:  callerTag(),
		Message: fmt.Sprintf("n=%d", n),
		Nonce:   nonce,
	})
	lines, err := tailAuditContext(ctx, mcpMaxAuditTailN)
	if err != nil {
		return aiErr("internal_error"), auditTailOutput{}, nil
	}

	// Apply MCP-specific filters (M3 caller filter, C1 raw_exit strip).
	// The self-log entry we just appended (J-5) is included in `lines` and
	// passes the filter, so strip it so the AI's requested-n window isn't
	// occupied by its own bookkeeping. The self-log entry's existence
	// remains visible to the operator via `opq audit` and to subsequent
	// AI calls (we strip OUR row only, identified by nonce; older
	// audit_tail entries from prior calls survive as the deterrent the
	// design promises).
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if out, ok := filterAuditLineForAISkipNonce(line, nonce); ok {
			filtered = append(filtered, out)
		}
	}
	// Return at most the requested n entries (last n after filter).
	if len(filtered) > n {
		filtered = filtered[len(filtered)-n:]
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: strings.Join(filtered, "\n")}},
	}, auditTailOutput{Entries: filtered}, nil
}

// generateAuditNonce returns 32 hex chars (16 random bytes / 128 bits)
// suitable for tagging a single audit entry so the writer can identify
// it among later log lines. Returns the empty string on the (vanishingly
// rare) event that crypto/rand fails; callers must treat the empty
// nonce as "no strip possible" rather than crashing. 128 bits is
// overkill for the tiny collision domain (a few hundred entries in a
// tail window) but cheap and removes any need to think about birthday
// bounds.
func generateAuditNonce() string {
	var buf [16]byte
	if _, err := cryptorand.Read(buf[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(buf[:])
}
