package main

import (
	"fmt"
	"os/exec"
)

// resolveExecutable resolves cmd on PATH before secret-backed env strings are
// built, returning its path so WrapCommand avoids a second PATH scan.
func resolveExecutable(cmd string) (string, error) {
	if cmd == "" {
		return "", fmt.Errorf("empty command")
	}
	path, err := exec.LookPath(cmd)
	if err != nil {
		return "", fmt.Errorf("resolve command %q: %w", cmd, err)
	}
	return path, nil
}

// preflightExecutable resolves cmd before secret-backed env strings are built.
func preflightExecutable(cmd string) error {
	_, err := resolveExecutable(cmd)
	return err
}

// clearEnvStrings drops slice-held references to environment strings.
func clearEnvStrings(env []string) {
	for i := range env {
		env[i] = ""
	}
}
