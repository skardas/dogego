// SPDX-License-Identifier: MIT
package p2mrkeys

import (
	"crypto/sha256"
	"dogego/pqcrypto/shrincs"
	"fmt"
	"os"
	"path/filepath"
)

// Each device must share the same durable, atomic-create namespace.
// Keep it outside the wallet backup and rollback domain.
func guardPath(sk *shrincs.PrivateKey) (string, error) {
	dir := os.Getenv("DOGEGO_SHRINCS_GUARD_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "dogego", "shrincs-reservations")
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("SHRINCS guard path must be absolute")
	}
	pk := sk.Public()
	return filepath.Join(dir, fmt.Sprintf("%x", sha256.Sum256(pk[:]))), nil
}

// Enrol fresh keys only. Never auto-enrol on restore.
func enrol(sk *shrincs.PrivateKey) error {
	path, err := guardPath(sk)
	if err != nil {
		return err
	}
	base := filepath.Dir(path)
	if err = os.MkdirAll(base, 0700); err != nil {
		return err
	}
	if err = os.Mkdir(path, 0700); err != nil {
		return err
	}
	return syncDir(base)
}
func closePosition(sk *shrincs.PrivateKey, pos uint64) error {
	path, err := guardPath(sk)
	if err != nil {
		return err
	}
	// Never recreate missing enrolment or remove old reservations.
	if err = os.Mkdir(filepath.Join(path, fmt.Sprintf("%d", pos)), 0700); err != nil {
		return fmt.Errorf("SHRINCS position %d unavailable, use stateless recovery: %w", pos, err)
	}
	return syncDir(path)
}
