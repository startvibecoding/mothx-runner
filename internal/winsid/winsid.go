// Package winsid derives deterministic Windows SIDs for writable roots.
//
// The Windows backend grants write access with an ACE for a SID derived from
// the canonical path instead of a random SID plus a state file. A stable SID
// makes the grant idempotent: the first command propagates the ACE, later
// commands see it and skip the walk. It also makes the module buildable and
// unit-testable on every platform; the Win32 SID string is only consumed on
// Windows.
package winsid

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// Kind separates the SID spaces of workspace-ish roots from task scratch and
// cache directories, so that a scratch path and a workspace path that happen
// to share a spelling do not collapse into one SID.
type Kind uint32

const (
	// KindWrite is a writable workspace root or an explicit extra writable path.
	KindWrite Kind = 1
	// KindScratch is the task scratch directory and the task cache directories.
	KindScratch Kind = 2
)

// Derive returns the SID for path, formatted as S-1-4-<kind>-<hash>.
//
// The path is cleaned and case-folded first. The 32-bit hash is enough for the
// task-sized number of roots; collisions inside one task are implausible and
// would only widen the write scope, so a collision is not a security failure
// in the direction that matters.
func Derive(path string, kind Kind) (string, error) {
	canonical, err := canonicalize(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	value := binary.BigEndian.Uint32(sum[:4])
	if value == 0 {
		// S-1-4-<kind>-0 is a legal SID, but a zero hash is too easy to
		// produce by accident and makes diagnostics confusing.
		value = 1
	}
	return fmt.Sprintf("S-1-4-%d-%d", uint32(kind), value), nil
}

func canonicalize(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty path")
	}
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("path %q is not absolute", path)
	}
	// Windows paths are case-insensitive. Case-folding is applied on every
	// platform so the derivation is testable off Windows.
	cleaned = strings.ToLower(cleaned)
	// Normalise the separators so a path spelled with forward slashes and the
	// same path spelled with backslashes share a SID.
	cleaned = filepath.ToSlash(cleaned)
	return cleaned, nil
}

// Validate checks that a SID looks like one this package produces. It does not
// consult the OS; the Windows launcher parses it with the real API.
func Validate(sid string) error {
	parts := strings.Split(sid, "-")
	if len(parts) != 5 || parts[0] != "S" || parts[1] != "1" || parts[2] != "4" {
		return fmt.Errorf("SID %q must have the form S-1-4-<kind>-<hash>", sid)
	}
	kind, err := strconv.ParseUint(parts[3], 10, 32)
	if err != nil || (Kind(kind) != KindWrite && Kind(kind) != KindScratch) {
		return fmt.Errorf("SID %q has an unknown kind %q", sid, parts[3])
	}
	hash, err := strconv.ParseUint(parts[4], 10, 32)
	if err != nil || hash == 0 {
		return fmt.Errorf("SID %q has an invalid hash %q", sid, parts[4])
	}
	return nil
}
