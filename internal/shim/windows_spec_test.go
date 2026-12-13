package shim

import (
	"path/filepath"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/winsid"
)

func validWindowsSpec(t *testing.T) Spec {
	t.Helper()
	dir := t.TempDir()
	sid, err := winsid.Derive(dir, winsid.KindWrite)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	return Spec{Windows: &WindowsSpec{
		WriteRoots: []WindowsWriteRoot{{Path: dir, SID: sid}},
		ReadOnly:   []string{filepath.Join(dir, "protected")},
		Mask:       []string{filepath.Join(dir, "socket")},
		DenyExec:   []string{filepath.Join(dir, "runtime")},
		Integrity:  "medium",
	}}
}

func TestWindowsSpecRoundTrip(t *testing.T) {
	spec := validWindowsSpec(t)
	encoded, err := spec.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if decoded.Windows == nil || len(decoded.Windows.WriteRoots) != 1 {
		t.Fatalf("round trip lost the windows section: %+v", decoded)
	}
	if decoded.Empty() {
		t.Fatal("a windows spec must not report Empty")
	}
}

func TestWindowsSpecValidation(t *testing.T) {
	spec := validWindowsSpec(t)
	if err := spec.Validate(); err != nil {
		t.Fatalf("valid spec: %v", err)
	}

	badSID := validWindowsSpec(t)
	badSID.Windows.WriteRoots[0].SID = "S-1-5-21-1"
	if err := badSID.Validate(); err == nil {
		t.Fatal("an invalid SID must be rejected")
	}

	badIntegrity := validWindowsSpec(t)
	badIntegrity.Windows.Integrity = "high"
	if err := badIntegrity.Validate(); err == nil {
		t.Fatal("an unknown integrity level must be rejected")
	}

	badPath := validWindowsSpec(t)
	badPath.Windows.ReadOnly = []string{"relative"}
	if err := badPath.Validate(); err == nil {
		t.Fatal("a relative deny path must be rejected")
	}

	both := validWindowsSpec(t)
	both.Landlock = &LandlockSpec{WriteRoots: []string{filepath.Join(t.TempDir(), "landlock")}}
	if err := both.Validate(); err == nil {
		t.Fatal("landlock and windows are mutually exclusive")
	}
}
