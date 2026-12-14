package runner

import (
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/exec"
	"github.com/startvibecoding/mothx-runner/internal/model"
)

// zsh lower-cases errno strings, so a signature written for bash must still
// match when the resolved shell is zsh.
func TestDenialSignaturesAreCaseInsensitive(t *testing.T) {
	outcome := &exec.Outcome{Stderr: []byte("zsh:1: operation not permitted: /etc/x\n")}
	signatures := []model.Signature{{Match: "Operation not permitted", Stream: "stderr"}}
	if !matchesSignatures(signatures, outcome) {
		t.Fatal("a lower-case errno spelling must match a capitalised signature")
	}

	outcome = &exec.Outcome{Stdout: []byte("all good")}
	if matchesSignatures(signatures, outcome) {
		t.Fatal("an ordinary output must not match a denial signature")
	}
}
