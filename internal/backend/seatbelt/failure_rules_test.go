package seatbelt

import (
	"strings"
	"testing"
)

func TestRunnerFailureRulesIgnorePolicyDenials(t *testing.T) {
	denial := "sandbox-exec: execvp() of '/usr/local/bin/docker' failed: Operation not permitted\n"
	for _, rule := range runnerFailureRules() {
		if strings.Contains(denial, rule.Match) {
			t.Fatalf("policy denial matched runner failure rule %q", rule.Match)
		}
	}

	for _, failure := range []string{
		"sandbox-exec: syntax error: expecting ')'\n",
		"sandbox-exec: illegal argument: \"/bin/echo\"\n",
		"sandbox-exec: unbound variable: bogus\n",
		"sandbox-exec: invalid data type of path filter; expected pattern, got boolean\n",
		"sandbox-exec: sandbox_apply: Operation not permitted\n",
	} {
		matched := false
		for _, rule := range runnerFailureRules() {
			if strings.Contains(failure, rule.Match) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("launcher failure was not recognised: %q", failure)
		}
	}
}
