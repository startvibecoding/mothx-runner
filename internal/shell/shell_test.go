package shell

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

func testResolver(t *testing.T, goos string, env map[string]string, probe func(context.Context, string, []string) error) *Resolver {
	t.Helper()
	return NewResolver(Options{
		GOOS: goos,
		Env:  func(key string) string { return env[key] },
		LookPath: func(name string) (string, error) {
			if path, ok := env["__path:"+name]; ok {
				return path, nil
			}
			return "", errors.New("not found")
		},
		Probe: probe,
	})
}

func okProbe(context.Context, string, []string) error { return nil }

func TestFamilyAndProfile(t *testing.T) {
	cases := []struct {
		path   string
		family string
		posix  bool
	}{
		{"/bin/sh", "sh", true},
		{"/bin/bash", "bash", true},
		{"/bin/zsh", "zsh", true},
		{"/bin/ksh93", "ksh", true},
		{"/bin/dash", "dash", true},
		{"/usr/bin/busybox", "busybox", true},
		{"/bin/csh", "csh", false},
		{"/bin/tcsh", "tcsh", false},
		{"/usr/bin/fish", "fish", false},
		{`C:\Windows\System32\cmd.exe`, "cmd", false},
		{`C:\Program Files\PowerShell\7\pwsh.exe`, "powershell", false},
		{"/bin/rc", "rc", false},
		{"/usr/bin/python3", "unknown", false},
	}
	for _, tc := range cases {
		if got := Family(tc.path); got != tc.family {
			t.Errorf("Family(%q) = %q, want %q", tc.path, got, tc.family)
		}
		if got := Profile(tc.path).POSIX; got != tc.posix {
			t.Errorf("Profile(%q).POSIX = %v, want %v", tc.path, got, tc.posix)
		}
	}

	if KnownFamily("/usr/bin/python3") {
		t.Error("an unknown binary must not be treated as a shell")
	}
	if !KnownFamily("/bin/bash") {
		t.Error("bash must be a known family")
	}
}

func TestProfileRecordsDialectDifferences(t *testing.T) {
	cmd := Profile(`C:\Windows\System32\cmd.exe`)
	if cmd.EnvSyntax != "%VAR%" || !cmd.TempScriptUsage || !cmd.CRLF {
		t.Errorf("unexpected cmd profile: %+v", cmd)
	}

	csh := Profile("/bin/csh")
	if csh.StderrRedirect {
		t.Error("csh has no 2>&1 idiom and must not claim stderr redirection")
	}

	ps := Profile("pwsh.exe")
	if !ps.NoProfile || !ps.EncodedCommand || !ps.ExplicitExit || ps.ExitCode != "LASTEXITCODE" {
		t.Errorf("unexpected PowerShell profile: %+v", ps)
	}
}

func TestCandidatesPerPlatform(t *testing.T) {
	linux := testResolver(t, "linux", map[string]string{"SHELL": "/bin/zsh"}, okProbe).Candidates()
	if len(linux) != 3 || linux[0] != "/bin/zsh" || linux[1] != "/bin/bash" || linux[2] != "/bin/sh" {
		t.Fatalf("linux chain = %v", linux)
	}

	darwin := testResolver(t, "darwin", nil, okProbe).Candidates()
	if darwin[0] != "/bin/zsh" || darwin[len(darwin)-1] != "/bin/sh" {
		t.Fatalf("darwin chain = %v", darwin)
	}

	bsd := testResolver(t, "freebsd", nil, okProbe).Candidates()
	if bsd[0] != "/bin/sh" || bsd[1] != "/bin/csh" {
		t.Fatalf("bsd chain = %v", bsd)
	}

	windows := testResolver(t, "windows", map[string]string{
		"ProgramFiles": `C:\Program Files`,
		"SystemRoot":   `C:\Windows`,
	}, okProbe)
	_ = windows
}

func TestWindowsCandidateOrder(t *testing.T) {
	r := NewResolver(Options{
		GOOS:        "windows",
		Env:         func(string) string { return "" },
		BusyboxPath: `C:\state\busybox.exe`,
		Probe:       okProbe,
	})
	chain := r.Candidates()

	var order []string
	for _, candidate := range chain {
		order = append(order, baseName(candidate))
	}
	joined := strings.Join(order, ",")
	if joined != "pwsh.exe,pwsh.exe,powershell.exe,powershell.exe,busybox.exe,cmd.exe" {
		t.Fatalf("windows chain = %v", order)
	}
}

func TestUnknownShellEnvIsIgnored(t *testing.T) {
	chain := testResolver(t, "linux", map[string]string{"SHELL": "/usr/bin/python3"}, okProbe).Candidates()
	for _, candidate := range chain {
		if candidate == "/usr/bin/python3" {
			t.Fatal("$SHELL must only be honoured for known shell families")
		}
	}
}

func TestResolveFallsBackAndReportsDegradations(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable-bit validation is Unix-specific")
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "sh")
	if err := os.WriteFile(good, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "bash")

	r := NewResolver(Options{
		GOOS:     "linux",
		Env:      func(string) string { return "" },
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		Probe:    okProbe,
	})
	r.opts.Probe = okProbe

	// Point the chain at a missing candidate followed by a working one.
	resolved, degradations, err := resolveFrom(r, []string{missing, good})
	if err != nil {
		t.Fatalf("resolveFrom: %v", err)
	}
	if resolved.Path != good {
		t.Fatalf("resolved %q, want %q", resolved.Path, good)
	}
	if len(degradations) != 1 || degradations[0].Code != "shell-fallback" {
		t.Fatalf("expected a shell-fallback degradation, got %+v", degradations)
	}
}

// resolveFrom resolves against an explicit candidate list. It mirrors
// Resolve's loop so that fallback behaviour can be tested without depending
// on the host's real shells.
func resolveFrom(r *Resolver, candidates []string) (*Resolved, []model.Degradation, error) {
	var degradations []model.Degradation
	var reasons []string
	for _, candidate := range candidates {
		path, err := r.resolvePath(candidate)
		if err == nil {
			err = validate(path, r.opts.GOOS)
		}
		if err == nil {
			err = r.probe(context.Background(), path)
		}
		if err != nil {
			reasons = append(reasons, err.Error())
			degradations = append(degradations, skipDegradation(candidate, err))
			continue
		}
		return build(path), degradations, nil
	}
	return nil, degradations, errors.New("no usable shell: " + strings.Join(reasons, "; "))
}

func TestResolveExplicitShellIsNeverReplaced(t *testing.T) {
	r := testResolver(t, "linux", nil, okProbe)
	_, _, err := r.Resolve(context.Background(), "/nonexistent/shell", false)
	if err == nil {
		t.Fatal("an unusable explicit shell must fail instead of falling back")
	}
	if !strings.Contains(err.Error(), "explicit shell") {
		t.Fatalf("error must name the explicit shell, got %v", err)
	}
}

func TestFilterPOSIXDropsNonPOSIXShells(t *testing.T) {
	r := testResolver(t, "freebsd", map[string]string{"SHELL": "/bin/tcsh"}, okProbe)
	chain := r.Candidates()
	if len(chain) < 2 || chain[0] != "/bin/tcsh" {
		t.Fatalf("unexpected bsd chain: %v", chain)
	}

	filtered := filterPOSIX(append([]string{}, chain...))
	for _, candidate := range filtered {
		if !Profile(candidate).POSIX {
			t.Fatalf("non-POSIX candidate %q survived filtering", candidate)
		}
	}
	if len(filtered) == 0 {
		t.Fatal("filtering must keep the POSIX shells")
	}
}

func TestResolveRequirePOSIXFailsWithoutPOSIXShell(t *testing.T) {
	r := testResolver(t, "plan9", nil, okProbe)
	if _, _, err := r.Resolve(context.Background(), "", true); err == nil {
		t.Fatal("requirePOSIX must fail when the chain has no POSIX shell")
	}
}

func TestProbeVerdictIsCached(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable-bit validation is Unix-specific")
	}
	dir := t.TempDir()
	shellPath := filepath.Join(dir, "sh")
	if err := os.WriteFile(shellPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	calls := 0
	r := NewResolver(Options{
		GOOS: "linux",
		Env:  func(string) string { return "" },
		Probe: func(context.Context, string, []string) error {
			calls++
			return nil
		},
	})

	for i := 0; i < 3; i++ {
		if _, err := r.resolvePath(shellPath); err != nil {
			t.Fatal(err)
		}
		if err := r.probe(context.Background(), shellPath); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("probe called %d times, want 1", calls)
	}

	r.ResetProbeCache()
	if err := r.probe(context.Background(), shellPath); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("probe called %d times after reset, want 2", calls)
	}
}

func TestValidateRejectsDirectoriesAndNonExecutables(t *testing.T) {
	dir := t.TempDir()
	if err := validate(dir, "linux"); err == nil {
		t.Error("a directory must not validate as a shell")
	}

	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validate(plain, "linux"); err == nil {
		t.Error("a non-executable file must not validate as a shell")
	}
	if err := validate(plain, "windows"); err != nil {
		t.Errorf("windows does not use the executable bit: %v", err)
	}
}

func TestPrepareAndArgv(t *testing.T) {
	posix := build("/bin/sh")
	if err := Prepare(posix, "echo hi"); err != nil {
		t.Fatal(err)
	}
	if got := posix.Argv(""); len(got) != 3 || got[0] != "/bin/sh" || got[1] != "-c" || got[2] != "echo hi" {
		t.Fatalf("posix argv = %v", got)
	}

	busybox := build("/usr/bin/busybox")
	if err := Prepare(busybox, "echo hi"); err != nil {
		t.Fatal(err)
	}
	if got := busybox.Argv(""); len(got) != 4 || got[1] != "sh" || got[2] != "-c" {
		t.Fatalf("busybox argv = %v", got)
	}

	cmd := build(`C:\Windows\System32\cmd.exe`)
	if err := Prepare(cmd, "echo hi & echo there"); err != nil {
		t.Fatal(err)
	}
	if cmd.Script == nil || cmd.Script.Body != "echo hi & echo there" || cmd.Script.Ext != ".cmd" {
		t.Fatalf("cmd must use a temporary script, got %+v", cmd.Script)
	}
	argv := cmd.Argv(`C:\state\tmp\run.cmd`)
	if len(argv) != 5 || argv[1] != "/d" || argv[2] != "/s" || argv[3] != "/c" || argv[4] != `C:\state\tmp\run.cmd` {
		t.Fatalf("cmd argv = %v", argv)
	}

	ps := build("pwsh.exe")
	if err := Prepare(ps, "Write-Output 'hi'"); err != nil {
		t.Fatal(err)
	}
	argv = ps.Argv("")
	if len(argv) != 5 || argv[1] != "-NoProfile" || argv[2] != "-NonInteractive" || argv[3] != "-EncodedCommand" {
		t.Fatalf("powershell argv = %v", argv)
	}
}

func TestPowerShellEncodingRoundTrip(t *testing.T) {
	command := "Write-Output \"引号 ' 和换行\"\nGet-ChildItem"
	encoded, err := EncodePowerShell(command)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePowerShell(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(decoded, command) {
		t.Fatalf("round trip lost the command: %q", decoded)
	}
	if !strings.HasPrefix(decoded, "$global:LASTEXITCODE = $null\n") {
		t.Fatalf("payload must reset LASTEXITCODE first: %q", decoded)
	}
	if !strings.Contains(decoded, "if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }") {
		t.Fatalf("payload must propagate the exit status: %q", decoded)
	}
	if !strings.Contains(decoded, "if (-not $mothxOk) { exit 1 }") {
		t.Fatalf("payload must turn cmdlet failures into a non-zero exit: %q", decoded)
	}
}

func TestDecodePowerShellRejectsBadInput(t *testing.T) {
	if _, err := DecodePowerShell("not base64!!"); err == nil {
		t.Error("invalid base64 must be rejected")
	}
	if _, err := DecodePowerShell("AA=="); err == nil {
		t.Error("odd byte length must be rejected")
	}
}

func TestProbeArgsPerFamily(t *testing.T) {
	if got := ProbeArgs("/usr/bin/busybox"); got[0] != "sh" {
		t.Errorf("busybox probe args = %v", got)
	}
	if got := ProbeArgs("cmd.exe"); got[0] != "/d" {
		t.Errorf("cmd probe args = %v", got)
	}
	if got := ProbeArgs("pwsh.exe"); got[0] != "-NoProfile" {
		t.Errorf("powershell probe args = %v", got)
	}
	if got := ProbeArgs("/bin/bash"); len(got) != 2 || got[0] != "-c" {
		t.Errorf("posix probe args = %v", got)
	}
}
