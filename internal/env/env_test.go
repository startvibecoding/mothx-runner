package env

import (
	"path/filepath"
	"strings"
	"testing"
)

func toMap(entries []string) map[string]string {
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, value, _ := strings.Cut(entry, "=")
		out[key] = value
	}
	return out
}

func TestTaskCacheDefaults(t *testing.T) {
	root := t.TempDir()
	defaults := map[string]string{}
	SetCacheDefaults(defaults, root)
	parent := []string{"HOME=user-home", "XDG_CACHE_HOME=host-cache", "GOCACHE=host-go", "NPM_CONFIG_CACHE=host-npm", "CARGO_HOME=rust-tools"}
	for _, platform := range []string{"linux", "darwin", "windows"} {
		got := toMap(Build(ModeInherit, platform, parent, nil, defaults, map[string]string{"GOCACHE": "task-go"}, map[string]string{"GOCACHE": "request-go"}))
		if got["HOME"] != "user-home" || got["CARGO_HOME"] != "rust-tools" || got["XDG_CACHE_HOME"] != root || got["GOCACHE"] != "request-go" || got["NPM_CONFIG_CACHE"] != "" {
			t.Fatalf("%s: incorrect environment: %v", platform, got)
		}
		for _, key := range []string{"npm_config_cache", "PIP_CACHE_DIR", "UV_CACHE_DIR", "CCACHE_DIR", "ZIG_GLOBAL_CACHE_DIR"} {
			if filepath.Dir(got[key]) != root {
				t.Errorf("%s: %s = %q", platform, key, got[key])
			}
		}
	}
}

func TestBuildCleanKeepsNecessaryAndInjectsGuards(t *testing.T) {
	parent := []string{"PATH=/usr/bin", "HOME=/home/u", "SECRET=token", "AWS_SECRET_ACCESS_KEY=abc"}

	got := toMap(Build(ModeClean, "linux", parent, nil))
	if got["PATH"] != "/usr/bin" || got["HOME"] != "/home/u" {
		t.Fatalf("necessary variables must survive: %v", got)
	}
	if _, ok := got["SECRET"]; ok {
		t.Fatal("clean mode must drop unrelated variables")
	}
	if _, ok := got["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Fatal("clean mode must drop credential variables")
	}
	if got["GIT_TERMINAL_PROMPT"] != "0" {
		t.Fatalf("hang guards must be injected: %v", got)
	}
}

func TestBuildInheritKeepsEverything(t *testing.T) {
	parent := []string{"PATH=/usr/bin", "SECRET=token"}
	got := toMap(Build(ModeInherit, "linux", parent, nil))
	if got["SECRET"] != "token" {
		t.Fatalf("inherit mode must keep the parent environment: %v", got)
	}
}

func TestBuildAllowlistKeepsExplicitAndGuards(t *testing.T) {
	parent := []string{"PATH=/usr/bin", "NODE_ENV=test", "SECRET=token"}

	got := toMap(Build(ModeAllowlist, "linux", parent, []string{"NODE_ENV"}))
	if got["NODE_ENV"] != "test" {
		t.Fatalf("allowlisted variable missing: %v", got)
	}
	if _, ok := got["SECRET"]; ok {
		t.Fatal("allowlist mode must drop unlisted variables")
	}
	if got["PAGER"] != "cat" {
		t.Fatalf("hang guards must survive allowlist mode: %v", got)
	}
}

func TestBuildDoesNotOverrideExistingValues(t *testing.T) {
	parent := []string{"PATH=/usr/bin", "TERM=xterm"}

	// TERM is a necessary variable, so the parent's value survives even in
	// clean mode.
	got := toMap(Build(ModeClean, "linux", parent, nil))
	if got["TERM"] != "xterm" {
		t.Fatalf("an existing necessary variable must win: %v", got)
	}

	// A guard that is not a necessary variable is dropped in clean mode and
	// replaced by the non-interactive default, so that no command can hang.
	got = toMap(Build(ModeClean, "linux", []string{"PATH=/usr/bin", "CI=0", "PAGER=less"}, nil))
	if got["CI"] != "1" || got["PAGER"] != "cat" {
		t.Fatalf("clean mode must install the non-interactive defaults: %v", got)
	}

	// Inherit mode respects the parent environment instead.
	got = toMap(Build(ModeInherit, "linux", []string{"PATH=/usr/bin", "CI=0", "PAGER=less"}, nil))
	if got["CI"] != "0" || got["PAGER"] != "less" {
		t.Fatalf("inherit mode must keep the parent's values: %v", got)
	}
}

func TestBuildOverlaysApplyInOrder(t *testing.T) {
	parent := []string{"PATH=/usr/bin"}
	got := toMap(Build(ModeClean, "linux", parent, nil,
		map[string]string{"A": "task", "B": "task"},
		map[string]string{"B": "request"},
	))
	if got["A"] != "task" || got["B"] != "request" {
		t.Fatalf("later overlays must win: %v", got)
	}
}

func TestBuildIsDeterministicAndUnique(t *testing.T) {
	parent := []string{"PATH=/usr/bin", "PATH=/duplicate", "HOME=/home/u", "malformed"}
	entries := Build(ModeClean, "linux", parent, nil, map[string]string{"Z": "1"})

	seen := map[string]bool{}
	for i, entry := range entries {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed entry %q", entry)
		}
		if seen[key] {
			t.Fatalf("duplicate key %q", key)
		}
		seen[key] = true
		if i > 0 {
			prev, _, _ := strings.Cut(entries[i-1], "=")
			if prev > key {
				t.Fatalf("entries are not sorted: %q before %q", prev, key)
			}
		}
	}
}

func TestBuildNormalisesMessageLocale(t *testing.T) {
	parent := []string{"PATH=/usr/bin", "LC_ALL=zh_CN.UTF-8"}

	got := toMap(Build(ModeInherit, "linux", parent, nil))
	if _, ok := got["LC_ALL"]; ok {
		t.Fatalf("LC_ALL must be dropped so that LC_MESSAGES can win: %v", got)
	}
	if got["LANG"] != "zh_CN.UTF-8" {
		t.Fatalf("the encoding must survive in LANG: %v", got)
	}
	if got["LC_MESSAGES"] != "C" {
		t.Fatalf("messages must be pinned to C: %v", got)
	}

	// An overlay can still override the decision.
	got = toMap(Build(ModeInherit, "linux", parent, nil, map[string]string{"LC_MESSAGES": "zh_CN.UTF-8"}))
	if got["LC_MESSAGES"] != "zh_CN.UTF-8" {
		t.Fatalf("an explicit overlay must win: %v", got)
	}
}

func TestBuildKeepsWindowsUntouched(t *testing.T) {
	parent := []string{"SystemRoot=C:\\Windows", "LC_ALL=x"}
	got := toMap(Build(ModeInherit, "windows", parent, nil))
	if got["LC_ALL"] != "x" {
		t.Fatalf("windows must not be touched: %v", got)
	}
	if _, ok := got["LC_MESSAGES"]; ok {
		t.Fatalf("windows must not get LC_MESSAGES: %v", got)
	}
}

func TestBuildWindowsNecessarySet(t *testing.T) {
	parent := []string{"SystemRoot=C:\\Windows", "COMSPEC=C:\\Windows\\system32\\cmd.exe", "SECRET=token"}
	got := toMap(Build(ModeClean, "windows", parent, nil))
	if got["SystemRoot"] == "" || got["COMSPEC"] == "" {
		t.Fatalf("windows necessary variables must survive: %v", got)
	}
	if _, ok := got["SECRET"]; ok {
		t.Fatal("clean mode must drop unrelated variables on windows too")
	}
}

func TestDropKeysRemovesMaskedCredentials(t *testing.T) {
	entries := []string{"HOME=/h", "PATH=/bin", "MOTHX_SECRET=x", "AWS_SECRET_ACCESS_KEY=y"}
	got := toMap(DropKeys(entries, []string{"MOTHX_SECRET", "AWS_SECRET_ACCESS_KEY"}))
	if _, ok := got["MOTHX_SECRET"]; ok {
		t.Fatal("masked variable survived")
	}
	if _, ok := got["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Fatal("masked AWS variable survived")
	}
	if got["PATH"] != "/bin" || got["HOME"] != "/h" {
		t.Fatalf("unrelated variables were dropped: %v", got)
	}

	// Keys are case-sensitive and a missing key is not an error.
	got = toMap(DropKeys(entries, []string{"mothx_secret"}))
	if got["MOTHX_SECRET"] != "x" {
		t.Fatal("case-sensitive matching was not honoured")
	}
}
