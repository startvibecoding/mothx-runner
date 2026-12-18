// Package env builds the child environment for a confined command.
//
// The environment is deliberately boring: the variables a command needs to
// work, the variables that keep it from hanging on a prompt, and the task
// overlay. Nothing here is a security control; it exists so that commands
// behave predictably inside the sandbox.
package env

import (
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Mode selects how the parent environment is used.
type Mode string

const (
	// ModeClean keeps only the necessary variables.
	ModeClean Mode = "clean"
	// ModeAllowlist keeps the necessary variables plus an explicit list.
	ModeAllowlist Mode = "allowlist"
	// ModeInherit keeps the whole parent environment.
	ModeInherit Mode = "inherit"
)

// unixNecessary are the variables a POSIX command needs to behave normally.
var unixNecessary = []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TERM"}

// windowsNecessary are the variables a Windows command needs to start.
var windowsNecessary = []string{
	"PATH", "SystemRoot", "SYSTEMROOT", "windir", "COMSPEC", "PATHEXT",
	"TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
	"ProgramFiles", "ProgramFiles(x86)", "CommonProgramFiles", "CommonProgramFiles(x86)",
	"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "COMPUTERNAME",
}

// nonInteractive are injected when absent. They stop commands from waiting
// for a human that is not there; they never override an existing value.
var nonInteractive = map[string]string{
	"TERM":                "dumb",
	"CI":                  "1",
	"GIT_TERMINAL_PROMPT": "0",
	"GIT_ASKPASS":         "true",
	"SSH_ASKPASS":         "true",
	"SSH_ASKPASS_REQUIRE": "never",
	"SUDO_ASKPASS":        "true",
	"PAGER":               "cat",
	"DEBIAN_FRONTEND":     "noninteractive",
}

func SetCacheDefaults(overlay map[string]string, root string) {
	overlay["XDG_CACHE_HOME"] = root
	for key, directory := range map[string]string{
		"GOCACHE":                 "go-build",
		"GOLANGCI_LINT_CACHE":     "golangci-lint",
		"npm_config_cache":        "npm",
		"YARN_CACHE_FOLDER":       "yarn",
		"COREPACK_HOME":           "corepack",
		"BUN_INSTALL_CACHE_DIR":   "bun",
		"PIP_CACHE_DIR":           "pip",
		"UV_CACHE_DIR":            "uv",
		"POETRY_CACHE_DIR":        "pypoetry",
		"CCACHE_DIR":              "ccache",
		"SCCACHE_DIR":             "sccache",
		"CLANG_MODULE_CACHE_PATH": "clang",
		"ZIG_GLOBAL_CACHE_DIR":    "zig",
		"NUGET_HTTP_CACHE_PATH":   "nuget-http",
	} {
		overlay[key] = filepath.Join(root, directory)
	}
}

// Build assembles the child environment.
//
// parent is the parent process environment ("KEY=VALUE" entries), allow is
// the explicit allowlist for ModeAllowlist, and overlays are applied in
// order, later entries winning.
func Build(mode Mode, goos string, parent []string, allow []string, overlays ...map[string]string) []string {
	values := make(map[string]string, len(parent))
	order := make([]string, 0, len(parent))
	for _, entry := range parent {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		if _, seen := values[key]; !seen {
			order = append(order, key)
		}
		values[key] = value
	}

	keep := func(key string) bool {
		switch mode {
		case ModeInherit:
			return true
		case ModeAllowlist:
			return contains(allow, key) || contains(necessary(goos), key)
		default:
			return contains(necessary(goos), key)
		}
	}

	out := make(map[string]string, len(values))
	var keys []string
	for _, key := range order {
		if !keep(key) {
			continue
		}
		out[key] = values[key]
		keys = append(keys, key)
	}

	normalizeMessageLocale(goos, out, &keys)

	for key, value := range nonInteractive {
		if _, exists := out[key]; exists {
			continue
		}
		if mode == ModeAllowlist && !contains(allow, key) && !contains(necessary(goos), key) {
			// An allowlist that does not mention the variable keeps it out,
			// except for the ones that prevent a hang.
			if !isHangGuard(key) {
				continue
			}
		}
		out[key] = value
		keys = append(keys, key)
	}

	for _, overlay := range overlays {
		for key, value := range overlay {
			if goos == "windows" || strings.EqualFold(key, "npm_config_cache") {
				for existing := range out {
					if existing != key && strings.EqualFold(existing, key) {
						delete(out, existing)
						keys = removeKey(keys, existing)
					}
				}
			}
			if _, exists := out[key]; !exists {
				keys = append(keys, key)
			}
			out[key] = value
		}
	}

	sort.Strings(keys)
	result := make([]string, 0, len(keys))
	for _, key := range keys {
		result = append(result, key+"="+out[key])
	}
	return result
}

// normalizeMessageLocale makes error messages deterministic.
//
// Denial detection matches the text a command prints when the kernel refuses
// an operation, and that text is localised: a Chinese locale turns "Read-only
// file system" into "只读文件系统" and the signature stops matching. Pinning
// LC_MESSAGES to C keeps messages machine-readable while LANG still decides
// the character encoding, so non-ASCII paths and output are unaffected.
//
// LC_ALL has to go because it overrides LC_MESSAGES; its value is preserved
// in LANG when LANG is unset, so nothing about the encoding is lost.
func normalizeMessageLocale(goos string, out map[string]string, keys *[]string) {
	if goos == "windows" {
		return
	}
	if lcAll, ok := out["LC_ALL"]; ok {
		if _, hasLang := out["LANG"]; !hasLang {
			out["LANG"] = lcAll
			*keys = append(*keys, "LANG")
		}
		delete(out, "LC_ALL")
		*keys = removeKey(*keys, "LC_ALL")
	}
	if _, exists := out["LC_MESSAGES"]; !exists {
		*keys = append(*keys, "LC_MESSAGES")
	}
	out["LC_MESSAGES"] = "C"
}

func removeKey(keys []string, want string) []string {
	out := keys[:0]
	for _, key := range keys {
		if key != want {
			out = append(out, key)
		}
	}
	return out
}

func necessary(goos string) []string {
	if goos == "windows" {
		return windowsNecessary
	}
	return unixNecessary
}

// isHangGuard reports whether a variable is injected even in allowlist mode
// because its absence makes a command wait for input.
func isHangGuard(key string) bool {
	switch key {
	case "GIT_TERMINAL_PROMPT", "GIT_ASKPASS", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "SUDO_ASKPASS", "PAGER", "DEBIAN_FRONTEND":
		return true
	default:
		return false
	}
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// HostGOOS reports the current operating system, exported so callers can
// build an environment without importing runtime themselves.
func HostGOOS() string { return runtime.GOOS }

// DropKeys removes the named variables from an assembled environment.
//
// It is the environment half of the opt-in credential mask: the caller names
// variables that must not reach the child even when EnvMode is inherit. Keys
// are matched case-sensitively, like the environment itself.
func DropKeys(entries []string, keys []string) []string {
	if len(keys) == 0 {
		return entries
	}
	drop := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		drop[key] = struct{}{}
	}
	out := entries[:0]
	for _, entry := range entries {
		key, _, _ := strings.Cut(entry, "=")
		if _, masked := drop[key]; masked {
			continue
		}
		out = append(out, entry)
	}
	return out
}
