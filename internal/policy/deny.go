package policy

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

// governanceFiles are protected wherever they appear inside a writable root:
// writing them injects code that runs unsandboxed on the next start.
var governanceFiles = []string{".mcp.json", ".mothx", ".claude", ".codex", ".agents"}

// rootStartupFiles are shell startup files protected at the top level of a
// writable root.
var rootStartupFiles = []string{".bashrc", ".zshrc", ".profile", ".bash_profile"}

// channelSockets are functional channels: connecting to them is equivalent to
// host root, so they are masked rather than made read-only.
var channelSockets = []string{
	"/var/run/docker.sock",
	"/run/podman/podman.sock",
}

// channelHomePaths are channel paths relative to the user's home directory.
var channelHomePaths = []string{
	filepath.Join(".docker", "run"),
	".colima",
	".orbstack",
	".rd",
}

// channelBinaries are container runtimes whose execution is blocked when they
// live inside a writable path.
var channelBinaries = []string{"docker", "dockerd", "podman", "colima", "nerdctl"}

// binaryDirs are the well-known locations searched for channel binaries in
// addition to PATH.
var binaryDirs = []string{"/usr/bin", "/usr/local/bin", "/bin", "/snap/bin"}

// prunedDirs are dependency and build directories that are not descended into
// when resolving governance files.
//
// They are large, they never hold a project's own .git/.mcp.json in a way that
// would run unsandboxed later, and walking them would either be slow or burn
// the scan budget before reaching the parts that matter. A repository nested
// inside one of them is therefore not covered, which is stated here and in
// the design document rather than hidden.
var prunedDirs = map[string]bool{
	"node_modules":     true,
	"bower_components": true,
	".pnpm":            true,
	".yarn":            true,
	"__pycache__":      true,
	".venv":            true,
	"venv":             true,
	".mypy_cache":      true,
	".pytest_cache":    true,
	".gradle":          true,
	".m2":              true,
	"target":           true,
	"dist":             true,
	"build":            true,
	".next":            true,
	".nuxt":            true,
	".turbo":           true,
	".cache":           true,
	"coverage":         true,
}

// ForcedDeny resolves the forced deny set for one command.
//
// It must be called per command rather than once per task: repositories and
// governance files can appear while a task is running. The scan is bounded by
// ir.ScanLimits; truncation is reported as a degradation instead of silently
// dropping protection.
func ForcedDeny(ir *IR) ([]DenyEntry, []model.Degradation) {
	entries := append([]DenyEntry{}, ir.Deny...)
	var degradations []model.Degradation

	if ir.Mode == model.ModeNone {
		return entries, nil
	}

	roots := WritableRoots(ir)
	for _, root := range roots {
		found, truncated := scanGovernance(root, ir.ScanLimits, ir.ProtectGit)
		entries = append(entries, found...)
		if truncated {
			degradations = append(degradations, model.Degradation{
				Code:      "deny-scan-truncated",
				Dimension: "deny",
				Reason:    "governance scan hit its limit under " + root + "; some protected paths may be uncovered",
				Severity:  model.SeverityWarn,
			})
		}
	}

	entries = append(entries, channelEntries(ir)...)
	entries = append(entries, credentialEntries(ir)...)

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return dispositionRank(entries[i].Disposition) < dispositionRank(entries[j].Disposition)
	})
	return dedupeEntries(entries), degradations
}

func scanGovernance(root string, limits ScanLimits, protectGit bool) ([]DenyEntry, bool) {
	var entries []DenyEntry
	truncated := false
	seen := 0

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Unreadable subtree: skip it rather than failing the command.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == root {
			return nil
		}
		seen++
		if seen > limits.MaxEntries {
			truncated = true
			return fs.SkipAll
		}
		if depth(root, path) > limits.MaxDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() && prunedDirs[name] {
			return fs.SkipDir
		}

		matched := name == ".git" ||
			contains(governanceFiles, name) ||
			(depth(root, path) == 1 && contains(rootStartupFiles, name))
		if !matched {
			return nil
		}

		// A symlinked governance path is followed only when the target is
		// still inside the root: outside the root it is not writable anyway,
		// and following it blindly would protect a path we do not own.
		target := path
		if d.Type()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return nil
			}
			if !Contains(root, resolved) {
				return nil
			}
			target = resolved
			info, err := os.Lstat(target)
			if err != nil {
				return nil
			}
			d = fs.FileInfoToDirEntry(info)
		}

		switch {
		case name == ".git":
			entries = append(entries, gitEntries(target, d.IsDir(), protectGit)...)
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case contains(governanceFiles, name):
			entries = append(entries, DenyEntry{
				Path:        target,
				Logical:     path,
				Disposition: DispReadOnly,
				Category:    CategoryPersistence,
				Reason:      "agent/MCP configuration: writing it injects code that runs unsandboxed later",
			})
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case depth(root, path) == 1 && contains(rootStartupFiles, name):
			entries = append(entries, DenyEntry{
				Path:        target,
				Logical:     path,
				Disposition: DispReadOnly,
				Category:    CategoryPersistence,
				Reason:      "shell startup file: writing it injects code into every later shell",
			})
			return nil
		}
		return nil
	})

	return entries, truncated
}

func gitEntries(gitPath string, isDir, protectGit bool) []DenyEntry {
	if protectGit {
		return []DenyEntry{{
			Path:        gitPath,
			Logical:     gitPath,
			Disposition: DispReadOnly,
			Category:    CategoryPersistence,
			Reason:      "git metadata protected by policy",
		}}
	}
	if !isDir {
		// A .git file marks a linked worktree; its real git directory lives
		// elsewhere and is not covered here.
		return nil
	}
	var entries []DenyEntry
	for _, rel := range []string{"hooks", "config"} {
		target := filepath.Join(gitPath, rel)
		if _, err := os.Lstat(target); err != nil {
			continue
		}
		entries = append(entries, DenyEntry{
			Path:        target,
			Logical:     target,
			Disposition: DispReadOnly,
			Category:    CategoryPersistence,
			Reason:      "git " + rel + ": writing it injects code that runs unsandboxed later",
		})
	}
	return entries
}

// credentialEntries applies the opt-in credential mask. It masks existing
// paths only; commands are re-resolved every time, so a credential file that
// appears later is masked from the next command on. The mask applies even
// outside the writable set (home credentials usually are).
func credentialEntries(ir *IR) []DenyEntry {
	var entries []DenyEntry
	for _, path := range ir.CredentialMask {
		if _, err := os.Lstat(path); err != nil {
			continue
		}
		entries = append(entries, DenyEntry{
			Path:        path,
			Logical:     path,
			Disposition: DispMask,
			Category:    CategoryCredential,
			Reason:      "credential mask (opt-in)",
		})
	}
	return entries
}

// dispositionRank orders same-path entries so that the most restrictive rule
// is applied last; mount-based backends let a later override win.
func dispositionRank(d Disposition) int {
	switch d {
	case DispReadOnly:
		return 0
	case DispDenyExec:
		return 1
	case DispDeny:
		return 2
	case DispMask:
		return 3
	default:
		return 4
	}
}

func channelEntries(ir *IR) []DenyEntry {
	writable := AllWritable(ir)
	var entries []DenyEntry

	add := func(path string, disp Disposition, reason string) {
		if path == "" {
			return
		}
		if canonical, err := Canonical(path); err == nil {
			path = canonical
		}
		if !containedIn(path, writable) {
			return
		}
		if _, err := os.Lstat(path); err != nil {
			return
		}
		entries = append(entries, DenyEntry{
			Path:        path,
			Logical:     path,
			Disposition: disp,
			Category:    CategoryChannel,
			Reason:      reason,
		})
	}

	for _, sock := range channelSockets {
		add(sock, DispMask, "container socket: connecting to it is equivalent to host root")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, rel := range channelHomePaths {
			add(filepath.Join(home, rel), DispMask, "container runtime state: it exposes a host-root equivalent channel")
		}
	}
	for _, name := range channelBinaries {
		for _, path := range resolveBinary(name) {
			add(path, DispDenyExec, "container runtime binary inside a writable path")
		}
	}
	return entries
}

func resolveBinary(name string) []string {
	var out []string
	if path, err := exec.LookPath(name); err == nil {
		if abs, err := filepath.Abs(path); err == nil {
			out = append(out, abs)
		}
	}
	for _, dir := range binaryDirs {
		candidate := filepath.Join(dir, name)
		if _, err := os.Lstat(candidate); err == nil {
			out = append(out, candidate)
		}
	}
	return out
}

func depth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return 0
	}
	if rel == "." {
		return 0
	}
	return strings.Count(rel, string(filepath.Separator)) + 1
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func dedupeEntries(entries []DenyEntry) []DenyEntry {
	seen := make(map[string]struct{}, len(entries))
	out := make([]DenyEntry, 0, len(entries))
	for _, entry := range entries {
		key := Key(entry.Path) + "\x00" + string(entry.Disposition)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, entry)
	}
	return out
}
