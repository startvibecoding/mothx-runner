// Package freebsdjail confines commands with a per-command FreeBSD jail.
//
// It is a root-only backend: a jail root is assembled with nullfs, devfs and
// procfs mounts, then the command is started with jexec. The mount tree is
// carved rather than mounted wholesale: an ancestor of a writable root is
// never mounted as a unit, because a nullfs mount over a path inside another
// nullfs mount fails with "Resource deadlock avoided" on FreeBSD.
//
// Only the write scope is enforced. The forced deny set (read-only/mask/exec)
// is not expressible with this mount layout yet, so the result reports the
// deny gaps instead of pretending otherwise.
package freebsdjail

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/startvibecoding/mothx-runner/internal/confine"
	"github.com/startvibecoding/mothx-runner/internal/model"
	"github.com/startvibecoding/mothx-runner/internal/policy"
)

const (
	jailBin   = "/usr/sbin/jail"
	jexecBin  = "/usr/sbin/jexec"
	mountBin  = "/sbin/mount"
	umountBin = "/sbin/umount"
	// stagingDir is outside the usual workspace roots. A root inside it is
	// rejected rather than exposed through the jail.
	stagingDir = "/var/tmp"
)

// Backend confines commands on FreeBSD as root.
type Backend struct{}

// New returns the FreeBSD jail backend.
func New() *Backend { return &Backend{} }

// Name implements confine.Backend.
func (b *Backend) Name() string { return "freebsd-jail" }

// Caps implements confine.Backend.
func (b *Backend) Caps() model.Caps {
	return model.Caps{WriteScope: true, DenyEntries: true, DenyExec: true}
}

// Probe checks the privileges and tools the backend needs, then exercises
// nullfs and jail creation on a temporary root.
func (b *Backend) Probe(ctx context.Context) error {
	if runtime.GOOS != "freebsd" {
		return errors.New("freebsd jail is only available on FreeBSD")
	}
	if os.Geteuid() != 0 {
		return errors.New("freebsd jail backend requires root")
	}
	for _, tool := range []string{jailBin, jexecBin, mountBin, umountBin} {
		if _, err := os.Stat(tool); err != nil {
			return fmt.Errorf("required tool %s: %w", tool, err)
		}
	}
	root, err := os.MkdirTemp(stagingDir, "mothx-jail-probe-")
	if err != nil {
		return fmt.Errorf("jail probe root: %w", err)
	}
	defer os.RemoveAll(root)
	if err := run(ctx, mountBin, "-t", "tmpfs", "tmpfs", root); err != nil {
		return fmt.Errorf("tmpfs probe: %w", err)
	}
	defer func() { _ = run(context.Background(), umountBin, "-f", root) }()

	target := filepath.Join(root, "etc")
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	if err := run(ctx, mountBin, "-t", "nullfs", "-o", "ro", "/etc", target); err != nil {
		return fmt.Errorf("nullfs probe: %w", err)
	}
	defer func() { _ = run(context.Background(), umountBin, "-f", target) }()
	if err := run(ctx, mountBin, "-u", "-o", "ro", root); err != nil {
		return fmt.Errorf("freeze probe tmpfs: %w", err)
	}

	name, err := jailName()
	if err != nil {
		return err
	}
	if err := run(ctx, jailBin, "-c", "name="+name, "path="+root, "persist=1"); err != nil {
		return fmt.Errorf("jail probe: %w", err)
	}
	_ = run(ctx, jailBin, "-r", name)
	return nil
}

// Confine assembles a jail for this command.
func (b *Backend) Confine(ctx context.Context, req confine.Request) (*confine.ConfinedArgv, error) {
	if req.IR.Mode == model.ModeNone {
		return nil, errors.New("freebsd jail backend cannot serve mode none")
	}
	if runtime.GOOS != "freebsd" {
		return nil, errors.New("freebsd jail is only available on FreeBSD")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("freebsd jail backend requires root")
	}
	writable := policy.AllWritable(req.IR)
	jailRoot, err := os.MkdirTemp(stagingDir, "mothx-jail-")
	if err != nil {
		return nil, fmt.Errorf("create jail root: %w", err)
	}
	cleanupRoot := func() { _ = os.RemoveAll(jailRoot) }
	if err := run(ctx, mountBin, "-t", "tmpfs", "tmpfs", jailRoot); err != nil {
		cleanupRoot()
		return nil, fmt.Errorf("mount jail tmpfs: %w", err)
	}
	unmountRoot := func() {
		_ = run(context.Background(), umountBin, "-f", jailRoot)
		cleanupRoot()
	}

	mounts, links, err := buildMounts("/", jailRoot, writable, req.Deny)
	if err != nil {
		unmountRoot()
		return nil, err
	}
	if err := prepareTargets(mounts, links); err != nil {
		unmountRoot()
		return nil, err
	}
	// Freeze the tmpfs itself. Ancestor directories that had to be carved are
	// now read-only, so a root process inside the jail cannot create files in
	// them; the writable roots are separate rw mounts on top.
	if err := run(ctx, mountBin, "-u", "-o", "ro", jailRoot); err != nil {
		unmountRoot()
		return nil, fmt.Errorf("freeze jail tmpfs: %w", err)
	}
	var applied []plannedMount
	for _, mount := range mounts {
		if err := applyMount(ctx, mount); err != nil {
			unmountAll(applied)
			unmountRoot()
			return nil, err
		}
		applied = append(applied, mount)
	}

	name, err := jailName()
	if err != nil {
		unmountAll(applied)
		cleanupRoot()
		return nil, err
	}
	if err := run(ctx, jailBin, "-c", "name="+name, "path="+jailRoot, "persist=1"); err != nil {
		unmountAll(applied)
		cleanupRoot()
		return nil, fmt.Errorf("create jail: %w", err)
	}

	cleanup := func() {
		_ = run(context.Background(), jailBin, "-r", name)
		unmountAll(applied)
		unmountRoot()
	}
	gaps := []string{"hardlink-alias"}
	for _, entry := range req.Deny {
		if entry.Disposition == policy.DispMask {
			gaps = append(gaps, "mask-directory-empty-view")
			break
		}
	}
	argv := append([]string{jexecBin, name}, req.Argv...)
	if req.Dir != "" && req.Dir != "/" {
		// jexec enters the jail with cwd "/"; cd back to the requested task
		// directory (mounted at the same absolute path) before exec'ing the
		// command. Paths are positional parameters, never shell text.
		wrapped := []string{jexecBin, name, "/bin/sh", "-c", `cd "$1" || exit 125; shift; exec "$@"`, "mothx-cwd", req.Dir}
		argv = append(wrapped, req.Argv...)
	}
	return &confine.ConfinedArgv{
		Argv:        argv,
		Backend:     b.Name(),
		Enforcement: model.EnforcementPartial,
		Gaps:        gaps,
		DenialSignatures: []model.Signature{
			{Match: "Read-only file system", Stream: "stderr"},
			{Match: "Permission denied", Stream: "stderr"},
			{Match: "Operation not permitted", Stream: "stderr"},
		},
		Cleanup: []func(){cleanup},
		Tag:     req.Tag,
	}, nil
}

type plannedMount struct {
	Kind    string // null-ro, null-rw, null-ro-noexec, devfs, procfs, tmpfs
	Source  string
	Target  string
	Overlay bool
}

type plannedLink struct {
	Target string
	Link   string
}

type planner struct {
	root     string
	jailRoot string
	writable []string
	mounts   []plannedMount
	links    []plannedLink
}

func buildMounts(root, jailRoot string, writable []string, deny []policy.DenyEntry) ([]plannedMount, []plannedLink, error) {
	root = filepath.Clean(root)
	jailRoot = filepath.Clean(jailRoot)
	for _, w := range writable {
		w = filepath.Clean(w)
		if !policy.Contains(root, w) {
			return nil, nil, fmt.Errorf("writable root %q is outside %q", w, root)
		}
		if policy.Contains(w, jailRoot) {
			return nil, nil, fmt.Errorf("jail staging directory %q is inside writable root %q", jailRoot, w)
		}
	}
	p := &planner{root: root, jailRoot: jailRoot, writable: append([]string{}, writable...)}
	if err := p.walk(root, jailRoot); err != nil {
		return nil, nil, err
	}
	if err := p.addDeny(deny); err != nil {
		return nil, nil, err
	}
	return p.mounts, p.links, nil
}

func (p *planner) walk(host, jailDir string) error {
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		return fmt.Errorf("jail mountpoint %s: %w", jailDir, err)
	}
	entries, err := os.ReadDir(host)
	if err != nil {
		return fmt.Errorf("walk %s: %w", host, err)
	}
	for _, entry := range entries {
		child := filepath.Join(host, entry.Name())
		childJail := filepath.Join(jailDir, entry.Name())

		if child == p.jailRoot {
			continue
		}
		if policy.Contains(child, p.jailRoot) {
			// The staging directory is below this child; carve around it.
			if err := p.walk(child, childJail); err != nil {
				return err
			}
			continue
		}
		if policy.Contains(p.jailRoot, child) {
			continue
		}

		if p.isWritableRoot(child) {
			p.mounts = append(p.mounts, plannedMount{Kind: "null-rw", Source: child, Target: childJail})
			continue
		}
		if p.containsWritable(child) {
			if err := p.walk(child, childJail); err != nil {
				return err
			}
			continue
		}
		if p.root == "/" && child == "/dev" {
			p.mounts = append(p.mounts, plannedMount{Kind: "devfs", Source: "devfs", Target: childJail})
			continue
		}
		if p.root == "/" && child == "/proc" {
			p.mounts = append(p.mounts, plannedMount{Kind: "procfs", Source: "procfs", Target: childJail})
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(child)
			if err != nil {
				return fmt.Errorf("readlink %s: %w", child, err)
			}
			p.links = append(p.links, plannedLink{Target: target, Link: childJail})
			continue
		}
		p.mounts = append(p.mounts, plannedMount{Kind: "null-ro", Source: child, Target: childJail})
	}
	return nil
}

func (p *planner) isWritableRoot(path string) bool {
	for _, w := range p.writable {
		if path == w {
			return true
		}
	}
	return false
}

func (p *planner) containsWritable(path string) bool {
	for _, w := range p.writable {
		if policy.Contains(path, w) {
			return true
		}
	}
	return false
}

func prepareTargets(mounts []plannedMount, links []plannedLink) error {
	for _, link := range links {
		if err := os.MkdirAll(filepath.Dir(link.Link), 0o755); err != nil {
			return err
		}
		if err := os.Symlink(link.Target, link.Link); err != nil {
			return fmt.Errorf("link %s: %w", link.Link, err)
		}
	}
	for _, mount := range mounts {
		parent := filepath.Dir(mount.Target)
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
		if mount.Overlay && mount.Source == mount.Target {
			// The target is created by the writable-root mount that will be
			// applied before this overlay.
			continue
		}
		switch mount.Kind {
		case "null-ro", "null-rw", "null-ro-noexec":
			info, err := os.Stat(mount.Source)
			if err != nil {
				return fmt.Errorf("mount source %s: %w", mount.Source, err)
			}
			if info.IsDir() {
				if err := os.MkdirAll(mount.Target, 0o755); err != nil {
					return err
				}
			} else {
				file, err := os.OpenFile(mount.Target, os.O_CREATE|os.O_WRONLY, 0o644)
				if err != nil {
					return fmt.Errorf("mount target %s: %w", mount.Target, err)
				}
				_ = file.Close()
			}
		case "devfs", "procfs", "tmpfs":
			if err := os.MkdirAll(mount.Target, 0o755); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown mount kind %q", mount.Kind)
		}
	}
	return nil
}

func (p *planner) addDeny(deny []policy.DenyEntry) error {
	for _, entry := range deny {
		info, err := os.Stat(entry.Path)
		if err != nil {
			// The path disappeared between the scan and this command; the
			// governance scan runs again next command.
			continue
		}
		rel, err := filepath.Rel(p.root, filepath.Clean(entry.Path))
		if err != nil {
			return fmt.Errorf("deny path %s: %w", entry.Path, err)
		}
		target := filepath.Join(p.jailRoot, rel)
		switch entry.Disposition {
		case policy.DispReadOnly:
			p.mounts = append(p.mounts, p.denyOverlay(entry.Path, target, "null-ro"))
		case policy.DispDenyExec:
			p.mounts = append(p.mounts, p.denyOverlay(entry.Path, target, "null-ro-noexec"))
		case policy.DispMask:
			if !info.IsDir() {
				return fmt.Errorf("freebsd jail cannot mask file %q; mask a directory instead", entry.Path)
			}
			p.mounts = append(p.mounts, plannedMount{Kind: "tmpfs", Source: "tmpfs", Target: target, Overlay: true})
		}
	}
	return nil
}

func (p *planner) denyOverlay(hostPath, target, kind string) plannedMount {
	for _, root := range p.writable {
		if policy.Contains(root, hostPath) {
			// The writable root is mounted as a unit. Mounting the host path
			// over its own rw view would deadlock; mounting the rw view over
			// itself makes the path read-only/exec-denied while preserving
			// the rest of the writable root.
			return plannedMount{Kind: kind, Source: target, Target: target, Overlay: true}
		}
	}
	return plannedMount{Kind: kind, Source: hostPath, Target: target, Overlay: true}
}

func applyMount(ctx context.Context, mount plannedMount) error {
	option := "ro"
	if mount.Kind == "null-rw" {
		option = "rw"
	} else if mount.Kind == "null-ro-noexec" {
		option = "ro,noexec"
	}
	switch mount.Kind {
	case "null-ro", "null-rw", "null-ro-noexec":
		return run(ctx, mountBin, "-t", "nullfs", "-o", option, mount.Source, mount.Target)
	case "devfs":
		return run(ctx, mountBin, "-t", "devfs", "devfs", mount.Target)
	case "procfs":
		return run(ctx, mountBin, "-t", "procfs", "procfs", mount.Target)
	case "tmpfs":
		return run(ctx, mountBin, "-t", "tmpfs", "tmpfs", mount.Target)
	default:
		return fmt.Errorf("unknown mount kind %q", mount.Kind)
	}
}

func unmountAll(mounts []plannedMount) {
	for i := len(mounts) - 1; i >= 0; i-- {
		_ = run(context.Background(), umountBin, "-f", mounts[i].Target)
	}
}

func jailName() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "mothx-" + hex.EncodeToString(buf), nil
}

func run(ctx context.Context, argv ...string) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		reason := strings.TrimSpace(string(out))
		if reason == "" {
			reason = err.Error()
		}
		return errors.New(reason)
	}
	return nil
}
