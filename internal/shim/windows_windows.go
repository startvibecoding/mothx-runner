//go:build windows

package shim

// This file implements the Windows launcher used by the windows-token backend.
//
// The shim runs with the user's normal token. That is deliberate: it needs the
// normal token to change the workspace ACLs and to create a restricted token
// from its own primary token. It then starts the target suspended, assigns it
// to a Job Object and resumes it.
//
// Several platform facts here are marked "unverified" in the design document
// and must be confirmed by Windows CI before they are treated as settled:
//   - which groups may stay in the restricting list while PowerShell still
//     starts (logon SID + Everyone are kept provisionally);
//   - the default-DACL fix that lets a write-restricted token create stdio
//     pipes;
//   - propagation of the write ACE to pre-existing descendants.
//
// The mechanism is fail-closed: any failure before CreateProcessAsUser means
// the target never starts; any failure after it means the process is
// terminated and the command reports a launcher failure.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// Token access rights.
	tokenAssignPrimary = 0x0001
	tokenDuplicate     = 0x0002
	tokenQuery         = 0x0008
	tokenAdjustDefault = 0x0080

	// CreateRestrictedToken flags.
	disableMaxPrivilege = 0x1
	writeRestricted     = 0x8

	// Security info / object type.
	seFileObject            = 1
	daclSecurityInformation = 0x00000004

	// ACE constants.
	accessAllowedAceType = 0
	accessDeniedAceType  = 1
	aceSidOffset         = uintptr(8)

	noInheritance                  = 0x0
	objectInheritAce               = 0x01
	containerInheritAce            = 0x02
	subContainersAndObjectsInherit = objectInheritAce | containerInheritAce

	grantAccess = 1
	denyAccess  = 3

	trusteeIsSid     = 0
	trusteeIsUnknown = 0

	genericAll      = 0x10000000
	fileExecute     = 0x00000020
	fileWriteData   = 0x00000002
	fileAppendData  = 0x00000004
	fileWriteEA     = 0x00000010
	fileWriteAttrs  = 0x00000100
	deleteAccess    = 0x00010000
	fileDeleteChild = 0x00000040
	writeDac        = 0x00040000
	writeOwner      = 0x00080000
	allAccess       = 0xFFFFFFFF

	// readOnlyDenyMask uses specific file rights, never GENERIC_WRITE/
	// GENERIC_EXECUTE. Generic bits in an ACE are not reliably mapped by the
	// access check, which is how a governance write slipped through once.
	readOnlyDenyMask = fileWriteData | fileAppendData | fileWriteEA | fileWriteAttrs |
		deleteAccess | fileDeleteChild | writeDac | writeOwner
	denyExecMask = fileExecute
	// FILE_ALL_ACCESS is used only for the token default DACL (new objects
	// created by the child), never for existing workspace objects.
	fileAllAccess = 0x001F01FF
	// FILE_GENERIC_WRITE (0x120116) plus DELETE. The write grant deliberately
	// omits WRITE_DAC, WRITE_OWNER and FILE_DELETE_CHILD: the first two would
	// let the child rewrite the ACL boundary, and the last would let it delete
	// a read-only child through the parent even when the child denies DELETE.
	fileGenericWrite = 0x00120116
	writeGrantMask   = fileGenericWrite | deleteAccess

	seGroupIntegrity        = 0x00000020
	seGroupIntegrityEnabled = 0x00000040

	// Process creation.
	createSuspended          = 0x00000004
	createNewProcessGroup    = 0x00000200
	createUnicodeEnvironment = 0x00000400
	startfUseStdHandles      = 0x00000100
	duplicateSameAccess      = 0x0002
	infinite                 = 0xFFFFFFFF

	// Job Object.
	jobObjectExtendedLimitInformationClass = 9
	jobObjectLimitActiveProcess            = 0x00000008
	jobObjectLimitProcessTime              = 0x00000002
	jobObjectLimitProcessMemory            = 0x00000100
	jobObjectLimitKillOnJobClose           = 0x00002000

	// ACL propagation limit. The design accepts linear first-run cost; this
	// bounds a pathological tree instead of walking it forever.
	maxACLEntries = 200000
)

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procCreateRestrictedToken = modAdvapi32.NewProc("CreateRestrictedToken")
	procSetTokenInformation   = modAdvapi32.NewProc("SetTokenInformation")
	procGetAce                = modAdvapi32.NewProc("GetAce")
	procSetEntriesInAclW      = modAdvapi32.NewProc("SetEntriesInAclW")
	procGetNamedSecurityInfoW = modAdvapi32.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfoW = modAdvapi32.NewProc("SetNamedSecurityInfoW")
	procEqualSid              = modAdvapi32.NewProc("EqualSid")

	procCreateJobObjectW         = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = modKernel32.NewProc("TerminateJobObject")
	procResumeThread             = modKernel32.NewProc("ResumeThread")
	procTerminateProcess         = modKernel32.NewProc("TerminateProcess")
)

// Opaque Win32 types. Their layout is supplied by the OS; we only pass
// pointers around.
type winACL struct{}
type winSecurityDescriptor struct{}

type aceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type accessAllowedACE struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

type sidAndAttributes struct {
	Sid        *syscall.SID
	Attributes uint32
}

type tokenDefaultDACL struct {
	DefaultDacl *winACL
}

type tokenMandatoryLabel struct {
	Label sidAndAttributes
}

// tokenGroups mirrors TOKEN_GROUPS. GroupCount is followed by an array.
type tokenGroups struct {
	GroupCount uint32
	Groups     [1]sidAndAttributes
}

type trusteeW struct {
	MultipleTrustee          *trusteeW
	MultipleTrusteeOperation uint32
	TrusteeForm              uint32
	TrusteeType              uint32
	_                        uint32
	Name                     uintptr // LPWSTR or PSID, depending on TrusteeForm
}

type explicitAccessW struct {
	AccessPermissions uint32
	AccessMode        uint32
	Inheritance       uint32
	Trustee           trusteeW
}

type jobBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobExtendedLimitInformation struct {
	BasicLimitInformation jobBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func runWindows(spec Spec, argv []string, env []string) (int, error) {
	if err := spec.Validate(); err != nil {
		return 0, err
	}
	if spec.Landlock != nil {
		return 0, errors.New("landlock is not available on windows")
	}
	if spec.Windows == nil {
		if len(spec.RLimits) == 0 {
			return runPlain(argv, env)
		}
		// Limits still need a Job Object even without a token restriction:
		// the none backend is not a security boundary, but its resource
		// limits and tree containment are real.
		limits, err := jobLimits(nil, spec.RLimits)
		if err != nil {
			return 0, err
		}
		return launchProcess(0, false, limits, argv, env)
	}
	if len(argv) == 0 {
		return 0, errors.New("empty target argv")
	}

	// The current process token is the source for the restricted token and
	// for the ACL changes. ACLs are applied first so a failure leaves no
	// half-launched child.
	original, err := openProcessToken()
	if err != nil {
		return 0, fmt.Errorf("open process token: %w", err)
	}
	defer original.Close()

	sids := &sidAllocator{}
	defer sids.release()

	logon, err := tokenLogonSID(original, sids)
	if err != nil {
		return 0, fmt.Errorf("logon SID: %w", err)
	}
	everyone, err := sids.fromString("S-1-1-0")
	if err != nil {
		return 0, fmt.Errorf("Everyone SID: %w", err)
	}

	var writeSIDs []*syscall.SID
	for _, root := range spec.Windows.WriteRoots {
		sid, err := sids.fromString(root.SID)
		if err != nil {
			return 0, fmt.Errorf("write root %s: %w", root.Path, err)
		}
		writeSIDs = append(writeSIDs, sid)
		if err := ensureWriteGrant(root.Path, sid); err != nil {
			return 0, fmt.Errorf("grant %s: %w", root.Path, err)
		}
	}

	if err := applyDenies(spec.Windows, everyone); err != nil {
		return 0, err
	}

	restricted := append([]*syscall.SID{logon, everyone}, writeSIDs...)
	token, err := createRestrictedToken(original, restricted)
	if err != nil {
		return 0, fmt.Errorf("create restricted token: %w", err)
	}
	defer token.Close()

	if err := setIntegrity(token, spec.Windows.Integrity); err != nil {
		return 0, fmt.Errorf("set integrity: %w", err)
	}
	if err := setDefaultDACL(token, writeSIDs); err != nil {
		return 0, fmt.Errorf("set default DACL: %w", err)
	}

	limits, err := jobLimits(spec.Windows, spec.RLimits)
	if err != nil {
		return 0, err
	}
	return launchProcess(token, true, limits, argv, env)
}

// runPlain is the no-restriction path. The shim is normally only invoked when
// there is a spec, but an empty spec must still behave.
func runPlain(argv []string, env []string) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("empty target argv")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 0, err
}

func openProcessToken() (syscall.Token, error) {
	cur, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(cur, tokenQuery|tokenDuplicate|tokenAssignPrimary|tokenAdjustDefault, &token); err != nil {
		return 0, err
	}
	return token, nil
}

// sidAllocator keeps the SIDs returned by syscall.StringToSid alive for the
// duration of the launch. StringToSid returns a pointer into a Go allocation,
// not LocalAlloc memory, so calling LocalFree on it corrupts the heap.
type sidAllocator struct {
	sids []*syscall.SID
}

func (a *sidAllocator) fromString(s string) (*syscall.SID, error) {
	sid, err := syscall.StringToSid(s)
	if err != nil {
		return nil, err
	}
	a.sids = append(a.sids, sid)
	return sid, nil
}

func (a *sidAllocator) release() {
	runtime.KeepAlive(a.sids)
	a.sids = nil
}

func tokenLogonSID(token syscall.Token, alloc *sidAllocator) (*syscall.SID, error) {
	var n uint32
	if err := syscall.GetTokenInformation(token, syscall.TokenLogonSid, nil, 0, &n); err != nil && err != syscall.ERROR_INSUFFICIENT_BUFFER {
		return nil, err
	}
	if n == 0 {
		return nil, errors.New("token has no logon SID buffer")
	}
	buf := make([]byte, n)
	if err := syscall.GetTokenInformation(token, syscall.TokenLogonSid, &buf[0], uint32(len(buf)), &n); err != nil {
		return nil, err
	}
	groups := (*tokenGroups)(unsafe.Pointer(&buf[0]))
	if groups.GroupCount == 0 || groups.Groups[0].Sid == nil {
		return nil, errors.New("token logon SID is empty")
	}
	var str *uint16
	if err := syscall.ConvertSidToStringSid(groups.Groups[0].Sid, &str); err != nil {
		return nil, err
	}
	text := syscall.UTF16ToString((*[4096]uint16)(unsafe.Pointer(str))[:])
	_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(str)))
	runtime.KeepAlive(buf)
	return alloc.fromString(text)
}

func createRestrictedToken(original syscall.Token, restricted []*syscall.SID) (syscall.Token, error) {
	if len(restricted) == 0 {
		return 0, errors.New("a write-restricted token needs at least one restricting SID")
	}
	attrs := make([]sidAndAttributes, len(restricted))
	for i, sid := range restricted {
		attrs[i] = sidAndAttributes{Sid: sid}
	}
	var token syscall.Token
	r1, _, err := procCreateRestrictedToken.Call(
		uintptr(original),
		disableMaxPrivilege|writeRestricted,
		0, 0, // no SIDs disabled
		0, 0, // DISABLE_MAX_PRIVILEGE removes the privileges
		uintptr(len(attrs)), uintptr(unsafe.Pointer(&attrs[0])),
		uintptr(unsafe.Pointer(&token)),
	)
	runtime.KeepAlive(attrs)
	if r1 == 0 {
		return 0, winError(err, "CreateRestrictedToken")
	}
	return token, nil
}

func setIntegrity(token syscall.Token, level string) error {
	if level == "" {
		// The default is medium (no change). Lowering integrity is opt-in
		// because it blocks writes to pre-existing medium-integrity files.
		level = "medium"
	}
	var sidText string
	switch level {
	case "low":
		sidText = "S-1-16-4096"
	case "untrusted":
		sidText = "S-1-16-0"
	case "medium":
		return nil
	default:
		return fmt.Errorf("unknown integrity level %q", level)
	}
	sid, err := syscall.StringToSid(sidText)
	if err != nil {
		return err
	}
	// StringToSid returns Go-managed memory; it must not be passed to
	// LocalFree.
	runtime.KeepAlive(sid)

	label := tokenMandatoryLabel{
		Label: sidAndAttributes{Sid: sid, Attributes: seGroupIntegrity | seGroupIntegrityEnabled},
	}
	size := uint32(unsafe.Sizeof(label)) + syscall.GetLengthSid(sid)
	r1, _, callErr := procSetTokenInformation.Call(
		uintptr(token),
		uintptr(syscall.TokenIntegrityLevel),
		uintptr(unsafe.Pointer(&label)),
		uintptr(size),
	)
	runtime.KeepAlive(label)
	if r1 == 0 {
		return winError(callErr, "SetTokenInformation(TokenIntegrityLevel)")
	}
	return nil
}

func setDefaultDACL(token syscall.Token, writeSIDs []*syscall.SID) error {
	if len(writeSIDs) == 0 {
		return nil
	}
	var n uint32
	if err := syscall.GetTokenInformation(token, syscall.TokenDefaultDacl, nil, 0, &n); err != nil && err != syscall.ERROR_INSUFFICIENT_BUFFER {
		return err
	}
	if n == 0 {
		return nil
	}
	buf := make([]byte, n)
	if err := syscall.GetTokenInformation(token, syscall.TokenDefaultDacl, &buf[0], uint32(len(buf)), &n); err != nil {
		return err
	}
	current := (*tokenDefaultDACL)(unsafe.Pointer(&buf[0]))
	if current.DefaultDacl == nil {
		// A null DACL grants full access; replacing it would narrow the
		// default and break object creation for no security gain.
		runtime.KeepAlive(buf)
		return nil
	}

	entries := make([]explicitAccessW, len(writeSIDs))
	for i, sid := range writeSIDs {
		entries[i] = explicitAccessW{
			AccessPermissions: fileAllAccess,
			AccessMode:        grantAccess,
			Inheritance:       noInheritance,
			Trustee: trusteeW{
				TrusteeForm: trusteeIsSid,
				TrusteeType: trusteeIsUnknown,
				Name:        uintptr(unsafe.Pointer(sid)),
			},
		}
	}
	var merged *winACL
	rc, _, _ := procSetEntriesInAclW.Call(
		uintptr(len(entries)),
		uintptr(unsafe.Pointer(&entries[0])),
		uintptr(unsafe.Pointer(current.DefaultDacl)),
		uintptr(unsafe.Pointer(&merged)),
	)
	runtime.KeepAlive(entries)
	runtime.KeepAlive(buf)
	if rc != 0 {
		return syscall.Errno(rc)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(merged))) }()

	info := tokenDefaultDACL{DefaultDacl: merged}
	r1, _, callErr := procSetTokenInformation.Call(
		uintptr(token),
		uintptr(syscall.TokenDefaultDacl),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	runtime.KeepAlive(info)
	if r1 == 0 {
		return winError(callErr, "SetTokenInformation(TokenDefaultDacl)")
	}
	return nil
}

// ensureWriteGrant makes the deterministic write SID effective for the whole
// subtree. It is idempotent: when the root already carries the ACE, the walk
// is skipped and new descendants inherit the ACE.
func ensureWriteGrant(root string, sid *syscall.SID) error {
	if _, err := os.Lstat(root); err != nil {
		return err
	}
	has, err := hasACE(root, sid, accessAllowedAceType, 0)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	return applyTree(root, sid, grantAccess, writeGrantMask, accessAllowedAceType)
}

func applyDenies(spec *WindowsSpec, denySID *syscall.SID) error {
	type rule struct {
		paths []string
		mask  uint32
	}
	rules := []rule{
		{spec.ReadOnly, readOnlyDenyMask},
		{spec.Mask, allAccess},
		{spec.DenyExec, denyExecMask},
	}
	for _, rule := range rules {
		for _, path := range rule.paths {
			if _, err := os.Lstat(path); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					// The backend reports the absent carve-out as a gap.
					continue
				}
				return err
			}
			if err := applyTree(path, denySID, denyAccess, rule.mask, accessDeniedAceType); err != nil {
				return fmt.Errorf("deny %s: %w", path, err)
			}
		}
	}
	return nil
}

// applyTree merges one allowance/denial ACE into the DACL of path and every
// existing descendant. Directories receive inheritance flags so future files
// are covered without a second walk. Symlinks and reparse points are not
// followed.
func applyTree(root string, sid *syscall.SID, mode uint32, mask uint32, aceType byte) error {
	count := 0
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if isAccessDenied(err) {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return err
		}
		info, err := d.Info()
		if err != nil {
			if isAccessDenied(err) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return err
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		count++
		if count > maxACLEntries {
			return fmt.Errorf("ACL propagation exceeded %d entries under %s", maxACLEntries, root)
		}
		if err := applyOneACE(path, sid, mode, mask, d.IsDir(), aceType); err != nil {
			if isAccessDenied(err) {
				// A path already carrying our deny ACE can deny READ_CONTROL/
				// WRITE_DAC to the shim itself. The protection is already in
				// place; there is nothing to update.
				return nil
			}
			return err
		}
		return nil
	})
}

func applyOneACE(path string, sid *syscall.SID, mode uint32, mask uint32, inherit bool, aceType byte) error {
	has, err := hasACE(path, sid, aceType, mask)
	if err != nil {
		return err
	}
	if has {
		return nil
	}

	flags := uint32(noInheritance)
	if inherit {
		flags = subContainersAndObjectsInherit
	}
	ea := explicitAccessW{
		AccessPermissions: mask,
		AccessMode:        mode,
		Inheritance:       flags,
		Trustee: trusteeW{
			TrusteeForm: trusteeIsSid,
			TrusteeType: trusteeIsUnknown,
			Name:        uintptr(unsafe.Pointer(sid)),
		},
	}
	name, err := syscall.UTF16PtrFromString(longPath(path))
	if err != nil {
		return err
	}

	var dacl *winACL
	var sd *winSecurityDescriptor
	rc, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(name)),
		seFileObject,
		daclSecurityInformation,
		0, 0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	runtime.KeepAlive(name)
	if rc != 0 {
		return fmt.Errorf("GetNamedSecurityInfo: %w", syscall.Errno(rc))
	}
	defer func() {
		if sd != nil {
			_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(sd)))
		}
	}()
	if dacl == nil {
		// A null DACL grants full access to everyone, which already includes
		// the write SID. Do not replace it with a narrower DACL.
		return nil
	}

	var merged *winACL
	rc, _, _ = procSetEntriesInAclW.Call(
		1,
		uintptr(unsafe.Pointer(&ea)),
		uintptr(unsafe.Pointer(dacl)),
		uintptr(unsafe.Pointer(&merged)),
	)
	runtime.KeepAlive(ea)
	runtime.KeepAlive(sd)
	if rc != 0 {
		return fmt.Errorf("SetEntriesInAcl: %w", syscall.Errno(rc))
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(merged))) }()

	rc, _, _ = procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(name)),
		seFileObject,
		daclSecurityInformation,
		0, 0,
		uintptr(unsafe.Pointer(merged)),
		0,
	)
	if rc != 0 {
		return fmt.Errorf("SetNamedSecurityInfo: %w", syscall.Errno(rc))
	}
	return nil
}

func hasACE(path string, sid *syscall.SID, aceType byte, mask uint32) (bool, error) {
	name, err := syscall.UTF16PtrFromString(longPath(path))
	if err != nil {
		return false, err
	}
	var dacl *winACL
	var sd *winSecurityDescriptor
	rc, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(name)),
		seFileObject,
		daclSecurityInformation,
		0, 0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	runtime.KeepAlive(name)
	if rc != 0 {
		return false, fmt.Errorf("GetNamedSecurityInfo: %w", syscall.Errno(rc))
	}
	defer func() {
		if sd != nil {
			_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(sd)))
		}
	}()
	if dacl == nil {
		return false, nil
	}
	for i := uint32(0); ; i++ {
		var ace *byte
		r1, _, _ := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if r1 == 0 {
			break
		}
		hdr := (*aceHeader)(unsafe.Pointer(ace))
		if hdr.AceType != aceType {
			continue
		}
		if mask != 0 {
			aceMask := (*accessAllowedACE)(unsafe.Pointer(ace)).Mask
			if aceMask&mask != mask {
				continue
			}
		}
		var aceSID *syscall.SID
		if sid != nil {
			aceSID = (*syscall.SID)(unsafe.Pointer(uintptr(unsafe.Pointer(ace)) + aceSidOffset))
		}
		if sid == nil {
			return true, nil
		}
		r1, _, _ = procEqualSid.Call(uintptr(unsafe.Pointer(aceSID)), uintptr(unsafe.Pointer(sid)))
		if r1 != 0 {
			return true, nil
		}
	}
	runtime.KeepAlive(sd)
	return false, nil
}

func jobLimits(spec *WindowsSpec, rlimits []RLimit) (jobExtendedLimitInformation, error) {
	var info jobExtendedLimitInformation
	flags := uint32(jobObjectLimitKillOnJobClose)
	if spec != nil {
		if spec.MaxProcs > 0 {
			info.BasicLimitInformation.ActiveProcessLimit = spec.MaxProcs
			flags |= jobObjectLimitActiveProcess
		}
		if spec.MemoryBytes > 0 {
			info.ProcessMemoryLimit = uintptr(spec.MemoryBytes)
			flags |= jobObjectLimitProcessMemory
		}
		if spec.CPUSeconds > 0 {
			info.BasicLimitInformation.PerProcessUserTimeLimit = int64(spec.CPUSeconds) * 10_000_000
			flags |= jobObjectLimitProcessTime
		}
	}
	for _, limit := range rlimits {
		value := limit.Soft
		if value == 0 {
			value = limit.Hard
		}
		switch limit.Resource {
		case "nproc":
			info.BasicLimitInformation.ActiveProcessLimit = uint32(value)
			flags |= jobObjectLimitActiveProcess
		case "as":
			info.ProcessMemoryLimit = uintptr(value)
			flags |= jobObjectLimitProcessMemory
		case "cpu":
			info.BasicLimitInformation.PerProcessUserTimeLimit = int64(value) * 10_000_000
			flags |= jobObjectLimitProcessTime
		case "nofile", "fsize", "core":
			return info, fmt.Errorf("resource limit %q has no Job Object equivalent on windows", limit.Resource)
		default:
			return info, fmt.Errorf("unknown resource limit %q", limit.Resource)
		}
	}
	info.BasicLimitInformation.LimitFlags = flags
	return info, nil
}

func launchProcess(token syscall.Token, useToken bool, limits jobExtendedLimitInformation, argv []string, env []string) (int, error) {
	job, err := createJob(limits)
	if err != nil {
		return 0, err
	}
	defer func() { _ = syscall.CloseHandle(job) }()

	exe, err := exec.LookPath(argv[0])
	if err != nil {
		return 0, fmt.Errorf("resolve %s: %w", argv[0], err)
	}
	appName, err := syscall.UTF16PtrFromString(longPath(exe))
	if err != nil {
		return 0, err
	}
	cmdLine, err := syscall.UTF16PtrFromString(commandLine(argv))
	if err != nil {
		return 0, err
	}
	envBlock, err := utf16EnvBlock(env)
	if err != nil {
		return 0, err
	}

	stdio, cleanup, err := duplicateStdHandles()
	if err != nil {
		return 0, err
	}
	defer cleanup()

	si := syscall.StartupInfo{
		Cb:        uint32(unsafe.Sizeof(syscall.StartupInfo{})),
		Flags:     startfUseStdHandles,
		StdInput:  stdio[0],
		StdOutput: stdio[1],
		StdErr:    stdio[2],
	}
	var pi syscall.ProcessInformation
	flags := uint32(createSuspended | createNewProcessGroup | createUnicodeEnvironment)
	var createErr error
	if useToken {
		createErr = syscall.CreateProcessAsUser(token, appName, cmdLine, nil, nil, true, flags, &envBlock[0], nil, &si, &pi)
	} else {
		createErr = syscall.CreateProcess(appName, cmdLine, nil, nil, true, flags, &envBlock[0], nil, &si, &pi)
	}
	if createErr != nil {
		return 0, fmt.Errorf("CreateProcess: %w", createErr)
	}
	defer func() {
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
	}()
	runtime.KeepAlive(appName)
	runtime.KeepAlive(cmdLine)
	runtime.KeepAlive(envBlock)

	if err := assignToJob(job, pi.Process); err != nil {
		_, _, _ = procTerminateProcess.Call(uintptr(pi.Process), 1)
		return 0, err
	}
	if err := resumeThread(pi.Thread); err != nil {
		_, _, _ = procTerminateProcess.Call(uintptr(pi.Process), 1)
		return 0, err
	}

	if _, err := syscall.WaitForSingleObject(pi.Process, infinite); err != nil {
		return 0, fmt.Errorf("wait: %w", err)
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(pi.Process, &code); err != nil {
		return 0, fmt.Errorf("exit code: %w", err)
	}
	// Kill any descendants still in the job; the renderer does not need
	// them once the target has exited.
	_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
	return int(code), nil
}

func createJob(info jobExtendedLimitInformation) (syscall.Handle, error) {
	r1, _, err := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return 0, winError(err, "CreateJobObject")
	}
	job := syscall.Handle(r1)
	r1, _, err = procSetInformationJobObject.Call(
		uintptr(job),
		jobObjectExtendedLimitInformationClass,
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	runtime.KeepAlive(info)
	if r1 == 0 {
		_ = syscall.CloseHandle(job)
		return 0, winError(err, "SetInformationJobObject")
	}
	return job, nil
}

func assignToJob(job syscall.Handle, process syscall.Handle) error {
	r1, _, err := procAssignProcessToJobObject.Call(uintptr(job), uintptr(process))
	if r1 == 0 {
		return winError(err, "AssignProcessToJobObject")
	}
	return nil
}

func resumeThread(thread syscall.Handle) error {
	r1, _, err := procResumeThread.Call(uintptr(thread))
	if r1 == 0xFFFFFFFF {
		return winError(err, "ResumeThread")
	}
	return nil
}

func duplicateStdHandles() ([3]syscall.Handle, func(), error) {
	var handles [3]syscall.Handle
	var closers []syscall.Handle
	cleanup := func() {
		for _, h := range closers {
			_ = syscall.CloseHandle(h)
		}
	}
	cur, err := syscall.GetCurrentProcess()
	if err != nil {
		return handles, cleanup, err
	}
	for i, n := range []int{-10, -11, -12} {
		h, err := syscall.GetStdHandle(n)
		if err != nil || h == 0 {
			return handles, cleanup, fmt.Errorf("get std handle %d: %w", n, err)
		}
		var dup syscall.Handle
		if err := syscall.DuplicateHandle(cur, h, cur, &dup, 0, true, duplicateSameAccess); err != nil {
			return handles, cleanup, fmt.Errorf("duplicate std handle %d: %w", n, err)
		}
		handles[i] = dup
		closers = append(closers, dup)
	}
	return handles, cleanup, nil
}

func commandLine(argv []string) string {
	var b strings.Builder
	for i, arg := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(syscall.EscapeArg(arg))
	}
	return b.String()
}

func utf16EnvBlock(env []string) ([]uint16, error) {
	var buf []uint16
	for _, entry := range env {
		u, err := syscall.UTF16FromString(entry)
		if err != nil {
			return nil, fmt.Errorf("environment entry %q: %w", entry, err)
		}
		buf = append(buf, u...)
	}
	buf = append(buf, 0)
	return buf, nil
}

func longPath(path string) string {
	if strings.HasPrefix(path, `\\?\`) {
		return path
	}
	if len(path) < 248 {
		return path
	}
	if strings.HasPrefix(path, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(path, `\\`)
	}
	return `\\?\` + path
}

func isAccessDenied(err error) bool {
	return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, os.ErrPermission)
}

func winError(err error, op string) error {
	if err != nil && !errors.Is(err, syscall.Errno(0)) {
		return fmt.Errorf("%s: %w", op, err)
	}
	return fmt.Errorf("%s failed", op)
}
