package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/startvibecoding/mothx-runner/internal/policy"
	"golang.org/x/sys/unix"
)

type readinessEndpoint struct {
	Socket   string `json:"socket"`
	UID      uint32 `json:"uid"`
	PID      int32  `json:"pid"`
	Instance string `json:"instance"`
}

type readinessConfig struct {
	Version int                `json:"version"`
	Target  string             `json:"target,omitempty"`
	Docker  *readinessEndpoint `json:"docker,omitempty"`
	Podman  *readinessEndpoint `json:"podman,omitempty"`
}

const managedReadinessVersion = 2

var readinessDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func parseReadinessConfig(data []byte, workspace string) (*readinessConfig, error) {
	var config readinessConfig
	if len(data) > 4096 || json.Unmarshal(data, &config) != nil || config.Version != 1 && config.Version != managedReadinessVersion || config.Docker == nil && config.Podman == nil {
		return nil, errReadinessTarget
	}
	if config.Version == 1 && config.Target != "" || config.Version == managedReadinessVersion && !readinessDigest.MatchString(config.Target) {
		return nil, errReadinessTarget
	}
	canonical, err := json.Marshal(config)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, data) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return nil, errReadinessTarget
	}
	for _, endpoint := range []*readinessEndpoint{config.Docker, config.Podman} {
		if endpoint == nil {
			continue
		}
		if !filepath.IsAbs(endpoint.Socket) || filepath.Clean(endpoint.Socket) != endpoint.Socket || strings.ContainsRune(endpoint.Socket, 0) || policy.Contains(workspace, endpoint.Socket) || endpoint.PID <= 0 || !readinessDigest.MatchString(endpoint.Instance) {
			return nil, errReadinessTarget
		}
	}
	return &config, nil
}

type readinessSnapshot struct {
	identity       string
	docker, podman *UnixReadinessProbe
}

func LoadExecReadiness(configPath, workspace string) (*ExecReadiness, error) {
	return loadExecReadiness(configPath, workspace, false)
}

func LoadManagedExecReadiness(configPath, workspace string) (*ExecReadiness, error) {
	return loadExecReadiness(configPath, workspace, true)
}

func installedReadiness(workspace string) (*ExecReadiness, error) {
	binary, err := os.Executable()
	if err != nil {
		return nil, errReadinessTarget
	}
	return LoadManagedExecReadiness(binary+".readiness.json", workspace)
}

func loadExecReadiness(configPath, workspace string, managedOnly bool) (*ExecReadiness, error) {
	snapshot, err := readinessConfiguration(configPath, workspace, managedOnly)
	if err != nil {
		return nil, errReadinessTarget
	}
	identity := snapshot.identity
	current := func() bool {
		live, err := readinessConfiguration(configPath, workspace, managedOnly)
		return err == nil && live.identity == identity
	}
	profile := &ExecReadiness{HostIdentity: identity, workspace: workspace}
	if snapshot.docker != nil {
		snapshot.docker.current = current
		profile.Docker = snapshot.docker.Check
	}
	if snapshot.podman != nil {
		snapshot.podman.current = current
		profile.Podman = snapshot.podman.Check
	}
	return profile, nil
}

func readinessWorkspace(configPath, workspace string) (*unix.Stat_t, error) {
	root, err := filepath.EvalSymlinks(workspace)
	if err != nil || root != workspace || !filepath.IsAbs(root) || root == "/" || policy.Contains(root, configPath) {
		return nil, errReadinessTarget
	}
	var directory unix.Stat_t
	if unix.Lstat(root, &directory) != nil || directory.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errReadinessTarget
	}
	return &directory, nil
}

func readinessConfiguration(configPath, workspace string, managedOnly bool) (*readinessSnapshot, error) {
	directory, err := readinessWorkspace(configPath, workspace)
	if err != nil {
		return nil, err
	}
	descriptor, fileID, err := openReadinessFile(configPath, unix.S_IFREG)
	if err != nil {
		return nil, errReadinessTarget
	}
	defer unix.Close(descriptor)
	file, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", descriptor))
	if err != nil {
		return nil, errReadinessTarget
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return nil, errReadinessTarget
	}
	config, err := parseReadinessConfig(data, workspace)
	if err != nil {
		return nil, err
	}
	if managedOnly && config.Version != managedReadinessVersion {
		return nil, errReadinessTarget
	}
	if config.Version == 1 {
		return config.snapshot(workspace, directory, fileID, data)
	}
	if !readinessLockMatches(file, data, true) {
		return nil, errReadinessTarget
	}
	snapshot, err := config.publicationTarget(workspace, directory)
	if err != nil || snapshot.identity != config.Target {
		return nil, errReadinessTarget
	}
	snapshot.identity = fmt.Sprintf("%x", sha256.Sum256([]byte("managed-v2:"+fileID+":"+config.Target)))
	return snapshot, nil
}

func (config readinessConfig) publicationTarget(workspace string, directory *unix.Stat_t) (*readinessSnapshot, error) {
	config.Target = ""
	data, err := json.Marshal(config)
	if err != nil {
		return nil, errReadinessTarget
	}
	return config.snapshot(workspace, directory, "", data)
}

func (config *readinessConfig) snapshot(workspace string, directory *unix.Stat_t, fileID string, data []byte) (*readinessSnapshot, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(bytes.TrimSpace(boot)) != 36 {
		return nil, errReadinessTarget
	}
	digest := sha256.New()
	fmt.Fprintf(digest, "readiness-v1:%s:%s:%d:%d:%q:%x", boot, fileID, directory.Dev, directory.Ino, workspace, sha256.Sum256(data))
	var snapshot readinessSnapshot
	for _, endpoint := range []*readinessEndpoint{config.Docker, config.Podman} {
		if endpoint == nil {
			continue
		}
		start, err := readinessProcessStart(endpoint.PID)
		if err != nil {
			return nil, errReadinessTarget
		}
		probe, err := NewUnixReadinessProbe(endpoint.Socket, endpoint.UID)
		if err != nil {
			return nil, errReadinessTarget
		}
		probe.peerPID = endpoint.PID
		fmt.Fprintf(digest, ":%d:%s", start, probe.identity)
		if endpoint == config.Docker {
			snapshot.docker = probe
		} else {
			snapshot.podman = probe
		}
	}
	snapshot.identity = fmt.Sprintf("%x", digest.Sum(nil))
	return &snapshot, nil
}

func readinessProcessStart(pid int32) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, errReadinessTarget
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return 0, errReadinessTarget
	}
	fields := bytes.Fields(data[end+1:])
	if len(fields) < 20 || string(fields[0]) == "Z" || string(fields[0]) == "X" {
		return 0, errReadinessTarget
	}
	return strconv.ParseUint(string(fields[19]), 10, 64)
}
