package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	Docker  *readinessEndpoint `json:"docker,omitempty"`
	Podman  *readinessEndpoint `json:"podman,omitempty"`
}

type readinessSnapshot struct {
	identity       string
	docker, podman *UnixReadinessProbe
}

func LoadExecReadiness(configPath, workspace string) (*ExecReadiness, error) {
	snapshot, err := readinessConfiguration(configPath, workspace)
	if err != nil {
		return nil, errReadinessTarget
	}
	identity := snapshot.identity
	current := func() bool {
		live, err := readinessConfiguration(configPath, workspace)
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

func readinessConfiguration(configPath, workspace string) (*readinessSnapshot, error) {
	root, err := filepath.EvalSymlinks(workspace)
	if err != nil || root != workspace || !filepath.IsAbs(root) || root == "/" || policy.Contains(root, configPath) {
		return nil, errReadinessTarget
	}
	var directory unix.Stat_t
	if unix.Lstat(root, &directory) != nil || directory.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errReadinessTarget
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
	var config readinessConfig
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &config) != nil || config.Version != 1 || config.Docker == nil && config.Podman == nil {
		return nil, errReadinessTarget
	}
	canonical, err := json.Marshal(config)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, data) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return nil, errReadinessTarget
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(bytes.TrimSpace(boot)) != 36 {
		return nil, errReadinessTarget
	}
	digest := sha256.New()
	fmt.Fprintf(digest, "readiness-v1:%s:%s:%d:%d:%q:%x", boot, fileID, directory.Dev, directory.Ino, root, sha256.Sum256(data))
	var snapshot readinessSnapshot
	for _, endpoint := range []*readinessEndpoint{config.Docker, config.Podman} {
		if endpoint == nil {
			continue
		}
		if policy.Contains(root, endpoint.Socket) || endpoint.PID <= 0 || len(endpoint.Instance) != 64 || strings.ToLower(endpoint.Instance) != endpoint.Instance {
			return nil, errReadinessTarget
		}
		if _, err := hex.DecodeString(endpoint.Instance); err != nil {
			return nil, errReadinessTarget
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
