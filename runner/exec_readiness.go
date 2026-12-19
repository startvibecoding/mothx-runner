package runner

import (
	"context"
	"encoding/hex"
	"strings"
	"time"
)

const readinessOp = "readiness.v1"

type ReadinessStatus string

const (
	ServiceReady        ReadinessStatus = "ready"
	ServiceUnreachable  ReadinessStatus = "unreachable"
	ServiceAccessDenied ReadinessStatus = "access-denied"
	ServiceUnknown      ReadinessStatus = "unknown"
)

type ReadinessProbe func(context.Context) (ReadinessStatus, error)

type ExecReadiness struct {
	HostIdentity string
	Docker       ReadinessProbe
	Podman       ReadinessProbe
	workspace    string
}

func (profile ExecReadiness) valid(opts ExecServerOptions, backend string) bool {
	if profile.workspace != "" && profile.workspace != opts.Workspace {
		return false
	}
	if opts.binding == nil || opts.digest == "" || opts.Mode != ModeStandard || opts.ssh != nil || opts.resident != nil || backend != "bwrap" {
		return false
	}
	if profile.Docker == nil && profile.Podman == nil || len(profile.HostIdentity) != 64 || strings.ToLower(profile.HostIdentity) != profile.HostIdentity {
		return false
	}
	_, err := hex.DecodeString(profile.HostIdentity)
	return err == nil
}

func (profile ExecReadiness) capabilities() map[string]any {
	var queries []string
	if profile.Docker != nil {
		queries = append(queries, "docker."+readinessOp)
	}
	if profile.Podman != nil {
		queries = append(queries, "podman."+readinessOp)
	}
	return map[string]any{"hostIdentity": profile.HostIdentity, "queries": queries}
}

func (server *execServer) checkReadiness(ctx context.Context, request execRequest) (any, string) {
	profile := server.opts.Readiness
	if profile == nil || server.queriesStopped {
		return nil, "readiness_unavailable"
	}
	if request.HostIdentity != profile.HostIdentity {
		return nil, "wrong_host"
	}
	var probe ReadinessProbe
	switch request.Service {
	case "docker":
		probe = profile.Docker
	case "podman":
		probe = profile.Podman
	}
	if probe == nil {
		return nil, "service_unavailable"
	}
	if !server.workspaceValid() {
		return nil, "workspace_changed"
	}
	deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	done := make(chan ReadinessStatus, 1)
	go func() {
		if deadline.Err() != nil {
			return
		}
		status, err := probe(deadline)
		if err != nil {
			status = ""
		}
		done <- status
	}()
	var status ReadinessStatus
	select {
	case status = <-done:
	case <-deadline.Done():
	}
	if err := deadline.Err(); err != nil {
		server.queriesStopped = true
		if err == context.DeadlineExceeded {
			return nil, "readiness_timeout"
		}
		return nil, "readiness_canceled"
	}
	switch status {
	case ServiceReady, ServiceUnreachable, ServiceAccessDenied, ServiceUnknown:
		return map[string]ReadinessStatus{"status": status}, ""
	default:
		return nil, "readiness_failed"
	}
}
