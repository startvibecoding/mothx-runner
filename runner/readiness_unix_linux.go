package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pingRequest       = "GET /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	pingResponseLimit = 8 << 10
	pingBodyLimit     = 64
)

var (
	errReadinessTarget   = errors.New("invalid or changed readiness endpoint")
	errReadinessResponse = errors.New("invalid readiness response")
)

type UnixReadinessProbe struct {
	path     string
	peerUID  uint32
	identity string
	peerPID  int32
	current  func() bool
}

func NewUnixReadinessProbe(path string, peerUID uint32) (*UnixReadinessProbe, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errReadinessTarget
	}
	probe := &UnixReadinessProbe{path: path, peerUID: peerUID}
	descriptor, identity, err := probe.open()
	if err != nil {
		return nil, errReadinessTarget
	}
	unix.Close(descriptor)
	probe.identity = identity
	return probe, nil
}

func (probe *UnixReadinessProbe) Identity() string { return probe.identity }

func (probe *UnixReadinessProbe) open() (int, string, error) {
	descriptor, fileID, err := openReadinessFile(probe.path, unix.S_IFSOCK)
	if err != nil {
		return -1, "", err
	}
	identity := sha256.New()
	fmt.Fprintf(identity, "unix-ping-v1:%d:%s", probe.peerUID, fileID)
	return descriptor, fmt.Sprintf("%x", identity.Sum(nil)), nil
}

func (probe *UnixReadinessProbe) Check(parent context.Context) (ReadinessStatus, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if probe.current != nil && !probe.current() {
		return "", errReadinessTarget
	}
	descriptor, identity, err := probe.open()
	if err != nil {
		return pingConnectError(ctx, err)
	}
	defer unix.Close(descriptor)
	if identity != probe.identity {
		return "", errReadinessTarget
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d", descriptor))
	if err != nil {
		return pingConnectError(ctx, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if !probe.matchesPeer(conn.(*net.UnixConn)) || probe.current != nil && !probe.current() {
		return "", errReadinessTarget
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	status, err := exchangePing(conn)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if probe.current != nil && !probe.current() {
		return "", errReadinessTarget
	}
	return status, err
}

func pingConnectError(ctx context.Context, err error) (ReadinessStatus, error) {
	switch {
	case ctx.Err() != nil:
		return "", ctx.Err()
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ECONNREFUSED):
		return ServiceUnreachable, nil
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return ServiceAccessDenied, nil
	default:
		return "", errReadinessTarget
	}
}

func (probe *UnixReadinessProbe) matchesPeer(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	err = raw.Control(func(descriptor uintptr) {
		peer, _ = unix.GetsockoptUcred(int(descriptor), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && peer != nil && peer.Uid == probe.peerUID && (probe.peerPID == 0 || peer.Pid == probe.peerPID)
}

func exchangePing(conn io.ReadWriter) (ReadinessStatus, error) {
	if count, err := io.WriteString(conn, pingRequest); err != nil || count != len(pingRequest) {
		return "", errReadinessResponse
	}
	data, err := io.ReadAll(io.LimitReader(conn, pingResponseLimit+1))
	if err != nil || len(data) > pingResponseLimit {
		return "", errReadinessResponse
	}
	reader := bufio.NewReader(bytes.NewReader(data))
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return "", errReadinessResponse
	}
	defer response.Body.Close()
	if response.ProtoMajor != 1 || response.ProtoMinor > 1 || response.StatusCode < 200 || response.StatusCode > 599 || response.ContentLength > pingBodyLimit || len(response.Header.Values("Content-Encoding")) != 0 {
		return "", errReadinessResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, pingBodyLimit+1))
	if err != nil || len(body) > pingBodyLimit {
		return "", errReadinessResponse
	}
	if _, err := reader.Peek(1); err != io.EOF {
		return "", errReadinessResponse
	}
	switch response.StatusCode {
	case http.StatusOK:
		if string(body) == "OK" {
			return ServiceReady, nil
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		return ServiceAccessDenied, nil
	}
	return ServiceUnknown, nil
}
