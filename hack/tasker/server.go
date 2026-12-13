package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// serverConfig is the set of knobs the serve command exposes. Zero values are
// filled in by newServer so tests can set only what they care about.
type serverConfig struct {
	Listen         string
	Token          string
	Workdir        string
	Runner         string
	Source         string
	AllowExec      bool
	MaxOutputBytes int64
	MaxUploadBytes int64
	MaxConcurrent  int
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	TLSCert        string
	TLSKey         string
}

type server struct {
	cfg  serverConfig
	sem  chan struct{}
	logw io.Writer
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func apiErr(status int, format string, args ...any) *apiError {
	return &apiError{status: status, msg: fmt.Sprintf(format, args...)}
}

func cmdServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfg serverConfig
	var token string
	fs.StringVar(&cfg.Listen, "listen", "127.0.0.1:8765", "TCP address to listen on (loopback by default)")
	fs.StringVar(&token, "token", os.Getenv("MOTHX_TASKER_TOKEN"), "bearer token; required (or $MOTHX_TASKER_TOKEN)")
	fs.StringVar(&cfg.Workdir, "workdir", defaultWorkdir(), "directory for uploaded binaries and task cwd")
	fs.StringVar(&cfg.Runner, "runner", "", "path to mothx-runner (default: <workdir>/bin/mothx-runner[.exe], else PATH)")
	fs.StringVar(&cfg.Source, "source", "", "Go checkout used by gotest/build/vet (must contain go.mod)")
	fs.BoolVar(&cfg.AllowExec, "allow-exec", false, "enable the exec task (arbitrary argv, never through a shell)")
	fs.Int64Var(&cfg.MaxOutputBytes, "max-output", 4<<20, "per-stream output cap in bytes")
	fs.Int64Var(&cfg.MaxUploadBytes, "max-upload", 256<<20, "maximum upload size in bytes")
	fs.IntVar(&cfg.MaxConcurrent, "max-concurrent", 4, "maximum tasks running at once")
	fs.DurationVar(&cfg.DefaultTimeout, "timeout", 10*time.Minute, "default per-task deadline")
	fs.DurationVar(&cfg.MaxTimeout, "max-timeout", time.Hour, "hard cap a client may request via timeoutSeconds")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "TLS certificate file (both cert and key are required)")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "TLS key file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintf(stderr, "mothx-tasker: unexpected arguments: %v\n", fs.Args())
		return exitUsage
	}

	cfg.Token = token
	if cfg.Token == "" {
		fmt.Fprintln(stderr, "mothx-tasker: --token (or MOTHX_TASKER_TOKEN) is required")
		return exitTasker
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		fmt.Fprintln(stderr, "mothx-tasker: --tls-cert and --tls-key must be given together")
		return exitTasker
	}

	srv, err := newServer(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: %v\n", err)
		return exitTasker
	}
	srv.logw = stderr

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintf(stderr, "mothx-tasker: listen %s: %v\n", cfg.Listen, err)
		return exitTasker
	}

	if !isLoopbackHost(ln.Addr().String()) && cfg.TLSCert == "" {
		fmt.Fprintln(stderr, "mothx-tasker: warning: listening on a non-loopback address without TLS; prefer an SSH tunnel (ssh -L 8765:127.0.0.1:8765 user@windows-host)")
	}
	fmt.Fprintf(stderr, "mothx-tasker %s listening on %s (workdir=%s runner=%s source=%s allowExec=%v)\n",
		taskerVersion, ln.Addr(), srv.cfg.Workdir, srv.runnerPath(), displayOr(srv.cfg.Source, "-"), srv.cfg.AllowExec)

	httpSrv := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	var serveErr error
	if cfg.TLSCert != "" {
		serveErr = httpSrv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
	} else {
		serveErr = httpSrv.Serve(ln)
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "mothx-tasker: serve: %v\n", serveErr)
		return exitTasker
	}
	return exitOK
}

func newServer(cfg serverConfig) (*server, error) {
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("token must not be empty")
	}
	if cfg.Workdir == "" {
		return nil, errors.New("workdir must not be empty")
	}
	abs, err := filepath.Abs(cfg.Workdir)
	if err != nil {
		return nil, fmt.Errorf("resolve workdir: %w", err)
	}
	cfg.Workdir = abs
	if cfg.Source != "" {
		srcAbs, err := filepath.Abs(cfg.Source)
		if err != nil {
			return nil, fmt.Errorf("resolve source: %w", err)
		}
		cfg.Source = srcAbs
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = 4 << 20
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = 256 << 20
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 4
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = 10 * time.Minute
	}
	if cfg.MaxTimeout <= 0 {
		cfg.MaxTimeout = time.Hour
	}
	if cfg.DefaultTimeout > cfg.MaxTimeout {
		cfg.DefaultTimeout = cfg.MaxTimeout
	}
	if err := os.MkdirAll(filepath.Join(cfg.Workdir, "bin"), 0o755); err != nil {
		return nil, fmt.Errorf("create workdir: %w", err)
	}
	return &server{
		cfg:  cfg,
		sem:  make(chan struct{}, cfg.MaxConcurrent),
		logw: io.Discard,
	}, nil
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.auth(s.handleHealth))
	mux.HandleFunc("GET /v1/tasks", s.auth(s.handleTasks))
	mux.HandleFunc("POST /v1/run", s.auth(s.handleRun))
	mux.HandleFunc("PUT /v1/file", s.auth(s.handleUpload))
	return mux
}

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !tokenEqual(bearerToken(r), s.cfg.Token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mothx-tasker"`)
			writeError(w, http.StatusUnauthorized, "missing or invalid token")
			return
		}
		next(w, r)
	}
}

func bearerToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		const prefix = "Bearer "
		if strings.HasPrefix(h, prefix) {
			return strings.TrimSpace(h[len(prefix):])
		}
	}
	return r.Header.Get("X-Mothx-Token")
}

func tokenEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": taskerVersion,
		"goos":    runtime.GOOS,
		"goarch":  runtime.GOARCH,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *server) handleTasks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, tasksResponse{
		Tasks:     taskNames(),
		AllowExec: s.cfg.AllowExec,
		Runner:    s.runnerPath(),
		Source:    s.cfg.Source,
		Workdir:   s.cfg.Workdir,
	})
}

func (s *server) handleRun(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req RunRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "decode request: %v", err)
		return
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		writeError(w, http.StatusTooManyRequests, "too many concurrent tasks (limit %d)", s.cfg.MaxConcurrent)
		return
	}

	res, aerr := s.execute(r.Context(), req)
	if aerr != nil {
		s.logf("run %s task=%s -> %d %s", r.RemoteAddr, req.Task, aerr.status, aerr.msg)
		writeError(w, aerr.status, "%s", aerr.msg)
		return
	}
	s.logf("run %s task=%s exit=%d duration=%dms", r.RemoteAddr, req.Task, res.ExitCode, res.DurationMS)
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	name := r.Header.Get("X-Mothx-Filename")
	if name == "" {
		name = r.URL.Query().Get("name")
	}
	if err := validateFileName(name); err != nil {
		writeError(w, http.StatusBadRequest, "%v", err)
		return
	}
	if r.ContentLength > s.cfg.MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds %d bytes", s.cfg.MaxUploadBytes)
		return
	}

	binDir := filepath.Join(s.cfg.Workdir, "bin")
	tmp, err := os.CreateTemp(binDir, ".upload-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create temp file: %v", err)
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(r.Body, s.cfg.MaxUploadBytes+1))
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "read upload: %v", err)
		return
	}
	if written > s.cfg.MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds %d bytes", s.cfg.MaxUploadBytes)
		return
	}
	_ = os.Chmod(tmpName, 0o755)

	dest := filepath.Join(binDir, name)
	if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "replace %s: %v", name, err)
		return
	}
	if err := os.Rename(tmpName, dest); err != nil {
		writeError(w, http.StatusInternalServerError, "install %s: %v", name, err)
		return
	}

	writeJSON(w, http.StatusOK, uploadResponse{
		Name:   name,
		Size:   written,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	})
}

func (s *server) execute(parent context.Context, req RunRequest) (*RunResult, *apiError) {
	timeout, aerr := s.timeoutFor(req)
	if aerr != nil {
		return nil, aerr
	}
	plan, aerr := s.plan(req)
	if aerr != nil {
		return nil, aerr
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	if plan.inline != nil {
		return plan.inline, nil
	}
	if plan.suite {
		return s.runSuite(ctx, timeout), nil
	}
	res := runProcess(ctx, plan.argv, plan.cwd, s.cfg.MaxOutputBytes)
	res.Task = req.Task
	return &res, nil
}

func (s *server) timeoutFor(req RunRequest) (time.Duration, *apiError) {
	d := s.cfg.DefaultTimeout
	if req.TimeoutSeconds != 0 {
		if req.TimeoutSeconds < 0 {
			return 0, apiErr(http.StatusBadRequest, "timeoutSeconds must be non-negative")
		}
		d = time.Duration(req.TimeoutSeconds) * time.Second
	}
	if d > s.cfg.MaxTimeout {
		return 0, apiErr(http.StatusBadRequest, "timeout %s exceeds maximum %s", d, s.cfg.MaxTimeout)
	}
	return d, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, format string, args ...any) {
	writeJSON(w, status, map[string]string{"error": fmt.Sprintf(format, args...)})
}

func (s *server) logf(format string, args ...any) {
	if s.logw == nil {
		return
	}
	fmt.Fprintf(s.logw, "[mothx-tasker] "+format+"\n", args...)
}

func displayOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func isLoopbackHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	if host == "" {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// cappedBuffer keeps at most limit bytes and reports whether it dropped any.
// It always returns success to the writer so the child does not fail with
// EPIPE just because the remote host stopped collecting output.
type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int64
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	room := c.limit - int64(c.buf.Len())
	if room <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > room {
		c.buf.Write(p[:room])
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) String() string { return c.buf.String() }
