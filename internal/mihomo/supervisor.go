package mihomo

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
)

const maxMihomoLogBytes int64 = 5 * 1024 * 1024

type rotatingLogWriter struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	file    *os.File
	size    int64
}

func newRotatingLogWriter(path string, maxSize int64) (*rotatingLogWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	return &rotatingLogWriter{
		path:    path,
		maxSize: maxSize,
		file:    f,
		size:    size,
	}, nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return len(p), nil
	}
	if w.maxSize > 0 && w.size+int64(len(p)) > w.maxSize {
		_ = w.file.Close()
		_ = os.Rename(w.path, w.path+".1")
		f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			w.file = nil
			return len(p), err
		}
		_ = os.Chmod(w.path, 0o600)
		w.file = f
		w.size = 0
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

type ProcessInfo struct {
	PID       int
	StartedAt time.Time
}

type Supervisor struct {
	paths      config.Paths
	pipeline   *Pipeline
	client     *Client
	proc       atomic.Pointer[ProcessInfo]
	mu         sync.Mutex
	activeCmd  *exec.Cmd
	running    atomic.Bool
	restarting atomic.Bool
	restartMu  sync.Mutex
}

func (s *Supervisor) ProcessInfo() ProcessInfo {
	if p := s.proc.Load(); p != nil {
		return *p
	}
	return ProcessInfo{}
}

func (s *Supervisor) Restart(ctx context.Context) error {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()

	if !s.running.Load() {
		return errs.New(errs.CodeMihomoUnavailable, "mihomo supervisor is not running", "start m-ui serve before restarting mihomo", nil)
	}

	var prevPID int
	if p := s.proc.Load(); p != nil {
		prevPID = p.PID
	}

	s.mu.Lock()
	cmd := s.activeCmd
	s.mu.Unlock()

	s.restarting.Store(true)
	if cmd != nil && cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
			_ = cmd.Process.Kill()
		}
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p := s.proc.Load(); p != nil && (prevPID == 0 || p.PID != prevPID) {
			if _, err := s.client.Version(ctx); err == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errs.New(errs.CodeMihomoUnavailable, "timed out waiting for mihomo restart", "inspect mihomo logs for startup errors", nil)
}

func NewSupervisor(paths config.Paths) *Supervisor {
	client := NewClient(paths.SocketPath)
	validator := NewExecValidator(paths.MihomoBin)
	return &Supervisor{
		paths:    paths,
		client:   client,
		pipeline: NewPipeline(paths, validator, client),
	}
}

func (s *Supervisor) Pipeline() *Pipeline {
	return s.pipeline
}

func (s *Supervisor) Client() *Client {
	return s.client
}

func (s *Supervisor) Run(ctx context.Context, initial ConfigSpec) error {
	if err := s.paths.EnsureDirs(); err != nil {
		return errs.New(errs.CodePermissionDenied, "failed to create runtime directories", "check permissions for data-dir and socket-dir", err)
	}
	if _, err := exec.LookPath(s.paths.MihomoBin); err != nil {
		return errs.New(
			errs.CodeMihomoNotFound,
			fmt.Sprintf("mihomo binary %q not found", s.paths.MihomoBin),
			"install mihomo or pass --mihomo-bin /path/to/mihomo",
			err,
		)
	}

	if _, err := s.pipeline.ApplySpec(ctx, initial, false); err != nil {
		return err
	}

	logWriter, logErr := newRotatingLogWriter(s.paths.MihomoLogPath, maxMihomoLogBytes)
	if logErr != nil {
		fmt.Fprintf(os.Stderr, "m-ui: failed to open mihomo log file %s: %v\n", s.paths.MihomoLogPath, logErr)
	} else {
		defer logWriter.Close()
	}

	backoff := time.Second
	const maxBackoff = 30 * time.Second
	s.running.Store(true)
	defer s.running.Store(false)

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		if info, err := os.Lstat(s.paths.SocketPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
				return errs.New(errs.CodePermissionDenied, "refusing to remove non-socket or symlink at "+s.paths.SocketPath, "inspect and remove the unexpected file manually", nil)
			}
			if err := os.Remove(s.paths.SocketPath); err != nil && !os.IsNotExist(err) {
				return errs.New(errs.CodePermissionDenied, "failed to remove stale unix socket", "check ownership of "+s.paths.SocketDir, err)
			}
		} else if !os.IsNotExist(err) {
			return errs.New(errs.CodePermissionDenied, "failed to inspect unix socket path", "check ownership of "+s.paths.SocketDir, err)
		}

		cmd := exec.CommandContext(ctx, s.paths.MihomoBin, "-d", s.paths.MihomoDir, "-f", s.paths.ConfigPath)
		cmd.Env = append(os.Environ(), "SAFE_PATHS="+s.paths.SafePaths())
		if logWriter != nil {
			cmd.Stdout = io.MultiWriter(os.Stdout, logWriter)
			cmd.Stderr = io.MultiWriter(os.Stderr, logWriter)
		} else {
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
		}

		if err := cmd.Start(); err != nil {
			return errs.New(errs.CodeMihomoUnavailable, "failed to start mihomo subprocess", "verify mihomo binary is executable", err)
		}
		s.mu.Lock()
		s.activeCmd = cmd
		s.mu.Unlock()
		if cmd.Process != nil {
			info := ProcessInfo{PID: cmd.Process.Pid, StartedAt: time.Now()}
			s.proc.Store(&info)
		}

		readyErr := s.waitReady(ctx, 10*time.Second)
		if readyErr == nil {
			backoff = time.Second
		}

		waitErr := cmd.Wait()
		s.mu.Lock()
		s.activeCmd = nil
		s.mu.Unlock()
		s.proc.Store(nil)
		if ctx.Err() != nil {
			return nil
		}
		if s.restarting.Swap(false) {
			backoff = time.Second
			continue
		}
		if readyErr != nil {
			fmt.Fprintf(os.Stderr, "m-ui: mihomo readiness warning: %v\n", readyErr)
		}
		fmt.Fprintf(os.Stderr, "m-ui: mihomo exited (%v), restarting in %s\n", waitErr, backoff)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (s *Supervisor) waitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(s.paths.SocketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			if err := os.Chmod(s.paths.SocketPath, 0o600); err != nil {
				return errs.New(errs.CodePermissionDenied, "failed to chmod unix socket to 0600", "check ownership of "+s.paths.SocketPath, err)
			}
			if _, err := s.client.Version(ctx); err == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errs.New(errs.CodeMihomoUnavailable, "timed out waiting for mihomo unix socket", "inspect mihomo output for configuration or permission errors", nil)
}

func EnforceSocketPermissions(socketDir, socketPath string) error {
	if err := os.Chmod(socketDir, 0o700); err != nil {
		return errs.New(errs.CodePermissionDenied, "failed to set socket dir mode 0700", "check ownership of "+socketDir, err)
	}
	if _, err := os.Stat(socketPath); err == nil {
		if err := os.Chmod(socketPath, 0o600); err != nil {
			return errs.New(errs.CodePermissionDenied, "failed to set socket file mode 0600", "check ownership of "+socketPath, err)
		}
	}
	return nil
}
