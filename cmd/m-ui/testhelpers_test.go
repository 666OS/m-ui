package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/666OS/m-ui/internal/api"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

type stubValidator struct{}

func (stubValidator) TestConfig(context.Context, string, string, string) error { return nil }

type stubController struct{}

func (stubController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "1.19.35"}, nil
}
func (stubController) ReloadConfig(context.Context, string) error     { return nil }
func (stubController) DeleteConnection(context.Context, string) error { return nil }
func (stubController) SelectProxy(context.Context, string, string) error {
	return nil
}
func (stubController) ProxyNows(context.Context) (map[string]string, error) {
	return map[string]string{}, nil
}

func startTestAdminServer(t *testing.T) (dataDir, sockDir string, paths config.Paths) {
	t.Helper()
	tmp := t.TempDir()
	dataDir = filepath.Join(tmp, "data")
	sockDir = filepath.Join(tmp, "run")
	paths = config.DefaultPaths(dataDir, sockDir, "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	pipe := mihomo.NewPipeline(paths, stubValidator{}, stubController{})
	app := service.NewApp(st, paths, pipe, stubController{})

	ln, err := net.Listen("unix", paths.AdminSocketPath)
	if err != nil {
		_ = st.Close()
		t.Fatalf("net.Listen unix: %v", err)
	}
	if err := os.Chmod(paths.AdminSocketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = st.Close()
		t.Fatalf("chmod socket: %v", err)
	}
	srv := &http.Server{Handler: api.NewLocalServer(app)}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = os.Remove(paths.AdminSocketPath)
		_ = st.Close()
	})
	return dataDir, sockDir, paths
}

func runCLI(t *testing.T, dataDir, sockDir string, args ...string) (int, map[string]any, string) {
	t.Helper()
	full := append([]string{"--data-dir", dataDir, "--socket-dir", sockDir, "--json"}, args...)
	var stdout, stderr bytes.Buffer
	code := executeRoot(full, &stdout, &stderr)
	env := decodeEnvelope(t, stdout.String())
	return code, env, stdout.String()
}
