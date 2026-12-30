package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/store"
)

func requireMihomo(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("mihomo")
	if err == nil {
		return bin
	}
	if os.Getenv("MUI_REQUIRE_MIHOMO") == "1" {
		t.Fatalf("mihomo binary required (MUI_REQUIRE_MIHOMO=1): %v", err)
	}
	t.Skipf("mihomo binary not installed locally: %v", err)
	return ""
}

type fakeValidator struct {
	fail atomic.Bool
	err  error
	fn   func(ctx context.Context) error
}

func (v *fakeValidator) TestConfig(ctx context.Context, _, _, _ string) error {
	if v.fn != nil {
		return v.fn(ctx)
	}
	if v.err != nil {
		return v.err
	}
	if v.fail.Load() {
		return errs.New(errs.CodeConfigTestFailed, "simulated mihomo -t failure", "fix config", nil)
	}
	return nil
}

type fakeController struct {
	version    string
	versionErr error
	failReload atomic.Bool
	reloadErr  error
	reloads    atomic.Int32
	onReload   func()

	mu      sync.Mutex
	deleted []string
	picks   []string
}

func (c *fakeController) Version(context.Context) (mihomo.VersionInfo, error) {
	if c.versionErr != nil {
		return mihomo.VersionInfo{}, c.versionErr
	}
	v := c.version
	if v == "" {
		v = "v1.19.35"
	}
	return mihomo.VersionInfo{Meta: true, Version: v}, nil
}

func (c *fakeController) ReloadConfig(context.Context, string) error {
	c.reloads.Add(1)
	if c.onReload != nil {
		c.onReload()
	}
	if c.failReload.CompareAndSwap(true, false) {
		if c.reloadErr != nil {
			return c.reloadErr
		}
		return errs.New(errs.CodeConfigReloadFail, "simulated reload failure", "check runtime", nil)
	}
	return nil
}

func (c *fakeController) DeleteConnection(_ context.Context, id string) error {
	c.mu.Lock()
	c.deleted = append(c.deleted, id)
	c.mu.Unlock()
	return nil
}

func (c *fakeController) Deleted() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]string, len(c.deleted))
	copy(cp, c.deleted)
	return cp
}

func (c *fakeController) SelectProxy(_ context.Context, group, target string) error {
	c.mu.Lock()
	c.picks = append(c.picks, group+"="+target)
	c.mu.Unlock()
	return nil
}

func (c *fakeController) ProxyNows(context.Context) (map[string]string, error) {
	return map[string]string{"sel": "out-b"}, nil
}

func newTestApp(t *testing.T) (*App, config.Paths, *store.Store, *fakeValidator, *fakeController) {
	t.Helper()
	v := &fakeValidator{}
	c := &fakeController{}
	app, paths, st := newTestAppWith(t, v, c)
	return app, paths, st, v, c
}

func newTestAppWith(t *testing.T, v mihomo.Validator, c mihomo.Controller) (*App, config.Paths, *store.Store) {
	t.Helper()
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pipeline := mihomo.NewPipeline(paths, v, c)
	app := NewApp(st, paths, pipeline, c).WithPortChecker(func(string, int, string) error { return nil })
	return app, paths, st
}

func newTestInboundApp(t *testing.T) (*App, config.Paths, *store.Store) {
	t.Helper()
	app, paths, st, _, _ := newTestApp(t)
	return app, paths, st
}
