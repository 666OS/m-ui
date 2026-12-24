package service

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func TestRuleProvidersGuardsAndLiveMihomoTest(t *testing.T) {
	mihomoBin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary required for live validation: %v", err)
	}

	ctx := context.Background()
	app, paths, _, _, _ := newTestApp(t)

	p, err := app.CreateRuleProvider(ctx, store.RuleProvider{
		Name:     "inline_cn",
		Type:     protocol.RuleProviderTypeInline,
		Behavior: protocol.RuleProviderBehaviorDomain,
		Format:   protocol.RuleProviderFormatYAML,
		Payload:  ".cn\n.example.com",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateRuleProvider inline: %v", err)
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{
		Rules: []protocol.RuleSpec{
			{Enabled: true, Type: protocol.RuleRuleSet, Payload: "inline_cn", Outbound: "DIRECT", NoResolve: true},
		},
		MatchOutbound: "DIRECT",
	}); err != nil {
		t.Fatalf("ReplaceRules with RULE-SET failed: %v", err)
	}

	spec, err := app.inbounds.BuildConfigSpec(ctx, "info", false)
	if err != nil {
		t.Fatalf("BuildConfigSpec: %v", err)
	}
	yamlBytes, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	yamlText := string(yamlBytes)
	if !strings.Contains(yamlText, "rule-providers:") || !strings.Contains(yamlText, "inline_cn:") || !strings.Contains(yamlText, "RULE-SET,inline_cn,DIRECT,no-resolve") {
		t.Fatalf("rendered YAML missing rule-providers or RULE-SET:\n%s", yamlText)
	}
	mihomoCheck(t, mihomoBin, paths.MihomoDir, yamlBytes)

	if err := app.DeleteRuleProvider(ctx, p.ID); err == nil {
		t.Fatal("expected delete referenced provider to fail")
	} else {
		var ae *errs.AppError
		if !errors.As(err, &ae) || ae.Code != errs.CodeConflict {
			t.Fatalf("expected CodeConflict on delete, got %v", err)
		}
	}

	if _, err := app.SetRuleProviderEnabled(ctx, p.ID, false); err == nil {
		t.Fatal("expected disable referenced provider to fail")
	} else {
		var ae *errs.AppError
		if !errors.As(err, &ae) || ae.Code != errs.CodeConflict {
			t.Fatalf("expected CodeConflict on disable, got %v", err)
		}
	}

	renamed := p
	renamed.Name = "inline_cn_renamed"
	if _, err := app.UpdateRuleProvider(ctx, renamed); err == nil {
		t.Fatal("expected rename referenced provider to fail")
	} else {
		var ae *errs.AppError
		if !errors.As(err, &ae) || ae.Code != errs.CodeConflict {
			t.Fatalf("expected CodeConflict on rename, got %v", err)
		}
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: nil, MatchOutbound: "DIRECT"}); err != nil {
		t.Fatalf("clear rules: %v", err)
	}
	if err := app.DeleteRuleProvider(ctx, p.ID); err != nil {
		t.Fatalf("delete unreferenced provider: %v", err)
	}
}

func TestEnsureRuleProvidersDirUsesMihomoDirAndBlocksSymlink(t *testing.T) {
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "")
	app := &App{paths: paths}

	p := store.RuleProvider{
		Name:    "cn",
		Type:    protocol.RuleProviderTypeHTTP,
		Path:    "rule_providers/sub/cn.yaml",
		Enabled: true,
	}
	if err := app.ensureRuleProvidersDir(p); err != nil {
		t.Fatalf("ensureRuleProvidersDir: %v", err)
	}
	wantDir := filepath.Join(paths.MihomoDir, "rule_providers", "sub")
	if info, err := os.Stat(wantDir); err != nil || !info.IsDir() {
		t.Fatalf("expected directory created under MihomoDir (%s): %v", wantDir, err)
	}
	wrongDir := filepath.Join(paths.DataDir, "rule_providers", "sub")
	if _, err := os.Stat(wrongDir); !os.IsNotExist(err) {
		t.Fatalf("directory must not be created directly under DataDir (%s)", wrongDir)
	}

	outside := t.TempDir()
	linkDir := filepath.Join(paths.MihomoDir, "rule_providers", "evil")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	evil := store.RuleProvider{
		Name:    "evil",
		Type:    protocol.RuleProviderTypeFile,
		Path:    "rule_providers/evil/rules.yaml",
		Enabled: true,
	}
	if err := app.ensureRuleProvidersDir(evil); err == nil {
		t.Fatal("expected symlink escape to be rejected")
	}

	nestedEvil := store.RuleProvider{
		Name:    "evil-nested",
		Type:    protocol.RuleProviderTypeFile,
		Path:    "rule_providers/evil/nested/sub/rules.yaml",
		Enabled: true,
	}
	if err := app.ensureRuleProvidersDir(nestedEvil); err == nil {
		t.Fatal("expected intermediate symlink escape with nested non-existent dirs to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "nested")); !os.IsNotExist(err) {
		t.Fatal("MkdirAll traversed through intermediate symlink and created directory outside base")
	}
}

func TestRuleProviderProxyBlocksOutboundAndGroupMutation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "")
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	app := NewApp(st, paths, nil, nil)

	ob, err := st.CreateOutbound(ctx, store.Outbound{
		Name:       "edge-ob",
		Type:       protocol.TypeSocks5,
		Server:     "192.0.2.4",
		Port:       1080,
		ConfigJSON: `{}`,
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pg, err := st.CreateProxyGroup(ctx, store.ProxyGroup{
		Name:        "edge-grp",
		Type:        "select",
		ProxiesJSON: `["DIRECT"]`,
		OptionsJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRuleProvider(ctx, store.RuleProvider{
		Name:            "rp-ob",
		Type:            protocol.RuleProviderTypeHTTP,
		Behavior:        protocol.RuleProviderBehaviorDomain,
		Format:          protocol.RuleProviderFormatYAML,
		URL:             "https://example.com/a.yaml",
		Path:            "rule_providers/rp-ob.yaml",
		IntervalSeconds: 86400,
		Proxy:           "edge-ob",
		SizeLimit:       protocol.DefaultRuleProviderSizeLimit,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRuleProvider(ctx, store.RuleProvider{
		Name:            "rp-grp",
		Type:            protocol.RuleProviderTypeHTTP,
		Behavior:        protocol.RuleProviderBehaviorDomain,
		Format:          protocol.RuleProviderFormatYAML,
		URL:             "https://example.com/b.yaml",
		Path:            "rule_providers/rp-grp.yaml",
		IntervalSeconds: 86400,
		Proxy:           "edge-grp",
		SizeLimit:       protocol.DefaultRuleProviderSizeLimit,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	obs, err := app.ListOutbounds(ctx)
	if err != nil || len(obs) != 1 || len(obs[0].UsedBy) != 1 || obs[0].UsedBy[0].Kind != "rule_provider" {
		t.Fatalf("expected outbound used_by to include rule_provider, got %+v (err=%v)", obs, err)
	}
	for _, err := range []error{
		app.DeleteOutbound(ctx, ob.ID),
		func() error { _, e := app.SetOutboundEnabled(ctx, ob.ID, false); return e }(),
	} {
		var appErr *errs.AppError
		if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
			t.Fatalf("expected CodeConflict for referenced outbound, got %v", err)
		}
	}

	err = app.DeleteProxyGroup(ctx, pg.ID)
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
		t.Fatalf("expected CodeConflict deleting referenced proxy group, got %v", err)
	}
	_, err = app.UpdateProxyGroup(ctx, protocol.ProxyGroupSpec{
		ID:      pg.ID,
		Name:    "edge-grp-renamed",
		Type:    "select",
		Proxies: []string{"DIRECT"},
	})
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
		t.Fatalf("expected CodeConflict renaming referenced proxy group, got %v", err)
	}
}

func TestRuleProviderRollbackIDAndValidationErrorCode(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, ctrl := newTestApp(t)

	p, err := app.CreateRuleProvider(ctx, store.RuleProvider{
		Name:     "rb-rp",
		Type:     protocol.RuleProviderTypeInline,
		Behavior: protocol.RuleProviderBehaviorDomain,
		Format:   protocol.RuleProviderFormatYAML,
		Payload:  "example.com\n",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateRuleProvider: %v", err)
	}
	origID := p.ID

	ctrl.failReload.Store(true)
	if err := app.DeleteRuleProvider(ctx, origID); err == nil {
		t.Fatal("expected DeleteRuleProvider to fail on reload error")
	}
	restored, err := st.GetRuleProvider(ctx, origID)
	if err != nil {
		t.Fatalf("expected rule provider restored with original ID %d, got err=%v", origID, err)
	}
	if restored.ID != origID || restored.Name != "rb-rp" {
		t.Fatalf("unexpected restored provider: %+v", restored)
	}

	escapeErr := app.ensureRuleProvidersDir(store.RuleProvider{
		Name:    "esc",
		Type:    protocol.RuleProviderTypeFile,
		Path:    "../escape.yaml",
		Enabled: true,
	})
	var appErr *errs.AppError
	if !errors.As(escapeErr, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError from ensureRuleProvidersDir, got %v", escapeErr)
	}
	wrapped := wrapRuleProvidersDirErr(escapeErr)
	if !errors.As(wrapped, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("wrapRuleProvidersDirErr masked validation error as %v", wrapped)
	}
}
