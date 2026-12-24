package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func wrapRuleProvidersDirErr(err error) error {
	var appErr *errs.AppError
	if errors.As(err, &appErr) {
		return appErr
	}
	return errs.New(errs.CodePermissionDenied, "failed to create rule_providers directory", "check data directory permissions", err)
}

func providerToSpec(p store.RuleProvider) protocol.RuleProviderSpec {
	return protocol.RuleProviderSpec{
		Name:            p.Name,
		Type:            p.Type,
		Behavior:        p.Behavior,
		Format:          p.Format,
		URL:             p.URL,
		Path:            p.Path,
		IntervalSeconds: p.IntervalSeconds,
		Proxy:           p.Proxy,
		SizeLimit:       p.SizeLimit,
		Payload:         p.Payload,
		Enabled:         p.Enabled,
	}
}

func specToProvider(id int64, s protocol.RuleProviderSpec) store.RuleProvider {
	return store.RuleProvider{
		ID:              id,
		Name:            s.Name,
		Type:            s.Type,
		Behavior:        s.Behavior,
		Format:          s.Format,
		URL:             s.URL,
		Path:            s.Path,
		IntervalSeconds: s.IntervalSeconds,
		Proxy:           s.Proxy,
		SizeLimit:       s.SizeLimit,
		Payload:         s.Payload,
		Enabled:         s.Enabled,
	}
}

func loadRuleProviderSpecs(ctx context.Context, st *store.Store) ([]protocol.RuleProviderSpec, error) {
	items, err := st.ListRuleProviders(ctx, true)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.RuleProviderSpec, len(items))
	for i, p := range items {
		out[i] = providerToSpec(p)
	}
	return out, nil
}

func (a *App) collectProviderUsages(ctx context.Context) (map[string][]store.OutboundUsage, error) {
	rules, err := a.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	usages := map[string][]store.OutboundUsage{}
	for i, r := range rules {
		if r.Type != protocol.RuleRuleSet {
			continue
		}
		ref := ruleRef{Position: i + 1, Rule: r}
		usages[r.Payload] = append(usages[r.Payload], store.OutboundUsage{
			ID:      int64(ref.Position),
			Name:    ref.label(),
			Kind:    "rule",
			Enabled: r.Enabled,
		})
	}
	return usages, nil
}

func (a *App) attachProviderUsages(ctx context.Context, p *store.RuleProvider) error {
	usages, err := a.collectProviderUsages(ctx)
	if err != nil {
		return err
	}
	if refs, ok := usages[p.Name]; ok {
		p.UsedBy = refs
	} else {
		p.UsedBy = []store.OutboundUsage{}
	}
	return nil
}

func (a *App) ensureProviderNotReferenced(ctx context.Context, name, action string) error {
	return a.ensureNameNotReferencedByRules(ctx, protocol.RuleRuleSet, "rule provider", name, action)
}

func (a *App) ensureRuleProvidersDir(p store.RuleProvider) error {
	if !p.Enabled || (p.Type != protocol.RuleProviderTypeHTTP && p.Type != protocol.RuleProviderTypeFile) {
		return nil
	}
	if p.Path == "" {
		return nil
	}
	baseDir, err := filepath.Abs(filepath.Join(a.paths.MihomoDir, "rule_providers"))
	if err != nil {
		return err
	}
	baseDir = filepath.Clean(baseDir)
	targetPath, err := filepath.Abs(filepath.Join(a.paths.MihomoDir, filepath.FromSlash(p.Path)))
	if err != nil {
		return err
	}
	targetDir := filepath.Clean(filepath.Dir(targetPath))
	if targetDir != baseDir && !strings.HasPrefix(targetDir, baseDir+string(filepath.Separator)) {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Rule provider path %q escapes rule_providers directory.", p.Path),
			"Use a relative path strictly inside rule_providers/.",
			nil,
		)
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return err
	}
	if realBase, err := filepath.EvalSymlinks(baseDir); err == nil {
		for cur := targetDir; ; cur = filepath.Dir(cur) {
			if info, err := os.Lstat(cur); err == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					return errs.New(errs.CodePermissionDenied, "refusing symlink inside rule_providers directory", "use a regular directory inside rule_providers/", nil)
				}
				if realCur, err := filepath.EvalSymlinks(cur); err == nil {
					if realCur != realBase && !strings.HasPrefix(realCur, realBase+string(filepath.Separator)) {
						return errs.New(errs.CodePermissionDenied, "rule_providers directory escapes base via symlink", "remove the symlink and retry", nil)
					}
				}
				break
			}
			if cur == baseDir {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
		}
	}
	return os.MkdirAll(targetDir, 0o700)
}

func (a *App) ListRuleProviders(ctx context.Context) ([]store.RuleProvider, error) {
	items, err := a.store.ListRuleProviders(ctx, false)
	if err != nil {
		return nil, err
	}
	usages, err := a.collectProviderUsages(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if refs, ok := usages[items[i].Name]; ok {
			items[i].UsedBy = refs
		} else {
			items[i].UsedBy = []store.OutboundUsage{}
		}
	}
	return items, nil
}

func (a *App) GetRuleProvider(ctx context.Context, id int64) (store.RuleProvider, error) {
	p, err := a.store.GetRuleProvider(ctx, id)
	if err != nil {
		return store.RuleProvider{}, err
	}
	if err := a.attachProviderUsages(ctx, &p); err != nil {
		return store.RuleProvider{}, err
	}
	return p, nil
}

func (a *App) CreateRuleProvider(ctx context.Context, in store.RuleProvider) (store.RuleProvider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	targets, err := a.routeTargetNames(ctx)
	if err != nil {
		return store.RuleProvider{}, err
	}
	spec, err := protocol.NormalizeAndValidateRuleProvider(providerToSpec(in), targets)
	if err != nil {
		return store.RuleProvider{}, err
	}
	created, err := a.store.CreateRuleProvider(ctx, specToProvider(0, spec))
	if err != nil {
		return store.RuleProvider{}, err
	}
	if err := a.ensureRuleProvidersDir(created); err != nil {
		_ = a.store.DeleteRuleProvider(ctx, created.ID)
		return store.RuleProvider{}, wrapRuleProvidersDirErr(err)
	}
	if created.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			_ = a.store.DeleteRuleProvider(ctx, created.ID)
			return store.RuleProvider{}, err
		}
	}
	created.UsedBy = []store.OutboundUsage{}
	return created, nil
}

func (a *App) UpdateRuleProvider(ctx context.Context, in store.RuleProvider) (store.RuleProvider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetRuleProvider(ctx, in.ID)
	if err != nil {
		return store.RuleProvider{}, err
	}
	targets, err := a.routeTargetNames(ctx)
	if err != nil {
		return store.RuleProvider{}, err
	}
	spec, err := protocol.NormalizeAndValidateRuleProvider(providerToSpec(in), targets)
	if err != nil {
		return store.RuleProvider{}, err
	}
	if spec.Name != prev.Name {
		if err := a.ensureProviderNotReferenced(ctx, prev.Name, "rename"); err != nil {
			return store.RuleProvider{}, err
		}
	}
	if !spec.Enabled && prev.Enabled {
		if err := a.ensureProviderNotReferenced(ctx, prev.Name, "disable"); err != nil {
			return store.RuleProvider{}, err
		}
	}

	updated, err := a.store.UpdateRuleProvider(ctx, specToProvider(in.ID, spec))
	if err != nil {
		return store.RuleProvider{}, err
	}
	if err := a.ensureRuleProvidersDir(updated); err != nil {
		_, _ = a.store.UpdateRuleProvider(ctx, prev)
		return store.RuleProvider{}, wrapRuleProvidersDirErr(err)
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.UpdateRuleProvider(ctx, prev); rbErr != nil {
			return store.RuleProvider{}, errs.New(
				errs.CodeConfigRollback,
				fmt.Sprintf("reload failed (%v) and rule provider rollback failed (%v)", err, rbErr),
				"inspect database and restart m-ui",
				err,
			)
		}
		return store.RuleProvider{}, err
	}
	if err := a.attachProviderUsages(ctx, &updated); err != nil {
		return store.RuleProvider{}, err
	}
	return updated, nil
}

func (a *App) SetRuleProviderEnabled(ctx context.Context, id int64, enabled bool) (store.RuleProvider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetRuleProvider(ctx, id)
	if err != nil {
		return store.RuleProvider{}, err
	}
	if prev.Enabled == enabled {
		if err := a.attachProviderUsages(ctx, &prev); err != nil {
			return store.RuleProvider{}, err
		}
		return prev, nil
	}
	if !enabled {
		if err := a.ensureProviderNotReferenced(ctx, prev.Name, "disable"); err != nil {
			return store.RuleProvider{}, err
		}
	}
	updated, err := a.store.SetRuleProviderEnabled(ctx, id, enabled)
	if err != nil {
		return store.RuleProvider{}, err
	}
	if err := a.ensureRuleProvidersDir(updated); err != nil {
		_, _ = a.store.SetRuleProviderEnabled(ctx, id, prev.Enabled)
		return store.RuleProvider{}, wrapRuleProvidersDirErr(err)
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.SetRuleProviderEnabled(ctx, id, prev.Enabled); rbErr != nil {
			return store.RuleProvider{}, errs.New(
				errs.CodeConfigRollback,
				fmt.Sprintf("reload failed (%v) and rule provider rollback failed (%v)", err, rbErr),
				"inspect database and restart m-ui",
				err,
			)
		}
		return store.RuleProvider{}, err
	}
	if err := a.attachProviderUsages(ctx, &updated); err != nil {
		return store.RuleProvider{}, err
	}
	return updated, nil
}

func (a *App) DeleteRuleProvider(ctx context.Context, id int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetRuleProvider(ctx, id)
	if err != nil {
		return err
	}
	if err := a.ensureProviderNotReferenced(ctx, prev.Name, "delete"); err != nil {
		return err
	}
	if err := a.store.DeleteRuleProvider(ctx, id); err != nil {
		return err
	}
	if prev.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.store.RestoreRuleProvider(ctx, prev); rbErr != nil {
				return errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and rule provider restore failed (%v)", err, rbErr),
					"inspect database and restart m-ui",
					err,
				)
			}
			return err
		}
	}
	return nil
}

func (a *App) RefreshRuleProvider(ctx context.Context, id int64) error {
	p, err := a.store.GetRuleProvider(ctx, id)
	if err != nil {
		return err
	}
	if !p.Enabled {
		return errs.New(errs.CodeConflict, fmt.Sprintf("Rule provider %q is disabled.", p.Name), "Enable the rule provider before updating it.", nil)
	}
	if p.Type == protocol.RuleProviderTypeInline {
		return errs.New(errs.CodeValidationError, fmt.Sprintf("Inline rule provider %q does not support remote refresh.", p.Name), "Edit the inline payload and save instead.", nil)
	}
	rc, ok := a.controller.(mihomo.RuleProviderController)
	if !ok || rc == nil {
		return errs.New(errs.CodeMihomoUnavailable, "mihomo rule provider controller is unavailable", "ensure mihomo is running", nil)
	}
	return rc.UpdateRuleProvider(ctx, p.Name)
}
