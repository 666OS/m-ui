package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func outboundToSpec(ob store.Outbound) (protocol.OutboundSpec, error) {
	cfg, err := protocol.DecodeOutboundConfig(ob.ConfigJSON)
	if err != nil {
		return protocol.OutboundSpec{}, err
	}
	return protocol.OutboundSpec{
		ID:      ob.ID,
		Name:    ob.Name,
		Type:    ob.Type,
		Server:  ob.Server,
		Port:    ob.Port,
		Enabled: ob.Enabled,
		Note:    ob.Note,
		Config:  cfg,
	}, nil
}

func normalizeOutboundRecord(ob store.Outbound) (store.Outbound, error) {
	spec, err := outboundToSpec(ob)
	if err != nil {
		return store.Outbound{}, err
	}
	norm, err := protocol.NormalizeAndValidateOutbound(spec)
	if err != nil {
		return store.Outbound{}, err
	}
	cfgBytes, err := json.Marshal(norm.Config)
	if err != nil {
		return store.Outbound{}, errs.New(errs.CodeValidationError, "Failed to encode outbound settings.", "Check the form fields and try again.", err)
	}
	ob.Name = norm.Name
	ob.Type = norm.Type
	ob.Server = norm.Server
	ob.Port = norm.Port
	ob.Note = norm.Note
	ob.ConfigJSON = string(cfgBytes)
	return ob, nil
}

func (a *App) collectUsages(ctx context.Context) (map[string][]store.OutboundUsage, error) {
	rs, err := loadRuleSet(ctx, a.store)
	if err != nil {
		return nil, err
	}
	usages := map[string][]store.OutboundUsage{}
	for i, r := range rs.Rules {
		ref := ruleRef{Position: i + 1, Rule: store.Rule(r)}
		usages[r.Outbound] = append(usages[r.Outbound], store.OutboundUsage{
			ID:      int64(ref.Position),
			Name:    ref.label(),
			Kind:    "rule",
			Enabled: r.Enabled,
		})
	}
	usages[rs.MatchOutbound] = append(usages[rs.MatchOutbound], store.OutboundUsage{
		Name:    protocol.RuleMatch,
		Kind:    "rule",
		Enabled: true,
	})
	groups, _, err := loadProxyGroupSpecs(ctx, a.store)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		for _, m := range g.Proxies {
			usages[m] = append(usages[m], store.OutboundUsage{ID: g.ID, Name: g.Name, Kind: usageKindGroup, Enabled: true})
		}
	}
	providers, err := a.store.ListRuleProviders(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, p := range providers {
		if p.Proxy != "" {
			usages[p.Proxy] = append(usages[p.Proxy], store.OutboundUsage{
				ID:      p.ID,
				Name:    p.Name,
				Kind:    "rule_provider",
				Enabled: p.Enabled,
			})
		}
	}
	return usages, nil
}

func formatUsageNames(refs []store.OutboundUsage) string {
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		switch r.Kind {
		case usageKindGroup:
			names = append(names, "proxy group "+r.Name)
		case "rule_provider":
			names = append(names, "rule provider "+r.Name)
		default:
			names = append(names, "rule "+r.Name)
		}
	}
	return strings.Join(names, ", ")
}

func (a *App) ensureOutboundNotReferenced(ctx context.Context, name, action string) error {
	return a.ensureNameNotReferenced(ctx, "outbound", name, action)
}

func (a *App) ensureNameNotReferenced(ctx context.Context, kind, name, action string) error {
	usages, err := a.collectUsages(ctx)
	if err != nil {
		return err
	}
	refs := usages[name]
	if len(refs) == 0 {
		return nil
	}
	names := formatUsageNames(refs)
	return errs.New(
		errs.CodeConflict,
		fmt.Sprintf("Cannot %s %s %q while it is referenced by: %s.", action, kind, name, names),
		fmt.Sprintf("Update or remove the reference in %s before trying again.", names),
		nil,
	)
}

func (a *App) ParseOutboundURI(ctx context.Context, rawURI string) (protocol.ParsedOutboundURI, error) {
	parsed, err := protocol.ParseOutboundURI(rawURI)
	if err != nil {
		return protocol.ParsedOutboundURI{}, err
	}
	if parsed.Name != "" {
		conflict, err := a.routeNameTaken(ctx, parsed.Name)
		if err != nil {
			return protocol.ParsedOutboundURI{}, err
		}
		if conflict {
			parsed.Name = ""
			parsed.Warnings = append(parsed.Warnings, "URI name conflicts with an existing outbound or proxy group; kept the current name.")
		}
	}
	return parsed, nil
}

func (a *App) routeNameTaken(ctx context.Context, name string) (bool, error) {
	obs, err := a.store.ListOutbounds(ctx, false)
	if err != nil {
		return false, err
	}
	for _, ob := range obs {
		if strings.EqualFold(ob.Name, name) {
			return true, nil
		}
	}
	groups, err := a.store.ListProxyGroups(ctx)
	if err != nil {
		return false, err
	}
	for _, g := range groups {
		if strings.EqualFold(g.Name, name) {
			return true, nil
		}
	}
	return false, nil
}

func (a *App) ListOutbounds(ctx context.Context) ([]store.Outbound, error) {
	items, err := a.store.ListOutbounds(ctx, false)
	if err != nil {
		return nil, err
	}
	usages, err := a.collectUsages(ctx)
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

func (a *App) GetOutbound(ctx context.Context, id int64) (store.Outbound, error) {
	ob, err := a.store.GetOutbound(ctx, id)
	if err != nil {
		return store.Outbound{}, err
	}
	usages, err := a.collectUsages(ctx)
	if err != nil {
		return store.Outbound{}, err
	}
	if refs, ok := usages[ob.Name]; ok {
		ob.UsedBy = refs
	} else {
		ob.UsedBy = []store.OutboundUsage{}
	}
	return ob, nil
}

func (a *App) CreateOutbound(ctx context.Context, ob store.Outbound) (store.Outbound, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	norm, err := normalizeOutboundRecord(ob)
	if err != nil {
		return store.Outbound{}, err
	}
	if err := a.ensureOutboundNameNotInGroups(ctx, norm.Name); err != nil {
		return store.Outbound{}, err
	}
	created, err := a.store.CreateOutbound(ctx, norm)
	if err != nil {
		return store.Outbound{}, err
	}
	if created.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.store.DeleteOutbound(ctx, created.ID); rbErr != nil {
				return store.Outbound{}, errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and outbound rollback failed (%v)", err, rbErr),
					"inspect database and restart m-ui",
					err,
				)
			}
			return store.Outbound{}, err
		}
	}
	created.UsedBy = []store.OutboundUsage{}
	return created, nil
}

func (a *App) UpdateOutbound(ctx context.Context, ob store.Outbound) (store.Outbound, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetOutbound(ctx, ob.ID)
	if err != nil {
		return store.Outbound{}, err
	}
	if strings.TrimSpace(ob.Type) == "" {
		ob.Type = prev.Type
	}
	if strings.TrimSpace(ob.ConfigJSON) == "" {
		ob.ConfigJSON = prev.ConfigJSON
	}

	norm, err := normalizeOutboundRecord(ob)
	if err != nil {
		return store.Outbound{}, err
	}
	norm.CreatedAt = prev.CreatedAt
	if norm.Name != prev.Name {
		if err := a.ensureOutboundNameNotInGroups(ctx, norm.Name); err != nil {
			return store.Outbound{}, err
		}
		if err := a.ensureOutboundNotReferenced(ctx, prev.Name, "rename"); err != nil {
			return store.Outbound{}, err
		}
	}
	if prev.Enabled && !norm.Enabled {
		if err := a.ensureOutboundNotReferenced(ctx, prev.Name, "disable"); err != nil {
			return store.Outbound{}, err
		}
	}

	updated, err := a.store.UpdateOutbound(ctx, norm)
	if err != nil {
		return store.Outbound{}, err
	}
	if prev.Enabled || norm.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if _, rbErr := a.store.UpdateOutbound(ctx, prev); rbErr != nil {
				return store.Outbound{}, errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and outbound rollback failed (%v)", err, rbErr),
					"inspect database and restart m-ui",
					err,
				)
			}
			return store.Outbound{}, err
		}
	}

	usages, err := a.collectUsages(ctx)
	if err == nil {
		if refs, ok := usages[updated.Name]; ok {
			updated.UsedBy = refs
		} else {
			updated.UsedBy = []store.OutboundUsage{}
		}
	}
	return updated, nil
}

func (a *App) SetOutboundEnabled(ctx context.Context, id int64, enabled bool) (store.Outbound, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetOutbound(ctx, id)
	if err != nil {
		return store.Outbound{}, err
	}
	if prev.Enabled == enabled {
		usages, err := a.collectUsages(ctx)
		if err != nil {
			return store.Outbound{}, err
		}
		if refs, ok := usages[prev.Name]; ok {
			prev.UsedBy = refs
		} else {
			prev.UsedBy = []store.OutboundUsage{}
		}
		return prev, nil
	}
	if prev.Enabled && !enabled {
		if err := a.ensureOutboundNotReferenced(ctx, prev.Name, "disable"); err != nil {
			return store.Outbound{}, err
		}
	}
	next := prev
	next.Enabled = enabled

	updated, err := a.store.UpdateOutbound(ctx, next)
	if err != nil {
		return store.Outbound{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.UpdateOutbound(ctx, prev); rbErr != nil {
			return store.Outbound{}, errs.New(
				errs.CodeConfigRollback,
				fmt.Sprintf("reload failed (%v) and outbound rollback failed (%v)", err, rbErr),
				"inspect database and restart m-ui",
				err,
			)
		}
		return store.Outbound{}, err
	}

	usages, err := a.collectUsages(ctx)
	if err == nil {
		if refs, ok := usages[updated.Name]; ok {
			updated.UsedBy = refs
		} else {
			updated.UsedBy = []store.OutboundUsage{}
		}
	}
	return updated, nil
}

func (a *App) DeleteOutbound(ctx context.Context, id int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetOutbound(ctx, id)
	if err != nil {
		return err
	}
	if err := a.ensureOutboundNotReferenced(ctx, prev.Name, "delete"); err != nil {
		return err
	}
	if err := a.store.DeleteOutbound(ctx, id); err != nil {
		return err
	}
	if prev.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.store.RestoreOutbound(ctx, prev); rbErr != nil {
				return errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and outbound restore failed (%v)", err, rbErr),
					"inspect database and restart m-ui",
					err,
				)
			}
			return err
		}
	}
	return nil
}
