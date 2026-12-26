package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

const usageKindGroup = "proxy_group"

type ProxyGroupView struct {
	protocol.ProxyGroupSpec
	Now       string                `json:"now,omitempty"`
	UsedBy    []store.OutboundUsage `json:"used_by"`
	CreatedAt int64                 `json:"created_at"`
	UpdatedAt int64                 `json:"updated_at"`
}

func groupRowToSpec(g store.ProxyGroup) (protocol.ProxyGroupSpec, error) {
	spec := protocol.ProxyGroupSpec{ID: g.ID, Name: g.Name, Type: g.Type}
	if err := json.Unmarshal([]byte(g.ProxiesJSON), &spec.Proxies); err != nil {
		return protocol.ProxyGroupSpec{}, errs.New(errs.CodeStoreError, "corrupt proxy group members", "recreate the proxy group", err)
	}
	if spec.Proxies == nil {
		spec.Proxies = []string{}
	}
	if err := json.Unmarshal([]byte(g.OptionsJSON), &spec.ProxyGroupOptions); err != nil {
		return protocol.ProxyGroupSpec{}, errs.New(errs.CodeStoreError, "corrupt proxy group options", "recreate the proxy group", err)
	}
	return spec, nil
}

func groupSpecToRow(spec protocol.ProxyGroupSpec) (store.ProxyGroup, error) {
	memberList := spec.Proxies
	if memberList == nil {
		memberList = []string{}
	}
	proxies, err := json.Marshal(memberList)
	if err != nil {
		return store.ProxyGroup{}, errs.New(errs.CodeValidationError, "Failed to encode proxy group members.", "Check the form fields and try again.", err)
	}
	opts, err := json.Marshal(spec.ProxyGroupOptions)
	if err != nil {
		return store.ProxyGroup{}, errs.New(errs.CodeValidationError, "Failed to encode proxy group options.", "Check the form fields and try again.", err)
	}
	return store.ProxyGroup{ID: spec.ID, Name: spec.Name, Type: spec.Type, ProxiesJSON: string(proxies), OptionsJSON: string(opts)}, nil
}

func loadProxyGroupSpecs(ctx context.Context, st *store.Store) ([]protocol.ProxyGroupSpec, []store.ProxyGroup, error) {
	rows, err := st.ListProxyGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	specs := make([]protocol.ProxyGroupSpec, 0, len(rows))
	for _, r := range rows {
		spec, err := groupRowToSpec(r)
		if err != nil {
			return nil, nil, err
		}
		specs = append(specs, spec)
	}
	return specs, rows, nil
}

func compileProxyGroups(specs []protocol.ProxyGroupSpec) []map[string]any {
	if len(specs) == 0 {
		return nil
	}
	out := make([]map[string]any, len(specs))
	for i, s := range specs {
		out[i] = protocol.CompileProxyGroup(s)
	}
	return out
}

func dynamicOutboundNames(items []store.Outbound, excludeType string) []string {
	list := make([]protocol.DynamicOutbound, len(items))
	for i, ob := range items {
		list[i] = protocol.DynamicOutbound{Name: ob.Name, Type: ob.Type, Enabled: ob.Enabled}
	}
	return protocol.MatchDynamicGroupOutbounds(list, excludeType)
}

func (a *App) groupRefs(ctx context.Context, excludeID int64) (protocol.GroupRefs, error) {
	items, err := a.store.ListOutbounds(ctx, true)
	if err != nil {
		return protocol.GroupRefs{}, err
	}
	outbounds := make(map[string]struct{}, len(items))
	outboundTypes := make(map[string]string, len(items))
	for _, ob := range items {
		outbounds[ob.Name] = struct{}{}
		outboundTypes[ob.Name] = ob.Type
	}
	specs, _, err := loadProxyGroupSpecs(ctx, a.store)
	if err != nil {
		return protocol.GroupRefs{}, err
	}
	groups := make(map[string][]string, len(specs))
	for _, s := range specs {
		if s.ID != excludeID {
			groups[s.Name] = s.Proxies
		}
	}
	return protocol.GroupRefs{Outbounds: outbounds, OutboundTypes: outboundTypes, Groups: groups}, nil
}

func (a *App) ensureOutboundNameNotInGroups(ctx context.Context, name string) error {
	groups, err := a.store.ListProxyGroups(ctx)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if strings.EqualFold(g.Name, name) {
			return errs.New(errs.CodeConflict, fmt.Sprintf("The name %q is already used by a proxy group.", name), "Choose a name unique across outbounds and proxy groups.", nil)
		}
	}
	return nil
}

func (a *App) ensureGroupNameNotInOutbounds(ctx context.Context, name string) error {
	obs, err := a.store.ListOutbounds(ctx, false)
	if err != nil {
		return err
	}
	for _, ob := range obs {
		if strings.EqualFold(ob.Name, name) {
			return errs.New(errs.CodeConflict, fmt.Sprintf("The name %q is already used by an outbound.", name), "Choose a name unique across outbounds and proxy groups.", nil)
		}
	}
	return nil
}

func (a *App) groupViews(ctx context.Context, rows []store.ProxyGroup) ([]ProxyGroupView, error) {
	usages, err := a.collectUsages(ctx)
	if err != nil {
		return nil, err
	}
	nows := a.runtimeNows(ctx)
	out := make([]ProxyGroupView, 0, len(rows))
	for _, r := range rows {
		spec, err := groupRowToSpec(r)
		if err != nil {
			return nil, err
		}
		used := usages[spec.Name]
		if used == nil {
			used = []store.OutboundUsage{}
		}
		out = append(out, ProxyGroupView{ProxyGroupSpec: spec, Now: nows[spec.Name], UsedBy: used, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

func (a *App) runtimeNows(ctx context.Context) map[string]string {
	pc, ok := a.controller.(mihomo.ProxyController)
	if !ok {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nows, err := pc.ProxyNows(cctx)
	if err != nil {
		return nil
	}
	return nows
}

func (a *App) ListProxyGroups(ctx context.Context) ([]ProxyGroupView, error) {
	rows, err := a.store.ListProxyGroups(ctx)
	if err != nil {
		return nil, err
	}
	return a.groupViews(ctx, rows)
}

func (a *App) GetProxyGroup(ctx context.Context, id int64) (ProxyGroupView, error) {
	row, err := a.store.GetProxyGroup(ctx, id)
	if err != nil {
		return ProxyGroupView{}, err
	}
	views, err := a.groupViews(ctx, []store.ProxyGroup{row})
	if err != nil {
		return ProxyGroupView{}, err
	}
	return views[0], nil
}

func rollbackErr(err, rbErr error, what string) error {
	return errs.New(
		errs.CodeConfigRollback,
		fmt.Sprintf("reload failed (%v) and %s rollback failed (%v)", err, what, rbErr),
		"inspect database and restart m-ui",
		err,
	)
}

func (a *App) CreateProxyGroup(ctx context.Context, in protocol.ProxyGroupSpec) (ProxyGroupView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	in.ID = 0
	refs, err := a.groupRefs(ctx, 0)
	if err != nil {
		return ProxyGroupView{}, err
	}
	norm, err := protocol.NormalizeAndValidateProxyGroup(in, refs)
	if err != nil {
		return ProxyGroupView{}, err
	}
	if err := a.ensureGroupNameNotInOutbounds(ctx, norm.Name); err != nil {
		return ProxyGroupView{}, err
	}
	row, err := groupSpecToRow(norm)
	if err != nil {
		return ProxyGroupView{}, err
	}
	created, err := a.store.CreateProxyGroup(ctx, row)
	if err != nil {
		return ProxyGroupView{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if rbErr := a.store.DeleteProxyGroup(ctx, created.ID); rbErr != nil {
			return ProxyGroupView{}, rollbackErr(err, rbErr, "proxy group")
		}
		return ProxyGroupView{}, err
	}
	return a.GetProxyGroup(ctx, created.ID)
}

func (a *App) UpdateProxyGroup(ctx context.Context, in protocol.ProxyGroupSpec) (ProxyGroupView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetProxyGroup(ctx, in.ID)
	if err != nil {
		return ProxyGroupView{}, err
	}
	refs, err := a.groupRefs(ctx, in.ID)
	if err != nil {
		return ProxyGroupView{}, err
	}
	norm, err := protocol.NormalizeAndValidateProxyGroup(in, refs)
	if err != nil {
		return ProxyGroupView{}, err
	}
	if norm.Name != prev.Name {
		if err := a.ensureGroupNameNotInOutbounds(ctx, norm.Name); err != nil {
			return ProxyGroupView{}, err
		}
		if err := a.ensureNameNotReferenced(ctx, "proxy group", prev.Name, "rename"); err != nil {
			return ProxyGroupView{}, err
		}
	}
	row, err := groupSpecToRow(norm)
	if err != nil {
		return ProxyGroupView{}, err
	}
	if _, err := a.store.UpdateProxyGroup(ctx, row); err != nil {
		return ProxyGroupView{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if rbErr := a.store.RestoreProxyGroupSnapshot(ctx, prev); rbErr != nil {
			return ProxyGroupView{}, rollbackErr(err, rbErr, "proxy group")
		}
		return ProxyGroupView{}, err
	}
	return a.GetProxyGroup(ctx, in.ID)
}

func (a *App) DeleteProxyGroup(ctx context.Context, id int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetProxyGroup(ctx, id)
	if err != nil {
		return err
	}
	if err := a.ensureNameNotReferenced(ctx, "proxy group", prev.Name, "delete"); err != nil {
		return err
	}
	if err := a.store.DeleteProxyGroup(ctx, id); err != nil {
		return err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if rbErr := a.store.RestoreProxyGroup(ctx, prev); rbErr != nil {
			return rollbackErr(err, rbErr, "proxy group restore")
		}
		return err
	}
	return nil
}

func (a *App) SelectProxyGroup(ctx context.Context, id int64, target string) (ProxyGroupView, error) {
	row, err := a.store.GetProxyGroup(ctx, id)
	if err != nil {
		return ProxyGroupView{}, err
	}
	spec, err := groupRowToSpec(row)
	if err != nil {
		return ProxyGroupView{}, err
	}
	if spec.Type != protocol.GroupSelect {
		return ProxyGroupView{}, errs.New(errs.CodeValidationError, "Only select groups can be switched manually.", "Use a select group.", nil)
	}
	target = strings.TrimSpace(target)
	allowed := slices.Contains(spec.Proxies, target)
	if !allowed && spec.IncludeAllProxies {
		obs, err := a.store.ListOutbounds(ctx, true)
		if err != nil {
			return ProxyGroupView{}, err
		}
		allowed = slices.Contains(dynamicOutboundNames(obs, spec.ExcludeType), target)
	}
	if !allowed {
		return ProxyGroupView{}, errs.New(errs.CodeValidationError, fmt.Sprintf("%q is not a member of group %q.", target, spec.Name), "Pick one of the group members or a matching enabled outbound.", nil)
	}
	pc, ok := a.controller.(mihomo.ProxyController)
	if !ok {
		return ProxyGroupView{}, errs.New(errs.CodeMihomoUnavailable, "runtime controller does not support proxy selection", "verify m-ui serve is running", nil)
	}
	if err := pc.SelectProxy(ctx, spec.Name, target); err != nil {
		return ProxyGroupView{}, err
	}
	usages, err := a.collectUsages(ctx)
	if err != nil {
		return ProxyGroupView{}, err
	}
	used := usages[spec.Name]
	if used == nil {
		used = []store.OutboundUsage{}
	}
	view := ProxyGroupView{ProxyGroupSpec: spec, Now: target, UsedBy: used, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt}
	return view, nil
}
