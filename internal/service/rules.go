package service

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type RuleSet struct {
	Rules         []protocol.RuleSpec `json:"rules"`
	MatchOutbound string              `json:"match_outbound"`
}

type ruleRef struct {
	Position int
	Rule     store.Rule
}

func (r ruleRef) label() string {
	return fmt.Sprintf("#%d %s %s", r.Position, r.Rule.Type, r.Rule.Payload)
}

func toSpecs(rules []store.Rule) []protocol.RuleSpec {
	out := make([]protocol.RuleSpec, len(rules))
	for i, r := range rules {
		out[i] = protocol.RuleSpec(r)
	}
	return out
}

func toStoreRules(specs []protocol.RuleSpec) []store.Rule {
	out := make([]store.Rule, len(specs))
	for i, r := range specs {
		out[i] = store.Rule(r)
	}
	return out
}

func loadRuleSet(ctx context.Context, st *store.Store) (RuleSet, error) {
	rules, err := st.ListRules(ctx)
	if err != nil {
		return RuleSet{}, err
	}
	match, err := st.GetMatchOutbound(ctx)
	if err != nil {
		return RuleSet{}, err
	}
	return RuleSet{Rules: toSpecs(rules), MatchOutbound: match}, nil
}

func (a *App) enabledOutboundNames(ctx context.Context) (map[string]struct{}, error) {
	items, err := a.store.ListOutbounds(ctx, true)
	if err != nil {
		return nil, err
	}
	names := make(map[string]struct{}, len(items))
	for _, ob := range items {
		names[ob.Name] = struct{}{}
	}
	return names, nil
}

func (a *App) routeTargetNames(ctx context.Context) (map[string]struct{}, error) {
	names, err := a.enabledOutboundNames(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := a.store.ListProxyGroups(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		names[g.Name] = struct{}{}
	}
	return names, nil
}

func (a *App) ruleRefs(ctx context.Context) (protocol.RuleRefs, error) {
	outbounds, err := a.routeTargetNames(ctx)
	if err != nil {
		return protocol.RuleRefs{}, err
	}
	inbounds, err := a.store.ListInbounds(ctx, false)
	if err != nil {
		return protocol.RuleRefs{}, err
	}
	users, err := a.store.ListUsers(ctx)
	if err != nil {
		return protocol.RuleRefs{}, err
	}
	providers, err := a.store.ListRuleProviders(ctx, true)
	if err != nil {
		return protocol.RuleRefs{}, err
	}
	refs := protocol.RuleRefs{
		Outbounds: outbounds,
		Inbounds:  make(map[string]struct{}, len(inbounds)),
		Users:     make(map[string]struct{}, len(users)),
		Providers: make(map[string]struct{}, len(providers)),
	}
	for _, in := range inbounds {
		refs.Inbounds[in.Name] = struct{}{}
	}
	for _, u := range users {
		refs.Users[u.Username] = struct{}{}
	}
	for _, p := range providers {
		refs.Providers[p.Name] = struct{}{}
	}
	return refs, nil
}

func (a *App) GetRules(ctx context.Context) (RuleSet, error) {
	return loadRuleSet(ctx, a.store)
}

func (a *App) ReplaceRules(ctx context.Context, in RuleSet) (RuleSet, error) {
	a.mu.Lock()

	prev, err := loadRuleSet(ctx, a.store)
	if err != nil {
		a.mu.Unlock()
		return RuleSet{}, err
	}
	refs, err := a.ruleRefs(ctx)
	if err != nil {
		a.mu.Unlock()
		return RuleSet{}, err
	}
	norm, err := protocol.NormalizeAndValidateRules(in.Rules, refs)
	if err != nil {
		a.mu.Unlock()
		return RuleSet{}, err
	}
	match := strings.TrimSpace(in.MatchOutbound)
	if match == "" {
		match = prev.MatchOutbound
	}
	match, err = protocol.ValidateRuleOutbound(match, refs.Outbounds)
	if err != nil {
		a.mu.Unlock()
		return RuleSet{}, err
	}
	next := RuleSet{Rules: norm, MatchOutbound: match}

	if slices.Equal(prev.Rules, next.Rules) && prev.MatchOutbound == next.MatchOutbound {
		a.mu.Unlock()
		return next, nil
	}

	if err := a.store.ReplaceRules(ctx, toStoreRules(next.Rules), next.MatchOutbound); err != nil {
		a.mu.Unlock()
		return RuleSet{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if rbErr := a.store.ReplaceRules(ctx, toStoreRules(prev.Rules), prev.MatchOutbound); rbErr != nil {
			a.mu.Unlock()
			return RuleSet{}, errs.New(
				errs.CodeConfigRollback,
				fmt.Sprintf("reload failed (%v) and rules rollback failed (%v)", err, rbErr),
				"inspect database and restart m-ui",
				err,
			)
		}
		a.mu.Unlock()
		return RuleSet{}, err
	}

	var kickIDs []string
	if !slices.Equal(protocol.CompileRules(prev.Rules, prev.MatchOutbound), protocol.CompileRules(next.Rules, next.MatchOutbound)) {
		kickIDs = a.collector.ActiveConnIDs()
	}
	a.mu.Unlock()

	a.kickConnections(ctx, kickIDs)
	return next, nil
}

func (a *App) findRules(ctx context.Context, match func(store.Rule) bool) ([]ruleRef, error) {
	rules, err := a.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	var refs []ruleRef
	for i, r := range rules {
		if match(r) {
			refs = append(refs, ruleRef{Position: i + 1, Rule: r})
		}
	}
	return refs, nil
}

func formatRuleRefs(refs []ruleRef) string {
	labels := make([]string, len(refs))
	for i, r := range refs {
		labels[i] = r.label()
	}
	return strings.Join(labels, ", ")
}

func (a *App) ensureNameNotReferencedByRules(ctx context.Context, ruleType, kind, name, action string) error {
	refs, err := a.findRules(ctx, func(r store.Rule) bool { return r.Type == ruleType && r.Payload == name })
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		return nil
	}
	labels := formatRuleRefs(refs)
	return errs.New(
		errs.CodeConflict,
		fmt.Sprintf("Cannot %s %s %q while it is referenced by rules: %s.", action, kind, name, labels),
		"Update or remove those rules before trying again.",
		nil,
	)
}

func (a *App) collectInboundUsages(ctx context.Context) (map[string][]store.OutboundUsage, error) {
	rules, err := a.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	usages := map[string][]store.OutboundUsage{}
	for i, r := range rules {
		if r.Type != protocol.RuleInName {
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

func (a *App) ensureInboundNotReferenced(ctx context.Context, name, action string) error {
	return a.ensureNameNotReferencedByRules(ctx, protocol.RuleInName, "inbound", name, action)
}

func (a *App) ensureUserNotReferenced(ctx context.Context, username, action string) error {
	return a.ensureNameNotReferencedByRules(ctx, protocol.RuleInUser, "user", username, action)
}
