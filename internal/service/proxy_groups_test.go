package service

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type selectController struct {
	toggleController
	reloads  atomic.Int32
	picks    []string
	onReload func()
}

func (c *selectController) ReloadConfig(ctx context.Context, p string) error {
	c.reloads.Add(1)
	if c.onReload != nil {
		c.onReload()
	}
	return c.toggleController.ReloadConfig(ctx, p)
}

func (c *selectController) SelectProxy(_ context.Context, group, target string) error {
	c.picks = append(c.picks, group+"="+target)
	return nil
}

func (c *selectController) ProxyNows(context.Context) (map[string]string, error) {
	return map[string]string{"sel": "out-b"}, nil
}

func newGroupTestApp(t *testing.T, live bool) (*App, *selectController) {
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
	var v mihomo.Validator = &toggleValidator{}
	if live {
		bin, err := exec.LookPath("mihomo")
		if err != nil {
			t.Fatalf("mihomo binary required for live validation: %v", err)
		}
		v = mihomo.NewExecValidator(bin)
	}
	c := &selectController{}
	app := NewApp(st, paths, mihomo.NewPipeline(paths, v, c), c).WithPortChecker(func(string, int, string) error { return nil })
	return app, c
}

func mustOutbound(t *testing.T, app *App, name string) store.Outbound {
	t.Helper()
	ob, err := app.CreateOutbound(context.Background(), store.Outbound{
		Name: name, Type: protocol.OutboundSocks5, Server: "198.51.100.1", Port: 1080, Enabled: true,
		ConfigJSON: mustJSON(protocol.OutboundConfig{}),
	})
	if err != nil {
		t.Fatalf("CreateOutbound %s: %v", name, err)
	}
	return ob
}

func intp(v int) *int    { return &v }
func boolp(v bool) *bool { return &v }

func wantCode(t *testing.T, label string, err error, code string) {
	t.Helper()
	var ae *errs.AppError
	if !errors.As(err, &ae) || ae.Code != code {
		t.Fatalf("%s: expected %s, got %v", label, code, err)
	}
}

func group(name, typ string, members ...string) protocol.ProxyGroupSpec {
	return protocol.ProxyGroupSpec{Name: name, Type: typ, Proxies: members}
}

func TestProxyGroupsLiveMihomoAllTypesAndRulesBinding(t *testing.T) {
	ctx := context.Background()
	app, _ := newGroupTestApp(t, true)
	mustOutbound(t, app, "out-a")
	mustOutbound(t, app, "out-b")

	sel := group("sel", protocol.GroupSelect, "out-a", "out-b", "DIRECT")
	sel.DefaultSelected = "out-b"
	ut := group("ut", protocol.GroupURLTest, "out-a", "out-b")
	ut.Tolerance = intp(50)
	ut.Timeout = intp(3000)
	ut.MaxFailedTimes = intp(3)
	ut.ExpectedStatus = "200/204/300-399"
	fb := group("fb", protocol.GroupFallback, "out-a", "DIRECT")
	fb.URL = "http://example.com/health"
	fb.Interval = intp(0)
	fb.Lazy = boolp(false)
	lb := group("lb", protocol.GroupLoadBalance, "out-a", "out-b")
	lb.Strategy = protocol.StrategyConsistentHashing
	lb.HashKey = protocol.HashKeyInUser
	lb2 := group("lb2", protocol.GroupLoadBalance, "out-a", "out-b")
	lb2.Strategy = protocol.StrategyStickySessions
	lb2.DisableUDP = true
	top := group("top", protocol.GroupSelect, "sel", "ut", "fb", "lb", "lb2", "REJECT")

	for _, g := range []protocol.ProxyGroupSpec{sel, ut, fb, lb, lb2, top} {
		if _, err := app.CreateProxyGroup(ctx, g); err != nil {
			t.Fatalf("create %s: %v", g.Name, err)
		}
	}

	rs, err := app.ReplaceRules(ctx, RuleSet{
		Rules:         []protocol.RuleSpec{{Enabled: true, Type: protocol.RuleDomainSuffix, Payload: "example.com", Outbound: "sel"}},
		MatchOutbound: "top",
	})
	if err != nil || rs.MatchOutbound != "top" {
		t.Fatalf("rules bound to groups: %+v %v", rs, err)
	}

	spec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec: %v", err)
	}
	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	for _, want := range []string{"proxy-groups:", "strategy: consistent-hashing", "hash-key: in-user", "default-selected: out-b", "MATCH,top"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("rendered config missing %q:\n%s", want, data)
		}
	}

	views, err := app.ListProxyGroups(ctx)
	if err != nil {
		t.Fatalf("ListProxyGroups: %v", err)
	}
	byName := map[string]ProxyGroupView{}
	for _, v := range views {
		byName[v.Name] = v
	}
	if byName["sel"].Now != "out-b" || len(byName["sel"].UsedBy) < 2 {
		t.Fatalf("sel now/used_by wrong: %+v", byName["sel"])
	}
	if byName["ut"].Interval == nil || *byName["ut"].Interval != 300 || byName["ut"].Lazy == nil || !*byName["ut"].Lazy || byName["ut"].URL != protocol.DefaultProbeURL {
		t.Fatalf("probe defaults not applied: %+v", byName["ut"])
	}
}

func TestProxyGroupsOmittedWhenEmpty(t *testing.T) {
	app, _ := newGroupTestApp(t, false)
	spec, err := app.BuildInitialConfigSpec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "proxy-groups") {
		t.Fatalf("empty groups must omit proxy-groups:\n%s", data)
	}
}

func TestProxyGroupValidation(t *testing.T) {
	ctx := context.Background()
	app, _ := newGroupTestApp(t, false)
	mustOutbound(t, app, "out-a")

	rr := group("rr", protocol.GroupLoadBalance, "out-a")
	rr.Strategy = protocol.StrategyRoundRobin
	rr.HashKey = protocol.HashKeyInUser
	_, err := app.CreateProxyGroup(ctx, rr)
	wantCode(t, "round-robin + hash-key", err, errs.CodeValidationError)

	badHash := group("bh", protocol.GroupLoadBalance, "out-a")
	badHash.Strategy = protocol.StrategyStickySessions
	badHash.HashKey = "src-ip"
	_, err = app.CreateProxyGroup(ctx, badHash)
	wantCode(t, "bad hash-key", err, errs.CodeValidationError)

	cases := map[string]protocol.ProxyGroupSpec{
		"empty members":  group("g1", protocol.GroupSelect),
		"unknown member": group("g2", protocol.GroupSelect, "ghost"),
		"member case":    group("g3", protocol.GroupSelect, "OUT-A"),
		"duplicate":      group("g4", protocol.GroupSelect, "out-a", "out-a"),
		"comma name":     group("g,5", protocol.GroupSelect, "out-a"),
		"control name":   group("g\n6", protocol.GroupSelect, "out-a"),
		"bad type":       group("g7", "relay", "out-a"),
		"select + probe": func() protocol.ProxyGroupSpec {
			g := group("g8", protocol.GroupSelect, "out-a")
			g.URL = "http://x.test"
			return g
		}(),
		"default not in": func() protocol.ProxyGroupSpec {
			g := group("g9", protocol.GroupSelect, "out-a")
			g.DefaultSelected = "DIRECT"
			return g
		}(),
		"bad url scheme": func() protocol.ProxyGroupSpec {
			g := group("g10", protocol.GroupFallback, "out-a")
			g.URL = "ftp://x.test"
			return g
		}(),
		"negative": func() protocol.ProxyGroupSpec {
			g := group("g11", protocol.GroupFallback, "out-a")
			g.Interval = intp(-1)
			return g
		}(),
		"bad status": func() protocol.ProxyGroupSpec {
			g := group("g12", protocol.GroupFallback, "out-a")
			g.ExpectedStatus = "2xx"
			return g
		}(),
		"tolerance on fb": func() protocol.ProxyGroupSpec {
			g := group("g13", protocol.GroupFallback, "out-a")
			g.Tolerance = intp(5)
			return g
		}(),
		"negative tol": func() protocol.ProxyGroupSpec {
			g := group("g14", protocol.GroupURLTest, "out-a")
			g.Tolerance = intp(-1)
			return g
		}(),
	}
	for label, g := range cases {
		_, err := app.CreateProxyGroup(ctx, g)
		wantCode(t, label, err, errs.CodeValidationError)
	}
	if n, _ := app.store.CountProxyGroups(ctx); n != 0 {
		t.Fatalf("rejected groups must not persist, got %d", n)
	}
}

func TestProxyGroupNamespaceCyclesAndReferences(t *testing.T) {
	ctx := context.Background()
	app, _ := newGroupTestApp(t, false)
	out := mustOutbound(t, app, "out-a")

	a, err := app.CreateProxyGroup(ctx, group("grp-a", protocol.GroupSelect, "out-a"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = app.CreateProxyGroup(ctx, group("OUT-A", protocol.GroupSelect, "out-a"))
	wantCode(t, "group vs outbound", err, errs.CodeConflict)
	_, err = app.CreateProxyGroup(ctx, group("GRP-A", protocol.GroupSelect, "out-a"))
	wantCode(t, "group vs group", err, errs.CodeConflict)
	_, err = app.CreateOutbound(ctx, store.Outbound{Name: "Grp-A", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: "{}"})
	wantCode(t, "outbound vs group", err, errs.CodeConflict)
	for _, name := range []string{"DIRECT", "reject", "Compatible", "pass", "global"} {
		_, err = app.CreateProxyGroup(ctx, group(name, protocol.GroupSelect, "out-a"))
		wantCode(t, "reserved "+name, err, errs.CodeConflict)
	}
	b := mustOutbound(t, app, "out-b")
	b.Name = "GRP-A"
	_, err = app.UpdateOutbound(ctx, b)
	wantCode(t, "outbound rename onto group", err, errs.CodeConflict)

	_, err = app.CreateProxyGroup(ctx, group("selfish", protocol.GroupSelect, "selfish"))
	wantCode(t, "self reference", err, errs.CodeConflict)

	g1, _ := app.CreateProxyGroup(ctx, group("g1", protocol.GroupSelect, "grp-a"))
	g2, _ := app.CreateProxyGroup(ctx, group("g2", protocol.GroupSelect, "g1"))
	g3, _ := app.CreateProxyGroup(ctx, group("g3", protocol.GroupSelect, "g2"))
	closeLoop := group("grp-a", protocol.GroupSelect, "g1")
	closeLoop.ID = a.ID
	_, err = app.UpdateProxyGroup(ctx, closeLoop)
	wantCode(t, "2-node cycle", err, errs.CodeConflict)
	closeLoop.Proxies = []string{"g3"}
	_, err = app.UpdateProxyGroup(ctx, closeLoop)
	wantCode(t, "4-node cycle", err, errs.CodeConflict)
	two := group("g1", protocol.GroupSelect, "g2")
	two.ID = g1.ID
	_, err = app.UpdateProxyGroup(ctx, two)
	wantCode(t, "g1<->g2 cycle", err, errs.CodeConflict)
	three := group("g1", protocol.GroupSelect, "g3")
	three.ID = g1.ID
	_, err = app.UpdateProxyGroup(ctx, three)
	wantCode(t, "g1->g3->g2->g1 cycle", err, errs.CodeConflict)

	err = app.DeleteOutbound(ctx, out.ID)
	wantCode(t, "delete referenced outbound", err, errs.CodeConflict)
	_, err = app.SetOutboundEnabled(ctx, out.ID, false)
	wantCode(t, "disable referenced outbound", err, errs.CodeConflict)
	out.Name = "OUT-A"
	_, err = app.UpdateOutbound(ctx, out)
	wantCode(t, "case-rename referenced outbound", err, errs.CodeConflict)

	err = app.DeleteProxyGroup(ctx, a.ID)
	wantCode(t, "delete referenced group", err, errs.CodeConflict)
	rename := group("GRP-A", protocol.GroupSelect, "out-a")
	rename.ID = a.ID
	_, err = app.UpdateProxyGroup(ctx, rename)
	wantCode(t, "case-rename referenced group", err, errs.CodeConflict)

	if _, err := app.ReplaceRules(ctx, RuleSet{
		Rules:         []protocol.RuleSpec{{Enabled: true, Type: protocol.RuleDomain, Payload: "a.test", Outbound: "g3"}},
		MatchOutbound: "g3",
	}); err != nil {
		t.Fatalf("rules -> group: %v", err)
	}
	err = app.DeleteProxyGroup(ctx, g3.ID)
	wantCode(t, "delete group used by rules/MATCH", err, errs.CodeConflict)
	g3r := group("g3-renamed", protocol.GroupSelect, "g2")
	g3r.ID = g3.ID
	_, err = app.UpdateProxyGroup(ctx, g3r)
	wantCode(t, "rename group used by rules", err, errs.CodeConflict)
	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{{Enabled: true, Type: protocol.RuleDomain, Payload: "a.test", Outbound: "G3"}}}); err == nil {
		t.Fatal("rule target must be exact case")
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{}, MatchOutbound: "DIRECT"}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.UpdateProxyGroup(ctx, g3r); err != nil {
		t.Fatalf("rename after release: %v", err)
	}
	for _, id := range []int64{g3.ID, g2.ID, g1.ID} {
		if err := app.DeleteProxyGroup(ctx, id); err != nil {
			t.Fatalf("delete chain %d: %v", id, err)
		}
	}
	if err := app.DeleteProxyGroup(ctx, a.ID); err != nil {
		t.Fatalf("delete leaf: %v", err)
	}
}

func TestProxyGroupReloadFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	app, c := newGroupTestApp(t, false)
	mustOutbound(t, app, "out-a")

	c.failReload.Store(true)
	_, err := app.CreateProxyGroup(ctx, group("g", protocol.GroupSelect, "out-a"))
	if err == nil {
		t.Fatal("expected reload failure")
	}
	if n, _ := app.store.CountProxyGroups(ctx); n != 0 {
		t.Fatalf("create must roll back, got %d groups", n)
	}

	g, err := app.CreateProxyGroup(ctx, group("g", protocol.GroupSelect, "out-a"))
	if err != nil {
		t.Fatal(err)
	}
	prevRow, err := app.store.GetProxyGroup(ctx, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	upd := group("g", protocol.GroupSelect, "out-a", "DIRECT")
	upd.ID = g.ID
	c.failReload.Store(true)
	if _, err := app.UpdateProxyGroup(ctx, upd); err == nil {
		t.Fatal("expected reload failure")
	}
	got, _ := app.GetProxyGroup(ctx, g.ID)
	if len(got.Proxies) != 1 || got.UpdatedAt != prevRow.UpdatedAt {
		t.Fatalf("update must roll back members and updated_at, got %+v (want updated_at %d)", got, prevRow.UpdatedAt)
	}

	c.failReload.Store(true)
	if err := app.DeleteProxyGroup(ctx, g.ID); err == nil {
		t.Fatal("expected reload failure")
	}
	if _, err := app.GetProxyGroup(ctx, g.ID); err != nil {
		t.Fatalf("delete must restore group: %v", err)
	}
}

func TestProxyGroupRollbackFailureReturnsCodeConfigRollback(t *testing.T) {
	ctx := context.Background()
	app, c := newGroupTestApp(t, false)
	mustOutbound(t, app, "out-a")
	g, err := app.CreateProxyGroup(ctx, group("g", protocol.GroupSelect, "out-a"))
	if err != nil {
		t.Fatal(err)
	}

	c.onReload = func() { _ = app.store.Close() }
	c.failReload.Store(true)
	upd := group("g", protocol.GroupSelect, "out-a", "DIRECT")
	upd.ID = g.ID
	_, err = app.UpdateProxyGroup(ctx, upd)
	wantCode(t, "update rollback failure", err, errs.CodeConfigRollback)
}

func TestSelectProxyGroupIsRuntimeOnly(t *testing.T) {
	ctx := context.Background()
	app, c := newGroupTestApp(t, false)
	mustOutbound(t, app, "out-a")
	mustOutbound(t, app, "out-b")
	sel, err := app.CreateProxyGroup(ctx, group("sel", protocol.GroupSelect, "out-a", "out-b"))
	if err != nil {
		t.Fatal(err)
	}
	ut, err := app.CreateProxyGroup(ctx, group("ut", protocol.GroupURLTest, "out-a"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{
		Rules:         []protocol.RuleSpec{{Enabled: true, Type: protocol.RuleDomainSuffix, Payload: "example.com", Outbound: "sel"}},
		MatchOutbound: "DIRECT",
	}); err != nil {
		t.Fatalf("bind rule to sel: %v", err)
	}

	reloadsBefore := c.reloads.Load()
	view, err := app.SelectProxyGroup(ctx, sel.ID, "out-b")
	if err != nil || view.Now != "out-b" {
		t.Fatalf("select: %+v %v", view, err)
	}
	if len(view.UsedBy) != 1 {
		t.Fatalf("select must return real UsedBy, got %+v", view.UsedBy)
	}
	if len(c.picks) != 1 || c.picks[0] != "sel=out-b" {
		t.Fatalf("controller picks: %v", c.picks)
	}
	if c.reloads.Load() != reloadsBefore {
		t.Fatal("select must not reload mihomo")
	}

	_, err = app.SelectProxyGroup(ctx, sel.ID, "ghost")
	wantCode(t, "non-member target", err, errs.CodeValidationError)
	_, err = app.SelectProxyGroup(ctx, sel.ID, "OUT-B")
	wantCode(t, "case-mismatch target", err, errs.CodeValidationError)
	_, err = app.SelectProxyGroup(ctx, ut.ID, "out-a")
	wantCode(t, "non-select group", err, errs.CodeValidationError)
	_, err = app.SelectProxyGroup(ctx, 9999, "out-a")
	wantCode(t, "missing group", err, errs.CodeNotFound)
	if len(c.picks) != 1 {
		t.Fatalf("rejected selects must not reach controller: %v", c.picks)
	}
}

func TestProxyGroupIncludeAllProxiesEndToEnd(t *testing.T) {
	ctx := context.Background()
	app, c := newGroupTestApp(t, true)

	// 1. All 4 group types pass live mihomo -t with 0 enabled outbounds and empty proxies.
	for _, gt := range protocol.SupportedProxyGroupTypes() {
		created, err := app.CreateProxyGroup(ctx, protocol.ProxyGroupSpec{
			Name: "grp-" + gt,
			Type: gt,
			ProxyGroupOptions: protocol.ProxyGroupOptions{
				IncludeAllProxies: true,
				ExcludeType:       "direct|reject",
			},
		})
		if err != nil {
			t.Fatalf("CreateProxyGroup(%s) with 0 outbounds failed: %v", gt, err)
		}
		if len(created.Proxies) != 0 || !created.IncludeAllProxies || created.ExcludeType != "direct|reject" {
			t.Fatalf("unexpected created group: %+v", created)
		}
	}

	// Verify rendered YAML outputs include-all-proxies and exclude-type and omits proxies: inside proxy-groups.
	spec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec: %v", err)
	}
	rawYAML, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	ys := string(rawYAML)
	if !strings.Contains(ys, "include-all-proxies: true") || !strings.Contains(ys, "exclude-type: direct|reject") {
		t.Fatalf("expected include-all-proxies and exclude-type in YAML:\n%s", ys)
	}
	pgIdx := strings.Index(ys, "\nproxy-groups:\n")
	if pgIdx < 0 {
		t.Fatalf("missing proxy-groups section:\n%s", ys)
	}
	pgSection := ys[pgIdx+1:]
	for _, nextKey := range []string{"\ndns:\n", "\nsniffer:\n", "\nrules:\n"} {
		if end := strings.Index(pgSection, nextKey); end > 0 {
			pgSection = pgSection[:end]
			break
		}
	}
	for _, line := range strings.Split(pgSection, "\n") {
		if strings.TrimSpace(line) == "proxies:" || strings.HasPrefix(strings.TrimSpace(line), "proxies: ") {
			t.Fatalf("expected proxies key omitted inside empty dynamic proxy-groups:\n%s", pgSection)
		}
	}

	// 2. Create enabled outbounds (socks5, direct, disabled http) and verify dynamic group does NOT lock them.
	out1, err := app.CreateOutbound(ctx, store.Outbound{
		Name: "out-1", Type: protocol.OutboundSocks5, Server: "198.51.100.1", Port: 1080, Enabled: true, ConfigJSON: `{}`,
	})
	if err != nil {
		t.Fatalf("CreateOutbound out-1: %v", err)
	}
	outDirect, err := app.CreateOutbound(ctx, store.Outbound{
		Name: "out-direct", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: `{}`,
	})
	if err != nil {
		t.Fatalf("CreateOutbound out-direct: %v", err)
	}
	outDisabled, err := app.CreateOutbound(ctx, store.Outbound{
		Name: "out-off", Type: protocol.OutboundHTTP, Server: "198.51.100.2", Port: 8080, Enabled: false, ConfigJSON: `{}`,
	})
	if err != nil {
		t.Fatalf("CreateOutbound out-off: %v", err)
	}
	if len(out1.UsedBy) != 0 || len(outDirect.UsedBy) != 0 {
		t.Fatalf("dynamic include_all_proxies must not record UsedBy locks: out1=%+v direct=%+v", out1.UsedBy, outDirect.UsedBy)
	}

	// Look up the select group and test SelectProxyGroup on dynamic vs excluded vs disabled.
	groups, err := app.ListProxyGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var selID int64
	for _, g := range groups {
		if g.Name == "grp-select" {
			selID = g.ID
			break
		}
	}
	if _, err := app.SelectProxyGroup(ctx, selID, "out-1"); err != nil {
		t.Fatalf("SelectProxyGroup dynamic out-1 failed: %v", err)
	}
	_, err = app.SelectProxyGroup(ctx, selID, outDirect.Name)
	wantCode(t, "excluded outbound select", err, errs.CodeValidationError)
	_, err = app.SelectProxyGroup(ctx, selID, outDisabled.Name)
	wantCode(t, "disabled outbound select", err, errs.CodeValidationError)
	if len(c.picks) != 1 || c.picks[0] != "grp-select=out-1" {
		t.Fatalf("unexpected controller picks: %v", c.picks)
	}

	// 3. Set default_selected to dynamic out-1, then delete out-1 (must NOT 409 and mihomo -t stays green!).
	if _, err := app.UpdateProxyGroup(ctx, protocol.ProxyGroupSpec{
		ID: selID, Name: "grp-select", Type: protocol.GroupSelect, Proxies: []string{},
		ProxyGroupOptions: protocol.ProxyGroupOptions{
			IncludeAllProxies: true, ExcludeType: "direct|reject", DefaultSelected: "out-1",
		},
	}); err != nil {
		t.Fatalf("UpdateProxyGroup default_selected=out-1 failed: %v", err)
	}
	if err := app.DeleteOutbound(ctx, out1.ID); err != nil {
		t.Fatalf("dynamic group must not block DeleteOutbound with 409: %v", err)
	}

	// 4. Explicit pinned member still blocks DeleteOutbound with 409; rule referencing group blocks DeleteProxyGroup.
	pinned, err := app.CreateOutbound(ctx, store.Outbound{
		Name: "out-pin", Type: protocol.OutboundSocks5, Server: "198.51.100.3", Port: 1080, Enabled: true, ConfigJSON: `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	pinGrp, err := app.CreateProxyGroup(ctx, protocol.ProxyGroupSpec{
		Name: "grp-pin", Type: protocol.GroupSelect, Proxies: []string{pinned.Name},
		ProxyGroupOptions: protocol.ProxyGroupOptions{IncludeAllProxies: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, "explicit pinned outbound delete", app.DeleteOutbound(ctx, pinned.ID), errs.CodeConflict)

	if _, err := app.ReplaceRules(ctx, RuleSet{
		Rules:         []protocol.RuleSpec{{Enabled: true, Type: protocol.RuleDomainSuffix, Payload: "example.com", Outbound: pinGrp.Name}},
		MatchOutbound: "DIRECT",
	}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "referenced dynamic group delete", app.DeleteProxyGroup(ctx, pinGrp.ID), errs.CodeConflict)
}
