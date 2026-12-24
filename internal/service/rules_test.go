package service

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type kickSpyController struct {
	mu          sync.Mutex
	kicked      []string
	lockBlocked bool
	app         *App
}

func (c *kickSpyController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "v1.19.35"}, nil
}
func (c *kickSpyController) ReloadConfig(context.Context, string) error { return nil }
func (c *kickSpyController) DeleteConnection(_ context.Context, id string) error {
	if c.app != nil {
		if !c.app.mu.TryLock() {
			c.mu.Lock()
			c.lockBlocked = true
			c.mu.Unlock()
		} else {
			c.app.mu.Unlock()
		}
	}
	c.mu.Lock()
	c.kicked = append(c.kicked, id)
	c.mu.Unlock()
	return nil
}

func (c *kickSpyController) kickedIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.kicked)
}

func rule(rType, payload, outbound string) protocol.RuleSpec {
	return protocol.RuleSpec{Enabled: true, Type: rType, Payload: payload, Outbound: outbound}
}

func renderedRules(t *testing.T, app *App) ([]byte, []string) {
	t.Helper()
	spec, err := app.BuildInitialConfigSpec(context.Background())
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec: %v", err)
	}
	raw, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	var parsed struct {
		Rules     []string         `yaml:"rules"`
		Listeners []map[string]any `yaml:"listeners"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if strings.Contains(string(raw), "sub-rules") {
		t.Fatalf("sub-rules must never be rendered:\n%s", raw)
	}
	for _, l := range parsed.Listeners {
		for _, k := range []string{"rule", "proxy", "routing-mark"} {
			if _, ok := l[k]; ok {
				t.Fatalf("listener carries routing key %q: %v", k, l)
			}
		}
	}
	return raw, parsed.Rules
}

func mihomoCheck(t *testing.T, bin, mihomoDir string, yamlBytes []byte) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "rules-live.yaml")
	if err := os.WriteFile(cfgPath, yamlBytes, 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	out, err := exec.CommandContext(context.Background(), bin, "-t", "-d", mihomoDir, "-f", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("real mihomo -t failed: %v\n%s\nyaml:\n%s", err, out, yamlBytes)
	}
}

func TestRulesLiveMihomoCoversAllTypesAndMatch(t *testing.T) {
	bin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary required for live validation: %v", err)
	}
	ctx := context.Background()
	app, paths, _, _, _ := newTestApp(t)

	raw, rules := renderedRules(t, app)
	if !slices.Equal(rules, []string{"MATCH,DIRECT"}) {
		t.Fatalf("expected [MATCH,DIRECT], got %v", rules)
	}
	mihomoCheck(t, bin, paths.MihomoDir, raw)

	if _, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-direct", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: "{}"}); err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	for _, match := range []string{"REJECT", "out-direct", "DIRECT"} {
		if _, err := app.ReplaceRules(ctx, RuleSet{MatchOutbound: match}); err != nil {
			t.Fatalf("ReplaceRules match=%s: %v", match, err)
		}
		raw, rules = renderedRules(t, app)
		if !slices.Equal(rules, []string{"MATCH," + match}) {
			t.Fatalf("expected [MATCH,%s], got %v", match, rules)
		}
		mihomoCheck(t, bin, paths.MihomoDir, raw)
	}

	if _, err := app.CreateInbound(ctx, store.Inbound{Name: "in-live", Protocol: protocol.TypeSS2022, Port: 21234, Enabled: true}); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	if _, err := app.CreateUser(ctx, "alice", "", true); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	disabled := rule(protocol.RuleDomain, "disabled.example", "REJECT")
	disabled.Enabled = false
	in := RuleSet{
		MatchOutbound: "out-direct",
		Rules: []protocol.RuleSpec{
			rule(protocol.RuleInName, "in-live", "out-direct"),
			rule(protocol.RuleInUser, "alice", "REJECT"),
			rule(protocol.RuleDomain, "exact.example.com", "out-direct"),
			disabled,
			rule(protocol.RuleDomainSuffix, "example.com", "DIRECT"),
			rule(protocol.RuleDomainKeyword, "ads", "REJECT"),
			{Enabled: true, Type: protocol.RuleIPCIDR, Payload: "10.0.0.0/8", Outbound: "DIRECT", NoResolve: true},
			rule(protocol.RuleIPCIDR, "2001:DB8::/32", "out-direct"),
			rule(protocol.RuleDstPort, "80/443/8000-9000", "out-direct"),
			rule(protocol.RuleNetwork, "UDP", "REJECT"),
		},
	}
	if _, err := app.ReplaceRules(ctx, in); err != nil {
		t.Fatalf("ReplaceRules full matrix: %v", err)
	}
	want := []string{
		"IN-NAME,in-live,out-direct",
		"IN-USER,alice,REJECT",
		"DOMAIN,exact.example.com,out-direct",
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"DOMAIN-KEYWORD,ads,REJECT",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,2001:db8::/32,out-direct",
		"DST-PORT,80/443/8000-9000,out-direct",
		"NETWORK,udp,REJECT",
		"MATCH,out-direct",
	}
	raw1, got := renderedRules(t, app)
	if !slices.Equal(got, want) {
		t.Fatalf("rules mismatch\n got: %v\nwant: %v", got, want)
	}
	raw2, _ := renderedRules(t, app)
	if string(raw1) != string(raw2) {
		t.Fatal("rendering is not deterministic")
	}
	mihomoCheck(t, bin, paths.MihomoDir, raw1)

	persisted, err := app.GetRules(ctx)
	if err != nil || len(persisted.Rules) != len(in.Rules) || persisted.MatchOutbound != "out-direct" || persisted.Rules[3].Enabled {
		t.Fatalf("persisted order/state mismatch: %+v err=%v", persisted, err)
	}
}

func TestRuleReferenceProtectionIsBidirectional(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, _ := newTestApp(t)

	ob, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-ref", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: "{}"})
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	matchOb, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-match", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: "{}"})
	if err != nil {
		t.Fatalf("CreateOutbound match: %v", err)
	}
	in, err := app.CreateInbound(ctx, store.Inbound{Name: "in-ref", Protocol: protocol.TypeSS2022, Port: 21244, Enabled: true})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	user, err := app.CreateUser(ctx, "alice", "", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	disabledRow := rule(protocol.RuleDomain, "off.example", "out-ref")
	disabledRow.Enabled = false
	empty := RuleSet{MatchOutbound: "DIRECT"}
	if _, err := app.ReplaceRules(ctx, RuleSet{MatchOutbound: "out-match", Rules: []protocol.RuleSpec{
		rule(protocol.RuleInName, "in-ref", "DIRECT"),
		rule(protocol.RuleInUser, "alice", "DIRECT"),
		disabledRow,
	}}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	assertConflict := func(label string, err error, wantInMsg string) {
		t.Helper()
		var appErr *errs.AppError
		if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict || !strings.Contains(appErr.Message, wantInMsg) {
			t.Fatalf("%s: expected conflict mentioning %q, got %v", label, wantInMsg, err)
		}
	}

	assertConflict("delete ref outbound", app.DeleteOutbound(ctx, ob.ID), "off.example")
	renamed := ob
	renamed.Name = "OUT-REF"
	_, err = app.UpdateOutbound(ctx, renamed)
	assertConflict("case rename ref outbound", err, "off.example")
	_, err = app.SetOutboundEnabled(ctx, ob.ID, false)
	assertConflict("disable ref outbound", err, "off.example")
	assertConflict("delete match outbound", app.DeleteOutbound(ctx, matchOb.ID), "MATCH")
	_, err = app.SetOutboundEnabled(ctx, matchOb.ID, false)
	assertConflict("disable match outbound", err, "MATCH")

	assertConflict("delete inbound", app.DeleteInbound(ctx, in.ID), "IN-NAME in-ref")
	_, err = app.SetInboundEnabled(ctx, in.ID, false)
	assertConflict("disable inbound", err, "IN-NAME in-ref")
	inDisable := in
	inDisable.Enabled = false
	_, err = app.UpdateInbound(ctx, inDisable)
	assertConflict("update-disable inbound", err, "IN-NAME in-ref")
	inRename := in
	inRename.Name = "IN-REF"
	_, err = app.UpdateInbound(ctx, inRename)
	assertConflict("case rename inbound", err, "IN-NAME in-ref")
	gotIn, err := app.GetInbound(ctx, in.ID)
	if err != nil || len(gotIn.UsedBy) != 1 || gotIn.UsedBy[0].Kind != "rule" || !strings.Contains(gotIn.UsedBy[0].Name, "IN-NAME in-ref") {
		t.Fatalf("expected inbound used_by containing IN-NAME in-ref, got %+v err=%v", gotIn.UsedBy, err)
	}
	assertConflict("delete user", app.DeleteUser(ctx, user.ID), "IN-USER alice")
	_, err = app.UpdateUser(ctx, user.ID, "ALICE", "", true)
	assertConflict("case rename user", err, "IN-USER alice")

	inNote := in
	inNote.Port = 21245
	if _, err := app.UpdateInbound(ctx, inNote); err != nil {
		t.Fatalf("non-rename inbound update must pass: %v", err)
	}
	if _, err := app.UpdateUser(ctx, user.ID, "alice", "note", true); err != nil {
		t.Fatalf("non-rename user update must pass: %v", err)
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{rule(protocol.RuleInName, "IN-REF", "DIRECT")}}); err == nil {
		t.Fatal("expected unknown inbound (case mismatch) to be rejected")
	}
	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{rule(protocol.RuleDomain, "x.com", "OUT-REF")}}); err == nil {
		t.Fatal("expected outbound case mismatch to be rejected")
	}

	if _, err := app.ReplaceRules(ctx, empty); err != nil {
		t.Fatalf("clear rules: %v", err)
	}
	if _, err := app.UpdateOutbound(ctx, renamed); err != nil {
		t.Fatalf("rename after clear: %v", err)
	}
	if _, err := app.UpdateUser(ctx, user.ID, "ALICE", "", true); err != nil {
		t.Fatalf("user rename after clear: %v", err)
	}
	if _, err := app.SetInboundEnabled(ctx, in.ID, false); err != nil {
		t.Fatalf("disable inbound after clear: %v", err)
	}
	if err := app.DeleteInbound(ctx, in.ID); err != nil {
		t.Fatalf("delete inbound after clear: %v", err)
	}
	if err := app.DeleteOutbound(ctx, matchOb.ID); err != nil {
		t.Fatalf("delete match outbound after clear: %v", err)
	}
}

func TestRulesReloadFailureRollsBackDatabase(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, ctrl := newTestApp(t)

	if _, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-rb", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: "{}"}); err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	base := RuleSet{MatchOutbound: "REJECT", Rules: []protocol.RuleSpec{rule(protocol.RuleDomain, "keep.example", "DIRECT")}}
	if _, err := app.ReplaceRules(ctx, base); err != nil {
		t.Fatalf("seed rules: %v", err)
	}

	ctrl.failReload.Store(true)
	_, err := app.ReplaceRules(ctx, RuleSet{MatchOutbound: "out-rb", Rules: []protocol.RuleSpec{rule(protocol.RuleDomain, "new.example", "out-rb")}})
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConfigReloadFail {
		t.Fatalf("expected reload failure, got %v", err)
	}
	got, err := app.GetRules(ctx)
	if err != nil || got.MatchOutbound != "REJECT" || len(got.Rules) != 1 || got.Rules[0].Payload != "keep.example" {
		t.Fatalf("expected rollback to previous table, got %+v err=%v", got, err)
	}
}

func TestRulesChangeKicksAllConnectionsOutsideMutex(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, _ := newTestApp(t)
	spy := &kickSpyController{app: app}
	app.controller = spy

	app.collector.ProcessSnapshot(mihomo.ConnectionSnapshot{Connections: []mihomo.Connection{
		{ID: "c1", Metadata: mihomo.ConnectionMetadata{InboundName: "in-a"}},
		{ID: "c2", Metadata: mihomo.ConnectionMetadata{InboundName: "in-a"}},
		{ID: "c3", Metadata: mihomo.ConnectionMetadata{InboundName: "in-b"}},
	}})

	if _, err := app.ReplaceRules(ctx, RuleSet{}); err != nil {
		t.Fatalf("no-op ReplaceRules: %v", err)
	}
	if k := spy.kickedIDs(); len(k) != 0 {
		t.Fatalf("no-op save must not kick, got %v", k)
	}

	off := rule(protocol.RuleDomain, "off.example", "DIRECT")
	off.Enabled = false
	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{off}}); err != nil {
		t.Fatalf("disabled-only ReplaceRules: %v", err)
	}
	if k := spy.kickedIDs(); len(k) != 0 {
		t.Fatalf("disabled-only change must not kick, got %v", k)
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{off, rule(protocol.RuleDomain, "on.example", "REJECT")}}); err != nil {
		t.Fatalf("effective ReplaceRules: %v", err)
	}
	got := spy.kickedIDs()
	slices.Sort(got)
	if !slices.Equal(got, []string{"c1", "c2", "c3"}) {
		t.Fatalf("expected every active connection kicked, got %v", got)
	}
	spy.mu.Lock()
	blocked := spy.lockBlocked
	spy.mu.Unlock()
	if blocked {
		t.Fatal("App.mu was held while kicking connections")
	}
}
