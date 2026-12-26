package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type toggleValidator struct {
	fail atomic.Bool
}

func (v *toggleValidator) TestConfig(context.Context, string, string, string) error {
	if v.fail.Load() {
		return errs.New(errs.CodeConfigTestFailed, "simulated mihomo -t failure", "fix config", nil)
	}
	return nil
}

type toggleController struct {
	failReload atomic.Bool
}

func (c *toggleController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "v1.19.35"}, nil
}
func (c *toggleController) ReloadConfig(context.Context, string) error {
	if c.failReload.CompareAndSwap(true, false) {
		return errs.New(errs.CodeConfigReloadFail, "simulated reload failure", "check runtime", nil)
	}
	return nil
}
func (c *toggleController) DeleteConnection(context.Context, string) error { return nil }

func newTestApp(t *testing.T) (*App, config.Paths, *store.Store, *toggleValidator, *toggleController) {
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
	v := &toggleValidator{}
	c := &toggleController{}
	pipeline := mihomo.NewPipeline(paths, v, c)
	app := NewApp(st, paths, pipeline, c).WithPortChecker(func(string, int, string) error { return nil })
	return app, paths, st, v, c
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestOutboundsFullMatrixLiveMihomoTestAndDeterminism(t *testing.T) {
	bin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary required for live validation: %v", err)
	}

	ctx := context.Background()
	app, paths, _, _, _ := newTestApp(t)
	_, pubKey, _ := protocol.GenerateRealityKeypair()
	uuid, _ := protocol.NewUUID()
	psk16 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x12}, 16))
	psk32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x34}, 32))
	udpTrue := true

	emptySpec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec empty: %v", err)
	}
	emptyYAML, _, err := mihomo.RenderConfig(emptySpec)
	if err != nil {
		t.Fatalf("RenderConfig empty: %v", err)
	}
	var parsedEmpty map[string]any
	if err := yaml.Unmarshal(emptyYAML, &parsedEmpty); err != nil {
		t.Fatalf("unmarshal empty YAML: %v", err)
	}
	if parsedEmpty["allow-lan"] != false {
		t.Fatalf("expected allow-lan=false, got %v", parsedEmpty["allow-lan"])
	}
	for _, forbidden := range []string{"port", "socks-port", "mixed-port", "external-controller"} {
		if _, exists := parsedEmpty[forbidden]; exists {
			t.Fatalf("forbidden field %q leaked in zero-preset config", forbidden)
		}
	}
	if rules, _ := parsedEmpty["rules"].([]any); len(rules) != 1 || rules[0] != "MATCH,DIRECT" {
		t.Fatalf("expected rules=[MATCH,DIRECT], got %#v", parsedEmpty["rules"])
	}
	if proxies, _ := parsedEmpty["proxies"].([]any); len(proxies) != 0 {
		t.Fatalf("expected empty proxies[], got %#v", parsedEmpty["proxies"])
	}

	items := []store.Outbound{
		{Name: "out-direct", Type: protocol.OutboundDirect, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UDP: &udpTrue, InterfaceName: "lo0", RoutingMark: 1234})},
		{Name: "out-reject", Type: protocol.OutboundReject, Enabled: true, ConfigJSON: "{}"},
		{Name: "out-socks5", Type: protocol.OutboundSocks5, Server: "198.51.100.1", Port: 1080, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Username: "u", Password: "p", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, TLS: &protocol.OutboundTLSOptions{ServerName: "socks.example.com", SkipCertVerify: true}, UDP: &udpTrue})},
		{Name: "out-http", Type: protocol.OutboundHTTP, Server: "198.51.100.2", Port: 8443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Username: "u", Password: "p", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, TLS: &protocol.OutboundTLSOptions{ServerName: "http.example.com"}})},
		{Name: "out-vless-reality", Type: protocol.OutboundVLESS, Server: "198.51.100.3", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UUID: uuid, Flow: "xtls-rprx-vision", Security: protocol.SecuritySpec{Mode: protocol.SecurityReality, Reality: &protocol.RealitySpec{PublicKey: pubKey, ShortIDs: []string{"0123abcd"}}}, Transport: protocol.TransportSpec{Type: protocol.TransportRaw}, TLS: &protocol.OutboundTLSOptions{ServerName: "www.microsoft.com", ClientFingerprint: "chrome"}})},
		{Name: "out-vless-tls-ws", Type: protocol.OutboundVLESS, Server: "198.51.100.4", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UUID: uuid, Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, Transport: protocol.TransportSpec{Type: protocol.TransportWS, WSPath: "/vws"}, WSHeaders: map[string]string{"Host": "cdn.example.com"}, TLS: &protocol.OutboundTLSOptions{ServerName: "cdn.example.com", ClientFingerprint: "safari"}})},
		{Name: "out-vless-none-raw", Type: protocol.OutboundVLESS, Server: "198.51.100.12", Port: 10001, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UUID: uuid, Security: protocol.SecuritySpec{Mode: protocol.SecurityNone}, Transport: protocol.TransportSpec{Type: protocol.TransportRaw}})},
		{Name: "out-vless-tls-grpc", Type: protocol.OutboundVLESS, Server: "198.51.100.13", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UUID: uuid, Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, Transport: protocol.TransportSpec{Type: protocol.TransportGRPC, GRPCServiceName: "VlessGrpc"}, TLS: &protocol.OutboundTLSOptions{ServerName: "grpc.example.com", ClientFingerprint: "chrome"}})},
		{Name: "out-vless-none-grpc", Type: protocol.OutboundVLESS, Server: "198.51.100.5", Port: 10000, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UUID: uuid, Security: protocol.SecuritySpec{Mode: protocol.SecurityNone}, Transport: protocol.TransportSpec{Type: protocol.TransportGRPC, GRPCServiceName: "GunService"}})},
		{Name: "out-trojan-raw", Type: protocol.OutboundTrojan, Server: "198.51.100.6", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Password: "tr-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, Transport: protocol.TransportSpec{Type: protocol.TransportRaw}, TLS: &protocol.OutboundTLSOptions{ServerName: "tr.example.com", ClientFingerprint: "firefox"}})},
		{Name: "out-trojan-reality", Type: protocol.OutboundTrojan, Server: "198.51.100.14", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Password: "tr-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityReality, Reality: &protocol.RealitySpec{PublicKey: pubKey, ShortIDs: []string{"deadbeef"}}}, Transport: protocol.TransportSpec{Type: protocol.TransportRaw}, TLS: &protocol.OutboundTLSOptions{ServerName: "www.microsoft.com", ClientFingerprint: "chrome"}})},
		{Name: "out-trojan-ws", Type: protocol.OutboundTrojan, Server: "198.51.100.7", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Password: "tr-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, Transport: protocol.TransportSpec{Type: protocol.TransportWS, WSPath: "/tws"}, WSHeaders: map[string]string{"Host": "tr.example.com"}})},
		{Name: "out-trojan-grpc", Type: protocol.OutboundTrojan, Server: "198.51.100.8", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Password: "tr-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS}, Transport: protocol.TransportSpec{Type: protocol.TransportGRPC, GRPCServiceName: "TrService"}})},
		{Name: "out-ss-aead", Type: protocol.OutboundShadowsocks, Server: "198.51.100.9", Port: 8388, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Cipher: protocol.SSCipherAES256GCM, Password: "classic-password", UDP: &udpTrue})},
		{Name: "out-ss-2022-128", Type: protocol.OutboundShadowsocks, Server: "198.51.100.10", Port: 8389, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Cipher: protocol.SS2022AES128, Password: psk16})},
		{Name: "out-ss-2022-256", Type: protocol.OutboundShadowsocks, Server: "198.51.100.11", Port: 8390, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Cipher: protocol.SS2022AES256, Password: psk32})},
		{Name: "out-ss-2022-chacha", Type: protocol.OutboundShadowsocks, Server: "198.51.100.15", Port: 8391, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Cipher: protocol.SS2022Chacha20, Password: psk32})},
		{Name: "out-hysteria2", Type: protocol.OutboundHysteria2, Server: "198.51.100.16", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Password: "hy2-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS, ALPN: []string{"h3"}}, TLS: &protocol.OutboundTLSOptions{ServerName: "hy2.example.com", SkipCertVerify: true}, UDP: &udpTrue})},
		{Name: "out-tuic", Type: protocol.OutboundTUIC, Server: "198.51.100.17", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{UUID: uuid, Password: "tuic-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS, ALPN: []string{"h3"}}, TLS: &protocol.OutboundTLSOptions{ServerName: "tuic.example.com", SkipCertVerify: true}, UDP: &udpTrue})},
		{Name: "out-anytls", Type: protocol.OutboundAnyTLS, Server: "198.51.100.18", Port: 443, Enabled: true, ConfigJSON: mustJSON(protocol.OutboundConfig{Password: "anytls-pw", Security: protocol.SecuritySpec{Mode: protocol.SecurityTLS, ALPN: []string{"h2", "http/1.1"}}, TLS: &protocol.OutboundTLSOptions{ServerName: "any.example.com", SkipCertVerify: false, ClientFingerprint: "chrome"}, UDP: &udpTrue})},
	}

	var firstCreated store.Outbound
	for i, item := range items {
		created, err := app.CreateOutbound(ctx, item)
		if err != nil {
			t.Fatalf("CreateOutbound %s failed: %v", item.Name, err)
		}
		if i == 0 {
			firstCreated = created
		}
	}

	spec1, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec 1: %v", err)
	}
	spec2, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec 2: %v", err)
	}
	b1, h1, err := mihomo.RenderConfig(spec1)
	if err != nil {
		t.Fatalf("RenderConfig 1: %v", err)
	}
	b2, h2, err := mihomo.RenderConfig(spec2)
	if err != nil {
		t.Fatalf("RenderConfig 2: %v", err)
	}
	if !bytes.Equal(b1, b2) || h1 != h2 {
		t.Fatalf("config render not deterministic: hash1=%s hash2=%s", h1, h2)
	}
	if len(spec1.Proxies) != len(items) {
		t.Fatalf("expected %d proxies, got %d", len(items), len(spec1.Proxies))
	}

	tmpCfg := filepath.Join(paths.MihomoDir, "p3-1-outbounds-matrix.yaml")
	if err := os.WriteFile(tmpCfg, b1, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	execVal := mihomo.NewExecValidator(bin)
	if err := execVal.TestConfig(ctx, tmpCfg, paths.MihomoDir, paths.SafePaths()); err != nil {
		t.Fatalf("real mihomo -t failed:\n%s\nerr: %v", string(b1), err)
	}

	if _, err := app.SetOutboundEnabled(ctx, firstCreated.ID, false); err != nil {
		t.Fatalf("disable outbound: %v", err)
	}
	specAfter, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec after disable: %v", err)
	}
	if len(specAfter.Proxies) != len(items)-1 {
		t.Fatalf("expected %d proxies after disable, got %d", len(items)-1, len(specAfter.Proxies))
	}
}

func TestOutboundReferenceProtectionAndRollback(t *testing.T) {
	ctx := context.Background()
	app, _, _, v, c := newTestApp(t)

	ob, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-ref", Type: protocol.OutboundDirect, Enabled: true})
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{Rules: []protocol.RuleSpec{
		{Enabled: true, Type: protocol.RuleDomain, Payload: "in-uses-out", Outbound: "out-ref"},
	}}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	list, err := app.ListOutbounds(ctx)
	if err != nil || len(list) != 1 || len(list[0].UsedBy) != 1 || list[0].UsedBy[0].Kind != "rule" || !strings.Contains(list[0].UsedBy[0].Name, "in-uses-out") {
		t.Fatalf("expected one rule usage, got %+v err=%v", list, err)
	}

	err = app.DeleteOutbound(ctx, ob.ID)
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict || !strings.Contains(appErr.Message, "in-uses-out") {
		t.Fatalf("expected conflict referencing in-uses-out on delete, got %v", err)
	}

	renamed := ob
	renamed.Name = "out-renamed"
	_, err = app.UpdateOutbound(ctx, renamed)
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict || !strings.Contains(appErr.Message, "in-uses-out") {
		t.Fatalf("expected conflict referencing in-uses-out on rename, got %v", err)
	}

	_, err = app.SetOutboundEnabled(ctx, ob.ID, false)
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict || !strings.Contains(appErr.Message, "in-uses-out") {
		t.Fatalf("expected conflict referencing in-uses-out on SetOutboundEnabled(false), got %v", err)
	}

	disabledUpd := ob
	disabledUpd.Enabled = false
	_, err = app.UpdateOutbound(ctx, disabledUpd)
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict || !strings.Contains(appErr.Message, "in-uses-out") {
		t.Fatalf("expected conflict referencing in-uses-out on UpdateOutbound disable, got %v", err)
	}

	_, err = app.CreateOutbound(ctx, store.Outbound{Name: "OUT-REF", Type: protocol.OutboundDirect, Enabled: false})
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
		t.Fatalf("expected CodeConflict on case-insensitive duplicate name, got %v", err)
	}

	updNote := ob
	updNote.Note = "updated note"
	updRes, err := app.UpdateOutbound(ctx, updNote)
	if err != nil {
		t.Fatalf("UpdateOutbound note: %v", err)
	}
	if updRes.CreatedAt == 0 || updRes.CreatedAt != ob.CreatedAt {
		t.Fatalf("expected CreatedAt preserved (%d), got %d", ob.CreatedAt, updRes.CreatedAt)
	}

	obDis, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-disabled", Type: protocol.OutboundDirect, Enabled: false})
	if err != nil {
		t.Fatalf("CreateOutbound disabled: %v", err)
	}
	v.fail.Store(true)
	obDis.Note = "edited while disabled"
	if _, err := app.UpdateOutbound(ctx, obDis); err != nil {
		t.Fatalf("expected UpdateOutbound disabled->disabled to skip applyLocked, got %v", err)
	}
	v.fail.Store(false)

	v.fail.Store(true)
	_, err = app.CreateOutbound(ctx, store.Outbound{Name: "out-fail-create", Type: protocol.OutboundReject, Enabled: true})
	if err == nil {
		t.Fatal("expected create failure when mihomo -t fails")
	}
	v.fail.Store(false)
	all, _ := app.ListOutbounds(ctx)
	if len(all) != 2 {
		t.Fatalf("expected DB rollback on failed create, got %d outbounds", len(all))
	}

	c.failReload.Store(true)
	upd := ob
	upd.ConfigJSON = `{"interface_name":"eth99"}`
	_, err = app.UpdateOutbound(ctx, upd)
	if err == nil {
		t.Fatal("expected update failure on reload error")
	}
	after, _ := app.GetOutbound(ctx, ob.ID)
	if strings.Contains(after.ConfigJSON, "eth99") {
		t.Fatalf("expected config_json rolled back, got %q", after.ConfigJSON)
	}

	c.failReload.Store(true)
	_, err = app.SetOutboundEnabled(ctx, obDis.ID, true)
	if err == nil {
		t.Fatal("expected SetOutboundEnabled failure on reload error")
	}
	afterToggle, _ := app.GetOutbound(ctx, obDis.ID)
	if afterToggle.Enabled {
		t.Fatalf("expected enabled rolled back to false, got true")
	}

	obFree, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-free", Type: protocol.OutboundReject, Enabled: true})
	if err != nil {
		t.Fatalf("CreateOutbound out-free: %v", err)
	}
	c.failReload.Store(true)
	err = app.DeleteOutbound(ctx, obFree.ID)
	if err == nil {
		t.Fatal("expected delete failure on reload error")
	}
	restored, err := app.GetOutbound(ctx, obFree.ID)
	if err != nil || restored.Name != "out-free" {
		t.Fatalf("expected out-free restored on rollback, got %+v err=%v", restored, err)
	}
}

func TestOutboundCodeConfigRollback(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, c := newTestApp(t)

	ob, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-rb", Type: protocol.OutboundReject, Enabled: true})
	if err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}

	if _, err := st.DB().ExecContext(ctx, `
		CREATE TRIGGER block_outbound_restore
		BEFORE INSERT ON outbounds
		WHEN NEW.name = 'out-rb'
		BEGIN
			SELECT RAISE(ABORT, 'rollback blocked');
		END;
	`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	c.failReload.Store(true)
	err = app.DeleteOutbound(ctx, ob.ID)
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConfigRollback {
		t.Fatalf("expected CodeConfigRollback when restore fails, got %v", err)
	}
}

func TestDebtFixesPortSpecPreflightAndReenable(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, _ := newTestApp(t)

	busyPort := 25005
	app.WithPortChecker(func(_ string, port int, _ string) error {
		if port == busyPort {
			return errs.New(errs.CodePortInUse, "port busy", "pick another port", nil)
		}
		return nil
	})

	certRec, err := app.GenerateSelfSignedCert(ctx, "hy2-cert", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	_, err = app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-range-busy",
		Protocol: protocol.TypeHysteria2,
		Port:     24000,
		PortSpec: "24000,25005-25010",
		Enabled:  true,
		CertID:   &certRec.ID,
	})
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodePortInUse {
		t.Fatalf("expected CodePortInUse for busy port_spec segment on CreateInbound, got %v", err)
	}

	busyPort = 0
	created, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-disabled",
		Protocol: protocol.TypeHysteria2,
		Port:     24000,
		PortSpec: "24000,25005-25010",
		Enabled:  false,
		CertID:   &certRec.ID,
	})
	if err != nil {
		t.Fatalf("CreateInbound disabled: %v", err)
	}

	busyPort = 25005
	reenabled := created
	reenabled.Enabled = true
	_, err = app.UpdateInbound(ctx, reenabled)
	if !errors.As(err, &appErr) || appErr.Code != errs.CodePortInUse {
		t.Fatalf("expected CodePortInUse on re-enable with busy port_spec, got %v", err)
	}
}

func TestOutboundUnicodeNamesAndDisabledRuleRefProtection(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, _ := newTestApp(t)

	for _, name := range []string{"测试出站", "🚀-node", "123", "true"} {
		if _, err := app.CreateOutbound(ctx, store.Outbound{Name: name, Type: protocol.OutboundDirect, Enabled: true}); err != nil {
			t.Fatalf("CreateOutbound %q failed: %v", name, err)
		}
	}

	// Duplicate case-insensitive name across outbounds and proxy groups stays blocked.
	if _, err := app.CreateProxyGroup(ctx, protocol.ProxyGroupSpec{
		Name: "grp-1", Type: protocol.GroupSelect, Proxies: []string{"测试出站"},
	}); err != nil {
		t.Fatalf("CreateProxyGroup: %v", err)
	}
	_, err := app.CreateOutbound(ctx, store.Outbound{Name: "GRP-1", Type: protocol.OutboundDirect, Enabled: true})
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
		t.Fatalf("expected conflict on outbound vs proxy group CI collision, got %v", err)
	}

	if _, err := app.ReplaceRules(ctx, RuleSet{
		Rules: []protocol.RuleSpec{
			{Enabled: false, Type: protocol.RuleDomainSuffix, Payload: "off.example", Outbound: "123"},
			{Enabled: true, Type: protocol.RuleDomainSuffix, Payload: "on.example", Outbound: "123"},
		},
		MatchOutbound: "true",
	}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	spec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec: %v", err)
	}
	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	var parsed struct {
		Proxies []map[string]any `yaml:"proxies"`
		Rules   []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal rendered config: %v", err)
	}
	gotNames := map[string]bool{}
	for _, p := range parsed.Proxies {
		s, ok := p["name"].(string)
		if !ok {
			t.Fatalf("proxy name must unmarshal as string, got %T (%#v)", p["name"], p["name"])
		}
		gotNames[s] = true
	}
	for _, want := range []string{"测试出站", "🚀-node", "123", "true"} {
		if !gotNames[want] {
			t.Fatalf("rendered proxies missing %q:\n%s", want, data)
		}
	}

	// Disabled rule alone still protects outbound from deletion.
	items, err := app.ListOutbounds(ctx)
	if err != nil {
		t.Fatalf("ListOutbounds: %v", err)
	}
	var numOb store.Outbound
	for _, it := range items {
		if it.Name == "123" {
			numOb = it
			break
		}
	}
	if len(numOb.UsedBy) != 2 || numOb.UsedBy[0].Enabled || !numOb.UsedBy[1].Enabled {
		t.Fatalf("unexpected used_by for outbound 123: %+v", numOb.UsedBy)
	}
	if err := app.DeleteOutbound(ctx, numOb.ID); !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
		t.Fatalf("expected conflict deleting outbound referenced by rules, got %v", err)
	}
}

func TestParseOutboundURI_ConflictAndNoSideEffects(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	if _, err := app.CreateOutbound(ctx, store.Outbound{Name: "out-1", Type: protocol.OutboundDirect, Enabled: true}); err != nil {
		t.Fatalf("CreateOutbound: %v", err)
	}
	if _, err := app.CreateProxyGroup(ctx, protocol.ProxyGroupSpec{
		Name: "grp-1", Type: protocol.GroupSelect, Proxies: []string{"out-1"},
	}); err != nil {
		t.Fatalf("CreateProxyGroup: %v", err)
	}

	beforeCount, _ := st.CountOutbounds(ctx)
	uuid, _ := protocol.NewUUID()

	for _, colliding := range []string{"OUT-1", "GRP-1"} {
		got, err := app.ParseOutboundURI(ctx, "vless://"+uuid+"@example.com:443?security=none#"+colliding)
		if err != nil {
			t.Fatalf("collision %q must downgrade instead of failing: %v", colliding, err)
		}
		if got.Name != "" || len(got.Warnings) == 0 {
			t.Fatalf("expected cleared name and conflict warning for %q, got %+v", colliding, got)
		}
	}

	fresh, err := app.ParseOutboundURI(ctx, "vless://"+uuid+"@example.com:443?security=none#out-2")
	if err != nil || fresh.Name != "out-2" {
		t.Fatalf("expected fresh name out-2, got %+v err=%v", fresh, err)
	}

	afterCount, _ := st.CountOutbounds(ctx)
	if afterCount != beforeCount {
		t.Fatalf("ParseOutboundURI must not mutate DB: before=%d after=%d", beforeCount, afterCount)
	}
}
