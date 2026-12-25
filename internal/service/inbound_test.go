package service

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type noopValidator struct{}

func (noopValidator) TestConfig(context.Context, string, string, string) error { return nil }

type noopController struct{}

func (noopController) Version(context.Context) (mihomo.VersionInfo, error) {
	return mihomo.VersionInfo{Meta: true, Version: "v1.19.20"}, nil
}
func (noopController) ReloadConfig(context.Context, string) error { return nil }
func (noopController) DeleteConnection(context.Context, string) error { return nil }

func newTestInboundApp(t *testing.T) (*App, config.Paths, *store.Store) {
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
	pipeline := mihomo.NewPipeline(paths, noopValidator{}, noopController{})
	app := NewApp(st, paths, pipeline, nil)
	app.WithPortChecker(func(string, int, string) error { return nil })
	return app, paths, st
}

const testVLESSRealityConfigJSON = `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"example.com:443","server_names":["example.com"]}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`

func TestInboundServiceRenderAllEnabledAndSkipDisabled(t *testing.T) {
	ctx := context.Background()
	app, paths, st := newTestInboundApp(t)

	c, err := app.GenerateSelfSignedCert(ctx, "default-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	vlessIn, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-on", Protocol: protocol.TypeVLESS, Port: 443, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	})
	if err != nil {
		t.Fatalf("create vless-on: %v", err)
	}
	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name: "hy2-off", Protocol: protocol.TypeHysteria2, Port: 8443, Enabled: false, CertID: &c.ID,
	}); err != nil {
		t.Fatalf("create hy2-off: %v", err)
	}
	tuicIn, err := app.CreateInbound(ctx, store.Inbound{
		Name: "tuic-on", Protocol: protocol.TypeTUIC, Port: 10004, Enabled: true, CertID: &c.ID,
	})
	if err != nil {
		t.Fatalf("create tuic-on: %v", err)
	}
	ssIn, err := app.CreateInbound(ctx, store.Inbound{
		Name: "ss-on", Protocol: protocol.TypeSS2022, Port: 10001, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create ss-on: %v", err)
	}

	specUnbound, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec unbound: %v", err)
	}
	if len(specUnbound.Listeners) != 0 {
		t.Fatalf("expected 0 listeners when no users are bound, got %d", len(specUnbound.Listeners))
	}

	u, err := st.CreateUser(ctx, "bob", "test", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for _, in := range []store.Inbound{vlessIn, tuicIn, ssIn} {
		p, _ := protocol.Get(in.Protocol)
		key, cred, err := p.GenerateCredential(u.Username, in.ConfigJSON)
		if err != nil {
			t.Fatalf("GenerateCredential(%s): %v", in.Protocol, err)
		}
		if err := st.UpsertInboundUser(ctx, in.ID, u.ID, key, cred); err != nil {
			t.Fatalf("UpsertInboundUser(%s): %v", in.Protocol, err)
		}
	}

	spec, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec: %v", err)
	}
	if len(spec.Listeners) != 3 {
		t.Fatalf("expected 3 enabled listeners, got %d", len(spec.Listeners))
	}

	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}

	if bin, err := exec.LookPath("mihomo"); err == nil {
		tmpCfg := filepath.Join(paths.MihomoDir, "inbound-test.yaml")
		if err := os.WriteFile(tmpCfg, data, 0o600); err != nil {
			t.Fatalf("write test config: %v", err)
		}
		v := mihomo.NewExecValidator(bin)
		if err := v.TestConfig(ctx, tmpCfg, paths.MihomoDir, paths.SafePaths()); err != nil {
			t.Fatalf("real mihomo -t failed: %v", err)
		}
	} else {
		t.Log("mihomo binary not installed locally; skipping live mihomo -t execution")
	}
}

func TestInboundServicePortInUseRejected(t *testing.T) {
	ctx := context.Background()
	app, _, st := newTestInboundApp(t)
	app.WithPortChecker(func(_ string, port int, _ string) error {
		return errs.New(errs.CodePortInUse, "port occupied", "pick another port", nil)
	})

	_, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-busy", Protocol: protocol.TypeVLESS, Port: 443, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	})
	if err == nil {
		t.Fatal("expected port_in_use error")
	}
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodePortInUse {
		t.Fatalf("expected CodePortInUse, got %v", err)
	}

	inbounds, err := st.ListInbounds(ctx, false)
	if err != nil || len(inbounds) != 0 {
		t.Fatalf("expected no inbound persisted after port conflict, got len=%d err=%v", len(inbounds), err)
	}
}

func TestAllFourProtocolsWithUsersLiveMihomoTest(t *testing.T) {
	bin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Skip("mihomo binary not installed locally")
	}

	ctx := context.Background()
	app, paths, st := newTestInboundApp(t)
	c, err := app.GenerateSelfSignedCert(ctx, "all-proto-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	u, err := st.CreateUser(ctx, "alice", "integration", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	defs := []store.Inbound{
		{Name: "vless-live", Protocol: protocol.TypeVLESS, Port: 24443, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON},
		{Name: "hy2-live", Protocol: protocol.TypeHysteria2, Port: 28443, Enabled: true, CertID: &c.ID},
		{Name: "tuic-live", Protocol: protocol.TypeTUIC, Port: 29443, Enabled: true, CertID: &c.ID},
		{Name: "ss-live", Protocol: protocol.TypeSS2022, Port: 29001, Enabled: true},
	}
	for _, inDef := range defs {
		in, err := app.CreateInbound(ctx, inDef)
		if err != nil {
			t.Fatalf("create %s: %v", inDef.Name, err)
		}
		p, err := protocol.Get(in.Protocol)
		if err != nil {
			t.Fatalf("protocol.Get(%s): %v", in.Protocol, err)
		}
		key, cred, err := p.GenerateCredential(u.Username, in.ConfigJSON)
		if err != nil {
			t.Fatalf("GenerateCredential(%s): %v", in.Protocol, err)
		}
		if err := st.UpsertInboundUser(ctx, in.ID, u.ID, key, cred); err != nil {
			t.Fatalf("UpsertInboundUser(%s): %v", in.Protocol, err)
		}
	}

	spec, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec: %v", err)
	}
	if len(spec.Listeners) != 4 {
		t.Fatalf("expected 4 enabled listeners, got %d", len(spec.Listeners))
	}

	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	tmpCfg := filepath.Join(paths.MihomoDir, "all-4-protocols.yaml")
	if err := os.WriteFile(tmpCfg, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := mihomo.NewExecValidator(bin).TestConfig(ctx, tmpCfg, paths.MihomoDir, paths.SafePaths()); err != nil {
		t.Fatalf("real mihomo -t failed for 4 protocols with bound user: %v\nYAML:\n%s", err, string(data))
	}
}

func TestZeroFrictionCreateAll13ProtocolsAndAutoCert(t *testing.T) {
	ctx := context.Background()
	app, paths, st := newTestInboundApp(t)

	allProtos := protocol.All()
	if len(allProtos) != 13 {
		t.Fatalf("expected 13 protocols, got %d", len(allProtos))
	}

	created := make([]store.Inbound, 0, len(allProtos))
	var autoCertID *int64
	for i, p := range allProtos {
		inDef := store.Inbound{
			Name:     "zf-" + p.Name(),
			Protocol: p.Name(),
			Port:     31000 + i,
			Enabled:  true,
		}
		if p.Name() == protocol.TypeVLESS {
			inDef.ConfigJSON = testVLESSRealityConfigJSON
		}
		needsCert := p.Capabilities().RequiresCertForTLS && p.Capabilities().DefaultSecurity == protocol.SecurityTLS
		if needsCert && autoCertID != nil {
			inDef.CertID = autoCertID
		}
		inb, err := app.CreateInbound(ctx, inDef)
		if err != nil {
			t.Fatalf("zero-friction create %s failed: %v", p.Name(), err)
		}
		if needsCert && autoCertID == nil {
			if inb.CertID == nil {
				t.Fatalf("expected auto-generated cert bound to %s", p.Name())
			}
			id := *inb.CertID
			autoCertID = &id
		}
		created = append(created, inb)
	}

	certs, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(certs) != 1 || certs[0].Source != "self_signed" {
		t.Fatalf("expected exactly 1 auto-generated self_signed cert, got %d: %+v", len(certs), certs)
	}

	specEmpty, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec empty: %v", err)
	}
	if len(specEmpty.Listeners) != 0 {
		t.Fatalf("expected 0 emitted listeners when unbound, got %d", len(specEmpty.Listeners))
	}

	listedEmpty, err := app.ListInbounds(ctx)
	if err != nil {
		t.Fatalf("ListInbounds empty: %v", err)
	}
	for _, inb := range listedEmpty {
		if inb.BoundUsersCount != 0 {
			t.Fatalf("expected bound_users_count=0 for %s, got %d", inb.Name, inb.BoundUsersCount)
		}
	}

	u, err := st.CreateUser(ctx, "alice", "zf", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	for _, inb := range created {
		p, _ := protocol.Get(inb.Protocol)
		key, cred, err := p.GenerateCredential(u.Username, inb.ConfigJSON)
		if err != nil {
			t.Fatalf("GenerateCredential(%s): %v", inb.Protocol, err)
		}
		if err := st.UpsertInboundUser(ctx, inb.ID, u.ID, key, cred); err != nil {
			t.Fatalf("UpsertInboundUser(%s): %v", inb.Protocol, err)
		}
	}

	listedBound, err := app.ListInbounds(ctx)
	if err != nil {
		t.Fatalf("ListInbounds bound: %v", err)
	}
	for _, inb := range listedBound {
		if inb.BoundUsersCount != 1 {
			t.Fatalf("expected bound_users_count=1 for %s, got %d", inb.Name, inb.BoundUsersCount)
		}
	}

	specBound, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec bound: %v", err)
	}
	if len(specBound.Listeners) != len(allProtos) {
		t.Fatalf("expected %d emitted listeners when bound, got %d", len(allProtos), len(specBound.Listeners))
	}

	links, err := app.UserLinks(ctx, u.ID, "vps.example.com")
	if err != nil {
		t.Fatalf("UserLinks: %v", err)
	}
	for _, l := range links {
		switch l.Protocol {
		case protocol.TypeHysteria2, protocol.TypeAnyTLS:
			if !strings.Contains(l.ShareLink, "insecure=1") {
				t.Fatalf("expected insecure=1 for self-signed %s link, got %q", l.Protocol, l.ShareLink)
			}
		case protocol.TypeTrustTunnel:
			dec, err := protocol.DecodeTrustTunnelURI(l.ShareLink)
			if err != nil || !dec.SkipVerification {
				t.Fatalf("expected tt:// link with skip_verification=true for self-signed trusttunnel, got %q dec=%+v err=%v", l.ShareLink, dec, err)
			}
		case protocol.TypeTUIC:
			if !strings.Contains(l.ShareLink, "allow_insecure=1") {
				t.Fatalf("expected allow_insecure=1 for self-signed tuic link, got %q", l.ShareLink)
			}
		case protocol.TypeTrojan:
			if !strings.Contains(l.ShareLink, "allowInsecure=1") {
				t.Fatalf("expected allowInsecure=1 for self-signed trojan link, got %q", l.ShareLink)
			}
		}
	}

	if bin, err := exec.LookPath("mihomo"); err == nil {
		data, _, err := mihomo.RenderConfig(specBound)
		if err != nil {
			t.Fatalf("RenderConfig: %v", err)
		}
		tmpCfg := filepath.Join(paths.MihomoDir, "zf-all-13.yaml")
		if err := os.WriteFile(tmpCfg, data, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		if err := mihomo.NewExecValidator(bin).TestConfig(ctx, tmpCfg, paths.MihomoDir, paths.SafePaths()); err != nil {
			t.Fatalf("real mihomo -t failed for all 13 bound protocols: %v\nYAML:\n%s", err, string(data))
		}
	}

	if _, err := app.SetUserEnabled(ctx, u.ID, false); err != nil {
		t.Fatalf("disable alice: %v", err)
	}
	specAfterDisable, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec after disable: %v", err)
	}
	if len(specAfterDisable.Listeners) != 0 {
		t.Fatalf("expected all listeners (including socks5/http) omitted when sole user disabled, got %d", len(specAfterDisable.Listeners))
	}
}

func TestCreateInboundAutoFillsMissingKeysAndCleansFailedAutoCert(t *testing.T) {
	ctx := context.Background()
	app, _, st := newTestInboundApp(t)

	vlessInb, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "vless-race",
		Protocol:   protocol.TypeVLESS,
		Port:       32001,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"","public_key":"","short_ids":[]}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`,
	})
	if err != nil {
		t.Fatalf("create vless with empty reality keys: %v", err)
	}
	if !strings.Contains(vlessInb.ConfigJSON, `"private_key":"`) || strings.Contains(vlessInb.ConfigJSON, `"private_key":""`) {
		t.Fatalf("expected generated reality private_key, got %s", vlessInb.ConfigJSON)
	}

	ssInb, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "ss-race",
		Protocol:   protocol.TypeSS2022,
		Port:       32002,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"cipher":"","server_psk":"","udp":true}}`,
	})
	if err != nil {
		t.Fatalf("create ss with empty cipher/psk: %v", err)
	}
	if !strings.Contains(ssInb.ConfigJSON, protocol.SS2022AES256) || strings.Contains(ssInb.ConfigJSON, `"server_psk":""`) {
		t.Fatalf("expected generated ss2022 cipher and psk, got %s", ssInb.ConfigJSON)
	}

	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "vless-bad-key",
		Protocol:   protocol.TypeVLESS,
		Port:       32003,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"not-a-key","short_ids":["0123"]}},"transport":{"type":"raw"},"options":{}}`,
	}); err == nil {
		t.Fatal("expected invalid non-empty private_key to fail validation")
	}

	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "mieru-low-timeout",
		Protocol:   protocol.TypeMieru,
		Port:       32004,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"TCP","tcp_idle_timeout":30}}`,
	}); err == nil {
		t.Fatal("expected mieru tcp_idle_timeout=30 to fail validation")
	}

	app.WithPortChecker(func(string, int, string) error {
		return errs.New(errs.CodePortInUse, "busy", "pick another", nil)
	})
	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-port-fail",
		Protocol: protocol.TypeHysteria2,
		Port:     32005,
		Enabled:  true,
	}); err == nil {
		t.Fatal("expected port conflict error")
	}
	certs, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(certs) != 0 {
		t.Fatalf("expected auto-created cert rolled back on inbound failure, got %d", len(certs))
	}
}

func TestProtocolDefaultsAlignment(t *testing.T) {
	trojan, _ := protocol.Get(protocol.TypeTrojan)
	foundCertReq := false
	for _, f := range trojan.Schema() {
		if f.Name == "cert_id" && f.Required {
			foundCertReq = true
		}
	}
	if !foundCertReq {
		t.Fatal("expected trojan cert_id schema field to be required")
	}

	tuic, _ := protocol.Get(protocol.TypeTUIC)
	foundAuth1000 := false
	for _, f := range tuic.Schema() {
		if f.Name == "authentication_timeout" && f.Default == 1000 {
			foundAuth1000 = true
		}
	}
	if !foundAuth1000 {
		t.Fatal("expected tuic authentication_timeout default to be 1000")
	}
	tuicDef, _ := tuic.Defaults()
	if !strings.Contains(tuicDef, `"authentication_timeout":1000`) {
		t.Fatalf("expected tuic Defaults() authentication_timeout=1000, got %s", tuicDef)
	}

	mieru, _ := protocol.Get(protocol.TypeMieru)
	foundMieruPlaceholder := false
	for _, f := range mieru.Schema() {
		if f.Name == "tcp_idle_timeout" && f.Default == nil && f.Placeholder == "1800" {
			foundMieruPlaceholder = true
		}
	}
	if !foundMieruPlaceholder {
		t.Fatal("expected mieru tcp_idle_timeout to have nil default and placeholder 1800")
	}
}

func TestSnellSoleUserExclusiveBindAttributionAndEnforcement(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	snellProto, err := protocol.Get(protocol.TypeSnell)
	if err != nil {
		t.Fatalf("Get(snell): %v", err)
	}
	defJSON, err := snellProto.Defaults()
	if err != nil {
		t.Fatalf("snell Defaults: %v", err)
	}

	inb, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "snell-1",
		Protocol:   protocol.TypeSnell,
		Listen:     "0.0.0.0",
		Port:       44046,
		Enabled:    true,
		ConfigJSON: defJSON,
	})
	if err != nil {
		t.Fatalf("CreateInbound snell: %v", err)
	}

	specEmpty, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec empty: %v", err)
	}
	if len(specEmpty.Listeners) != 0 {
		t.Fatalf("expected unbound snell listener omitted, got %d", len(specEmpty.Listeners))
	}

	u1, err := app.CreateUserWithLimits(ctx, "alice", "", true, nil, nil)
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	u2, err := app.CreateUserWithLimits(ctx, "bob", "", true, nil, nil)
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}

	if _, err := app.ReplaceUserInbounds(ctx, u1.ID, []int64{inb.ID}); err != nil {
		t.Fatalf("bind alice to snell-1: %v", err)
	}

	if _, err := app.ReplaceUserInbounds(ctx, u1.ID, []int64{inb.ID}); err != nil {
		t.Fatalf("idempotent re-bind alice to snell-1 failed: %v", err)
	}

	_, err = app.ReplaceUserInbounds(ctx, u2.ID, []int64{inb.ID})
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
		t.Fatalf("expected CodeConflict binding second user to snell-1, got %v", err)
	}

	specBound, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec bound: %v", err)
	}
	if len(specBound.Listeners) != 1 || specBound.Listeners[0]["name"] != "snell-1" {
		t.Fatalf("expected snell-1 rendered when sole user active, got %+v", specBound.Listeners)
	}

	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{
				ID:       "snell-c1",
				Metadata: mihomo.ConnectionMetadata{InboundName: "snell-1", InboundUser: ""},
				Upload:   120,
				Download: 340,
			},
		},
	})
	if ids := app.Collector().ActiveConnIDsByUser(u1.ID); !slices.Equal(ids, []string{"snell-c1"}) {
		t.Fatalf("expected snell-c1 attributed to alice (%d), got %v", u1.ID, ids)
	}
	pending := app.Collector().DrainPending()
	if got := pending[u1.ID]; got.Up != 120 || got.Down != 340 {
		t.Fatalf("expected pending traffic {120,340} for alice, got %+v", got)
	}

	if _, err := app.SetUserEnabled(ctx, u1.ID, false); err != nil {
		t.Fatalf("disable alice: %v", err)
	}
	specDisabled, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec disabled: %v", err)
	}
	if len(specDisabled.Listeners) != 0 {
		t.Fatalf("expected snell-1 omitted when sole user disabled, got %+v", specDisabled.Listeners)
	}

	if _, err := app.SetUserEnabled(ctx, u1.ID, true); err != nil {
		t.Fatalf("re-enable alice: %v", err)
	}
	specReenabled, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatalf("BuildInitialConfigSpec re-enabled: %v", err)
	}
	if len(specReenabled.Listeners) != 1 {
		t.Fatalf("expected snell-1 restored when sole user re-enabled, got %+v", specReenabled.Listeners)
	}

	if err := st.ReplaceUserInboundBindingsTx(ctx, u2.ID, []store.InboundUserRecord{
		{InboundID: inb.ID, UserID: u2.ID, Username: u2.Username, InboundKey: u2.Username, CredentialJSON: "{}"},
	}); err != nil {
		t.Fatalf("inject legacy 2nd binding: %v", err)
	}
	sole, err := st.BuildSoleUserIndex(ctx)
	if err != nil {
		t.Fatalf("BuildSoleUserIndex: %v", err)
	}
	if _, exists := sole["snell-1"]; exists {
		t.Fatalf("expected snell-1 excluded from soleUser index when >1 users bound, got %+v", sole)
	}
}
