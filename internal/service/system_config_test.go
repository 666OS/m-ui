package service

import (
	"context"
	"database/sql"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type hookValidator struct {
	fn func(ctx context.Context) error
}

func (h *hookValidator) TestConfig(ctx context.Context, _, _, _ string) error {
	return h.fn(ctx)
}

func newSystemConfigTestApp(t *testing.T, v mihomo.Validator) *App {
	t.Helper()
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := &selectController{}
	return NewApp(st, paths, mihomo.NewPipeline(paths, v, c), c)
}

func TestSystemConfigDefaultsEmitDNSAndOmitSnifferYAML(t *testing.T) {
	ctx := context.Background()
	app := newSystemConfigTestApp(t, &toggleValidator{})

	spec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	dnsMap, ok := parsed["dns"].(map[string]any)
	if !ok {
		t.Fatalf("expected dns enabled by default, got YAML:\n%s", string(data))
	}
	if dnsMap["enable"] != true || dnsMap["ipv6"] != false || dnsMap["cache-algorithm"] != protocol.DNSCacheARC {
		t.Fatalf("unexpected default dns block: %+v", dnsMap)
	}
	snMap, ok := parsed["sniffer"].(map[string]any)
	if !ok {
		t.Fatalf("expected sniffer enabled by default, got YAML:\n%s", string(data))
	}
	if snMap["enable"] != true || snMap["parse-pure-ip"] != true || snMap["force-dns-mapping"] != false || snMap["override-destination"] != false {
		t.Fatalf("unexpected default sniffer block: %+v", snMap)
	}
	if parsed["allow-lan"] != false {
		t.Fatalf("expected allow-lan=false, got %v", parsed["allow-lan"])
	}
	if sock, ok := parsed["external-controller-unix"].(string); !ok || sock == "" {
		t.Fatalf("expected external-controller-unix, got %v", parsed["external-controller-unix"])
	}
}

func TestSystemConfigRollbackOnReloadFail(t *testing.T) {
	ctx := context.Background()
	v := &toggleValidator{}
	app := newSystemConfigTestApp(t, v)

	initial, err := app.GetSystemConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !initial.DNS.Enable || !initial.Sniffer.Enable || !initial.Sniffer.ParsePureIP || initial.Sniffer.ForceDNSMapping || initial.Sniffer.OverrideDestination {
		t.Fatalf("unexpected default DNS/Sniffer config: dns.enable=%v sniffer=%+v", initial.DNS.Enable, initial.Sniffer)
	}

	v.fail.Store(true)
	next := SystemConfig{
		DNS: protocol.DNSConfig{
			Enable:                true,
			IPv6:                  true,
			CacheAlgorithm:        "lru",
			RespectRules:          true,
			DefaultNameserver:     []string{"223.5.5.5"},
			Nameserver:            []string{"https://dns.google/dns-query"},
			ProxyServerNameserver: []string{"223.5.5.5"},
		},
		Sniffer: protocol.SnifferConfig{
			Enable:              true,
			ForceDNSMapping:     true,
			ParsePureIP:         true,
			OverrideDestination: true,
			Sniff: protocol.SniffProtocols{
				HTTP: protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"80"}},
				TLS:  protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"443"}},
				QUIC: protocol.SniffProtocolConfig{Enabled: false, Ports: []string{}},
			},
			SkipSrcAddress: []string{"10.0.0.0/8"},
		},
	}
	if _, err := app.UpdateSystemConfig(ctx, next); err == nil {
		t.Fatal("expected reload failure error")
	}

	after, err := app.GetSystemConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !after.DNS.Enable || after.DNS.IPv6 || after.DNS.RespectRules {
		t.Fatalf("expected dns_json rolled back to default after reload failure, got %+v", after.DNS)
	}
	if after.DNS.CacheAlgorithm != protocol.DNSCacheARC {
		t.Fatalf("expected cache-algorithm rolled back to arc, got %q", after.DNS.CacheAlgorithm)
	}
	if !after.Sniffer.Enable || !after.Sniffer.ParsePureIP || after.Sniffer.ForceDNSMapping {
		t.Fatalf("expected sniffer_json rolled back to default after reload failure, got %+v", after.Sniffer)
	}
	if after.Sniffer.OverrideDestination {
		t.Fatal("expected sniffer override-destination rolled back to false after reload failure")
	}
	if len(after.Sniffer.SkipSrcAddress) != 0 {
		t.Fatalf("expected sniffer skip-src-address rolled back to empty, got %v", after.Sniffer.SkipSrcAddress)
	}
}

func TestSystemConfigRollbackFailureReturnsCodeConfigRollback(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.SetSettings(ctx, map[string]string{
		store.SettingDNSJSON:     `{"enable":false,"ipv6":true,"cache-algorithm":"arc","prefer-h3":false,"respect-rules":false,"default-nameserver":[],"nameserver":[],"proxy-server-nameserver":[],"direct-nameserver":[],"nameserver-policy":{}}`,
		store.SettingSnifferJSON: `{"enable":false,"force-dns-mapping":true,"parse-pure-ip":true,"override-destination":false,"sniff":{"HTTP":{"enabled":true,"ports":["80"]},"TLS":{"enabled":true,"ports":["443"]},"QUIC":{"enabled":true,"ports":["443"]}},"force-domain":[],"skip-domain":[],"skip-src-address":[],"skip-dst-address":[]}`,
	}); err != nil {
		t.Fatal(err)
	}

	rawDB, err := sql.Open("sqlite", "file:"+paths.DBPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })

	v := &hookValidator{
		fn: func(ctx context.Context) error {
			if _, trigErr := rawDB.ExecContext(ctx, `
				CREATE TRIGGER block_settings_update
				BEFORE UPDATE ON settings
				BEGIN
					SELECT RAISE(ABORT, 'forced rollback failure');
				END;
			`); trigErr != nil {
				return trigErr
			}
			return errors.New("simulated reload failure")
		},
	}

	c := &selectController{}
	app := NewApp(st, paths, mihomo.NewPipeline(paths, v, c), c)

	next := SystemConfig{
		DNS: protocol.DNSConfig{
			Enable:         true,
			CacheAlgorithm: "lru",
			Nameserver:     []string{"1.1.1.1"},
		},
		Sniffer: protocol.DefaultSnifferConfig(),
	}
	_, err = app.UpdateSystemConfig(ctx, next)
	if err == nil {
		t.Fatal("expected rollback failure error")
	}
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeConfigRollback {
		t.Fatalf("expected error code %s, got: %v", errs.CodeConfigRollback, err)
	}
}

func TestSystemConfigLiveMihomoValidation(t *testing.T) {
	bin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Skip("mihomo binary not found")
	}
	ctx := context.Background()
	app := newSystemConfigTestApp(t, mihomo.NewExecValidator(bin))

	initial, err := app.GetSystemConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.UpdateSystemConfig(ctx, initial); err != nil {
		t.Fatalf("default fresh-DB DNS config failed live mihomo -t: %v", err)
	}

	dnsOnly := SystemConfig{
		DNS: protocol.DNSConfig{
			Enable:                true,
			IPv6:                  true,
			CacheAlgorithm:        "arc",
			PreferH3:              false,
			RespectRules:          true,
			DefaultNameserver:     []string{"223.5.5.5"},
			Nameserver:            []string{"https://dns.google/dns-query", "1.1.1.1"},
			ProxyServerNameserver: []string{"223.5.5.5"},
			DirectNameserver:      []string{"system"},
			NameserverPolicy: map[string][]string{
				"+.cn": {"223.5.5.5"},
			},
		},
		Sniffer: protocol.DefaultSnifferConfig(),
	}
	if _, err := app.UpdateSystemConfig(ctx, dnsOnly); err != nil {
		t.Fatalf("DNS-only failed live mihomo -t: %v", err)
	}

	ov := true
	snifferOnly := SystemConfig{
		DNS: protocol.DefaultDNSConfig(),
		Sniffer: protocol.SnifferConfig{
			Enable:              true,
			ForceDNSMapping:     true,
			ParsePureIP:         true,
			OverrideDestination: false,
			Sniff: protocol.SniffProtocols{
				HTTP: protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"80", "8080-8880"}, OverrideDestination: &ov},
				TLS:  protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"443", "8443"}},
				QUIC: protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"443", "8443"}},
			},
			ForceDomain:    []string{"+.a.example.com"},
			SkipDomain:     []string{"+.apple.com"},
			SkipSrcAddress: []string{"10.0.0.0/8", "fd00::/8"},
			SkipDstAddress: []string{"192.168.0.0/16", "fe80::/10"},
		},
	}
	if _, err := app.UpdateSystemConfig(ctx, snifferOnly); err != nil {
		t.Fatalf("Sniffer-only failed live mihomo -t: %v", err)
	}

	combined := SystemConfig{
		DNS:     dnsOnly.DNS,
		Sniffer: snifferOnly.Sniffer,
	}
	if _, err := app.UpdateSystemConfig(ctx, combined); err != nil {
		t.Fatalf("DNS+Sniffer failed live mihomo -t: %v", err)
	}

	spec, err := app.BuildInitialConfigSpec(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "dns:") || !strings.Contains(text, "sniffer:") {
		t.Fatalf("expected dns: and sniffer: in rendered YAML:\n%s", text)
	}
}
