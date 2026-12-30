package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func TestFullSemanticMatrixLiveMihomoTest(t *testing.T) {
	bin := requireMihomo(t)

	ctx := context.Background()
	app, paths, st := newTestInboundApp(t)
	certRec, err := app.GenerateSelfSignedCert(ctx, "matrix-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	u, err := st.CreateUser(ctx, "alice", "matrix", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	priv, pub, _ := protocol.GenerateRealityKeypair()
	makeV2 := func(sec protocol.SecuritySpec, tr protocol.TransportSpec, opts any) string {
		bOpts, _ := json.Marshal(opts)
		b, _ := json.Marshal(protocol.SemanticConfigV2{
			SchemaVersion: protocol.SemanticSchemaVersion,
			Security:      sec,
			Transport:     tr,
			Options:       bOpts,
		})
		return string(b)
	}

	nodes := []struct {
		in      store.Inbound
		wantSub []string
	}{
		{
			in: store.Inbound{
				Name: "vless-reality-raw", Protocol: protocol.TypeVLESS, Port: 21001, Enabled: true,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityReality, Reality: &protocol.RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.VLESSOptions{Flow: "xtls-rprx-vision"},
				),
			},
			wantSub: []string{"security=reality", "type=tcp", "flow=xtls-rprx-vision", "pbk=" + pub},
		},
		{
			in: store.Inbound{
				Name: "vless-tls-raw", Protocol: protocol.TypeVLESS, Port: 21002, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.VLESSOptions{Flow: "xtls-rprx-vision"},
				),
			},
			wantSub: []string{"security=tls", "type=tcp", "sni=example.com"},
		},
		{
			in: store.Inbound{
				Name: "vless-tls-ws", Protocol: protocol.TypeVLESS, Port: 21003, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportWS, WSPath: "/vless-ws"},
					protocol.VLESSOptions{},
				),
			},
			wantSub: []string{"security=tls", "type=ws", "path=%2Fvless-ws"},
		},
		{
			in: store.Inbound{
				Name: "vless-tls-grpc", Protocol: protocol.TypeVLESS, Port: 21004, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportGRPC, GRPCServiceName: "GunService"},
					protocol.VLESSOptions{},
				),
			},
			wantSub: []string{"security=tls", "type=grpc", "serviceName=GunService"},
		},
		{
			in: store.Inbound{
				Name: "vless-none-ws", Protocol: protocol.TypeVLESS, Port: 21005, Enabled: true,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityNone},
					protocol.TransportSpec{Type: protocol.TransportWS, WSPath: "/plain"},
					protocol.VLESSOptions{},
				),
			},
			wantSub: []string{"security=none", "type=ws", "path=%2Fplain"},
		},
		{
			in: store.Inbound{
				Name: "hy2-mport", Protocol: protocol.TypeHysteria2, Port: 28443, PortSpec: "28443,28500-28510", Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS, ALPN: []string{"h3"}},
					protocol.TransportSpec{Type: protocol.TransportQUIC},
					protocol.Hysteria2Config{IgnoreClientBandwidth: true},
				),
			},
			wantSub: []string{"hysteria2://", "mport=28443,28500-28510", "pinSHA256="},
		},
		{
			in:      store.Inbound{Name: "tuic-matrix", Protocol: protocol.TypeTUIC, Port: 29443, Enabled: true, CertID: &certRec.ID},
			wantSub: []string{"tuic://", "alpn=h3"},
		},
		{
			in:      store.Inbound{Name: "ss-matrix", Protocol: protocol.TypeSS2022, Port: 29002, Enabled: true},
			wantSub: []string{"ss://"},
		},
		{
			in: store.Inbound{
				Name: "anytls-tls", Protocol: protocol.TypeAnyTLS, Port: 29010, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.AnyTLSConfig{},
				),
			},
			wantSub: []string{"anytls://", "sni=example.com"},
		},
		{
			in: store.Inbound{
				Name: "trojan-tls-raw", Protocol: protocol.TypeTrojan, Port: 29021, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.TrojanConfig{},
				),
			},
			wantSub: []string{"trojan://", "security=tls", "type=tcp", "sni=example.com"},
		},
		{
			in: store.Inbound{
				Name: "trojan-tls-ws", Protocol: protocol.TypeTrojan, Port: 29022, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportWS, WSPath: "/trojan-ws"},
					protocol.TrojanConfig{},
				),
			},
			wantSub: []string{"trojan://", "security=tls", "type=ws", "path=%2Ftrojan-ws"},
		},
		{
			in: store.Inbound{
				Name: "trojan-tls-grpc", Protocol: protocol.TypeTrojan, Port: 29023, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportGRPC, GRPCServiceName: "TrojanSvc"},
					protocol.TrojanConfig{},
				),
			},
			wantSub: []string{"trojan://", "security=tls", "type=grpc", "serviceName=TrojanSvc"},
		},
		{
			in: store.Inbound{
				Name: "trojan-reality-raw", Protocol: protocol.TypeTrojan, Port: 29024, Enabled: true,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityReality, Reality: &protocol.RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.TrojanConfig{},
				),
			},
			wantSub: []string{"trojan://", "security=reality", "type=tcp", "pbk=" + pub},
		},
		{
			in: store.Inbound{
				Name: "trojan-none-ws", Protocol: protocol.TypeTrojan, Port: 29025, Enabled: true,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityNone},
					protocol.TransportSpec{Type: protocol.TransportWS, WSPath: "/trojan-plain"},
					protocol.TrojanConfig{},
				),
			},
			wantSub: []string{"trojan://", "security=none", "type=ws", "path=%2Ftrojan-plain"},
		},
		{
			in: store.Inbound{
				Name: "socks5-none", Protocol: protocol.TypeSocks5, Listen: "127.0.0.1", Port: 29031, Enabled: true,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityNone},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.Socks5Config{},
				),
			},
			wantSub: []string{"socks5://alice:", ":29031#socks5-none"},
		},
		{
			in: store.Inbound{
				Name: "socks5-tls", Protocol: protocol.TypeSocks5, Port: 29032, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.Socks5Config{},
				),
			},
			wantSub: []string{"socks5://alice:", ":29032?allowInsecure=1&sni=example.com&tls=1#socks5-tls"},
		},
		{
			in: store.Inbound{
				Name: "http-none", Protocol: protocol.TypeHTTP, Listen: "127.0.0.1", Port: 29041, Enabled: true,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityNone},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.HTTPConfig{},
				),
			},
			wantSub: []string{"http://alice:", ":29041#http-none"},
		},
		{
			in: store.Inbound{
				Name: "http-tls", Protocol: protocol.TypeHTTP, Port: 29042, Enabled: true, CertID: &certRec.ID,
				ConfigJSON: makeV2(
					protocol.SecuritySpec{Mode: protocol.SecurityTLS},
					protocol.TransportSpec{Type: protocol.TransportRaw},
					protocol.HTTPConfig{},
				),
			},
			wantSub: []string{"https://alice:", ":29042#http-tls"},
		},
	}

	for _, tc := range nodes {
		created, err := app.CreateInbound(ctx, tc.in)
		if err != nil {
			t.Fatalf("create %s: %v", tc.in.Name, err)
		}
		p, _ := protocol.Get(created.Protocol)
		key, cred, err := p.GenerateCredential(u.Username, created.ConfigJSON)
		if err != nil {
			t.Fatalf("GenerateCredential(%s): %v", tc.in.Name, err)
		}
		if err := st.UpsertInboundUser(ctx, created.ID, u.ID, key, cred); err != nil {
			t.Fatalf("UpsertInboundUser(%s): %v", tc.in.Name, err)
		}
		links, err := app.UserLinks(ctx, u.ID, "vps.example.com")
		if err != nil {
			t.Fatalf("UserLinks(%s): %v", tc.in.Name, err)
		}
		var found string
		for _, l := range links {
			if l.InboundID == created.ID {
				found = l.ShareLink
			}
		}
		for _, sub := range tc.wantSub {
			if !strings.Contains(found, sub) {
				t.Fatalf("%s share link %q missing %q", tc.in.Name, found, sub)
			}
		}
	}

	spec, err := app.inbounds.BuildConfigSpec(ctx, "info", true)
	if err != nil {
		t.Fatalf("BuildConfigSpec: %v", err)
	}
	if len(spec.Listeners) != len(nodes) {
		t.Fatalf("expected %d enabled listeners, got %d", len(nodes), len(spec.Listeners))
	}
	data, _, err := mihomo.RenderConfig(spec)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	tmpCfg := filepath.Join(paths.MihomoDir, "full-matrix.yaml")
	if err := os.WriteFile(tmpCfg, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := mihomo.NewExecValidator(bin).TestConfig(ctx, tmpCfg, paths.MihomoDir, paths.SafePaths()); err != nil {
		t.Fatalf("real mihomo -t failed for full matrix: %v\nYAML:\n%s", err, string(data))
	}
}
