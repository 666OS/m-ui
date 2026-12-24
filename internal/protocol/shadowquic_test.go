package protocol

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestShadowQUICInboundSchemaDefaultsAndCompile(t *testing.T) {
	p, err := Get(TypeShadowQUIC)
	if err != nil {
		t.Fatalf("Get(shadowquic): %v", err)
	}
	if p.Label() != "ShadowQUIC" {
		t.Fatalf("unexpected label: %q", p.Label())
	}
	caps := p.Capabilities()
	if caps.Network != "UDP" || caps.DefaultSecurity != SecurityNone || caps.DefaultTransport != TransportQUIC || caps.RequiresCertForTLS {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(caps.SecurityModes) != 1 || caps.SecurityModes[0] != SecurityNone {
		t.Fatalf("unexpected security modes: %v", caps.SecurityModes)
	}
	if len(p.Schema()) != 5 {
		t.Fatalf("expected 5 schema fields, got %d", len(p.Schema()))
	}

	defRaw, err := p.Defaults()
	if err != nil {
		t.Fatalf("Defaults(): %v", err)
	}
	var defEnv SemanticConfigV2
	if err := json.Unmarshal([]byte(defRaw), &defEnv); err != nil || defEnv.SchemaVersion != SemanticSchemaVersion {
		t.Fatalf("expected schema_version=2 defaults, got %q err=%v", defRaw, err)
	}
	var defOpts ShadowQUICOptions
	if err := json.Unmarshal(defEnv.Options, &defOpts); err != nil {
		t.Fatalf("unmarshal default ShadowQUIC options: %v", err)
	}
	if defOpts.JLSUpstreamAddr != ShadowQUICDefaultJLSUpstreamAddr || defOpts.CongestionController != ShadowQUICCCCubic || defOpts.ALPN != ShadowQUICDefaultALPN {
		t.Fatalf("unexpected default options: %+v", defOpts)
	}
	if _, err := decodeShadowQUICOptions(string(defEnv.Options)); err != nil {
		t.Fatalf("expected decodeShadowQUICOptions(Defaults()) to succeed, got %v", err)
	}
	if _, err := decodeShadowQUICOptions(`{"jls_upstream_addr":""}`); err == nil {
		t.Fatal("expected empty jls_upstream_addr to be rejected")
	}

	_, cred, err := p.GenerateCredential("alice", "")
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	users := []UserBinding{{Username: "alice", CredentialJSON: cred}}

	node := Node{
		Name:       "sq-in-1",
		Protocol:   TypeShadowQUIC,
		Listen:     "127.0.0.1",
		Port:       25001,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com:443","jls_upstream_sni":"example.com","alpn":"h3, h3","zero_rtt":true,"congestion_controller":"bbr"}}`,
	}
	listener, err := p.BuildListener(node, users)
	if err != nil {
		t.Fatalf("BuildListener: %v", err)
	}
	if listener["type"] != "shadowquic" || listener["zero-rtt"] != true || listener["congestion-controller"] != "bbr" {
		t.Fatalf("unexpected listener: %#v", listener)
	}
	upstream, ok := listener["jls-upstream"].(map[string]any)
	if !ok || upstream["addr"] != "www.example.com:443" || upstream["sni"] != "example.com" {
		t.Fatalf("unexpected jls-upstream: %#v", listener["jls-upstream"])
	}
	alpn, ok := listener["alpn"].([]string)
	if !ok || len(alpn) != 1 || alpn[0] != "h3" {
		t.Fatalf("expected deduplicated alpn [h3], got %#v", listener["alpn"])
	}

	nestedNode := Node{
		Name:       "sq-in-nested",
		Protocol:   TypeShadowQUIC,
		Listen:     "127.0.0.1",
		Port:       25002,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls-upstream":{"addr":"cdn.example.com:443"},"alpn":["h3"],"zero-rtt":false,"congestion-controller":"new_reno"}}`,
	}
	nestedListener, err := p.BuildListener(nestedNode, users)
	if err != nil {
		t.Fatalf("BuildListener(nested): %v", err)
	}
	if nestedListener["congestion-controller"] != "new_reno" || nestedListener["zero-rtt"] != false {
		t.Fatalf("unexpected nested listener: %#v", nestedListener)
	}

	link, err := p.ShareLink(node, users[0], "example.com")
	if err != nil || len(link) < 13 || link[:13] != "shadowquic://" {
		t.Fatalf("expected shadowquic:// ShareLink, got %q err=%v", link, err)
	}

	badCases := []struct {
		name  string
		cfg   string
		users []UserBinding
	}{
		{"missing-jls-addr", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"alpn":"h3"}}`, users},
		{"bad-jls-addr-no-port", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com"}}`, users},
		{"bad-jls-addr-port", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com:99999"}}`, users},
		{"bad-cc", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com:443","congestion_controller":"reno"}}`, users},
		{"tls-rejected", `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com:443"}}`, users},
		{"empty-user-password", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com:443"}}`, []UserBinding{{Username: "alice", CredentialJSON: `{"password":""}`}}},
		{"duplicate-username", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.example.com:443"}}`, []UserBinding{{Username: "alice", CredentialJSON: `{"password":"a"}`}, {Username: "alice", CredentialJSON: `{"password":"b"}`}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			n := Node{Name: "bad", Protocol: TypeShadowQUIC, Listen: "127.0.0.1", Port: 25099, Enabled: true, ConfigJSON: tc.cfg}
			if err := p.ValidateNode(n, tc.users); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestShadowQUICOutboundSchemaCompileAndSymmetry(t *testing.T) {
	schema, ok := GetOutboundSchema(OutboundShadowQUIC)
	if !ok {
		t.Fatal("missing shadowquic outbound schema")
	}
	if !schema.HasServer || schema.DefaultPort != 443 || !schema.SupportsAuth || !schema.RequiresAuth || !schema.SupportsUDP || !schema.DefaultUDP || len(schema.Fields) != 4 {
		t.Fatalf("unexpected shadowquic outbound schema: %+v", schema)
	}

	udpTrue := true
	ob := OutboundSpec{
		Name: "sq-out-1", Type: OutboundShadowQUIC, Server: "127.0.0.1", Port: 25001, Enabled: true,
		Config: OutboundConfig{
			Username: "alice",
			Password: "secret-password",
			UDP:      &udpTrue,
			Options: map[string]any{
				"sni":                   "example.com",
				"alpn":                  "h3, h2",
				"zero_rtt":              true,
				"congestion_controller": "bbr",
			},
		},
	}
	cp, err := CompileOutboundClientProxy(ob)
	if err != nil {
		t.Fatalf("CompileOutboundClientProxy: %v", err)
	}
	m, err := CompileMihomoProxy(cp)
	if err != nil {
		t.Fatalf("CompileMihomoProxy: %v", err)
	}
	if m["type"] != "shadowquic" || m["username"] != "alice" || m["password"] != "secret-password" || m["sni"] != "example.com" || m["zero-rtt"] != true || m["congestion-controller"] != "bbr" || m["udp"] != true {
		t.Fatalf("unexpected compiled shadowquic proxy: %#v", m)
	}
	alpn, ok := m["alpn"].([]string)
	if !ok || len(alpn) != 2 || alpn[0] != "h3" || alpn[1] != "h2" {
		t.Fatalf("unexpected alpn: %#v", m["alpn"])
	}

	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "sq-no-auth", Type: OutboundShadowQUIC, Server: "127.0.0.1", Port: 25001, Enabled: true,
	}); err == nil {
		t.Fatal("expected error for missing username/password on shadowquic outbound")
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "sq-bad-cc", Type: OutboundShadowQUIC, Server: "127.0.0.1", Port: 25001, Enabled: true,
		Config: OutboundConfig{Username: "alice", Password: "pw", Options: map[string]any{"congestion_controller": "invalid"}},
	}); err == nil {
		t.Fatal("expected error for invalid congestion_controller on shadowquic outbound")
	}

	ir := ResolvedInboundIR{
		Base:      BaseSpec{Name: "sq-sym", Protocol: TypeShadowQUIC, Listen: "127.0.0.1", Port: 25010, Enabled: true},
		Security:  SecuritySpec{Mode: SecurityNone},
		Transport: TransportSpec{Type: TransportQUIC},
		Options:   json.RawMessage(`{"jls_upstream_addr":"www.example.com:443","jls_upstream_sni":"sym.example.com","alpn":"h3","zero_rtt":false,"congestion_controller":"new_reno"}`),
	}
	symCP, err := CompileClientProxy(ir, UserBinding{Username: "bob", CredentialJSON: `{"password":"bob-password"}`}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CompileClientProxy: %v", err)
	}
	symProxy, err := CompileMihomoProxy(symCP)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(sym): %v", err)
	}
	if symProxy["type"] != "shadowquic" || symProxy["username"] != "bob" || symProxy["password"] != "bob-password" || symProxy["sni"] != "sym.example.com" || symProxy["zero-rtt"] != false || symProxy["congestion-controller"] != "new_reno" {
		t.Fatalf("unexpected symmetric proxy: %#v", symProxy)
	}

	inferredIR := ResolvedInboundIR{
		Base:      BaseSpec{Name: "sq-infer", Protocol: TypeShadowQUIC, Listen: "127.0.0.1", Port: 25011, Enabled: true},
		Security:  SecuritySpec{Mode: SecurityNone},
		Transport: TransportSpec{Type: TransportQUIC},
		Options:   json.RawMessage(`{"jls_upstream_addr":"www.microsoft.com:443","alpn":"h3","zero_rtt":false,"congestion_controller":"cubic"}`),
	}
	inferredCP, err := CompileClientProxy(inferredIR, UserBinding{Username: "bob", CredentialJSON: `{"password":"bob-password"}`}, "203.0.113.10")
	if err != nil {
		t.Fatalf("CompileClientProxy(inferred): %v", err)
	}
	if inferredCP.ServerName != "www.microsoft.com" || inferredCP.Options["sni"] != "www.microsoft.com" {
		t.Fatalf("expected inferred sni=www.microsoft.com, got ServerName=%q Options=%#v", inferredCP.ServerName, inferredCP.Options)
	}
	inferredProxy, err := CompileMihomoProxy(inferredCP)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(inferred): %v", err)
	}
	if inferredProxy["sni"] != "www.microsoft.com" {
		t.Fatalf("expected compiled outbound sni=www.microsoft.com, got %#v", inferredProxy)
	}
}

func TestShadowQUICMihomoConfigValidation(t *testing.T) {
	mihomoBin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary is required for ShadowQUIC config validation: %v", err)
	}

	tmpDir := t.TempDir()
	users := []UserBinding{{Username: "alice", CredentialJSON: `{"password":"secret-password"}`}}
	ir := ResolvedInboundIR{
		Base:      BaseSpec{Name: "sq-in-bbr", Protocol: TypeShadowQUIC, Listen: "127.0.0.1", Port: 25001, Enabled: true},
		Security:  SecuritySpec{Mode: SecurityNone},
		Transport: TransportSpec{Type: TransportQUIC},
		Options:   json.RawMessage(`{"jls_upstream_addr":"www.example.com:443","jls_upstream_sni":"example.com","alpn":"h3","zero_rtt":false,"congestion_controller":"bbr"}`),
	}
	listener, err := CompileListener(ir, users)
	if err != nil {
		t.Fatalf("CompileListener: %v", err)
	}

	udpTrue := true
	ob := OutboundSpec{
		Name: "sq-out-bbr", Type: OutboundShadowQUIC, Server: "127.0.0.1", Port: 25001, Enabled: true,
		Config: OutboundConfig{
			Username: "alice",
			Password: "secret-password",
			UDP:      &udpTrue,
			Options:  map[string]any{"sni": "example.com", "alpn": "h3", "zero_rtt": false, "congestion_controller": "bbr"},
		},
	}
	cp, err := CompileOutboundClientProxy(ob)
	if err != nil {
		t.Fatalf("CompileOutboundClientProxy: %v", err)
	}
	proxy, err := CompileMihomoProxy(cp)
	if err != nil {
		t.Fatalf("CompileMihomoProxy: %v", err)
	}

	cfg := map[string]any{
		"log-level": "warning",
		"listeners": []map[string]any{listener},
		"proxies":   []map[string]any{proxy},
		"rules":     []string{"MATCH,DIRECT"},
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(mihomoBin, "-t", "-d", tmpDir, "-f", cfgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mihomo -t failed: %v\noutput:\n%s\nconfig:\n%s", err, string(out), string(b))
	}
}
