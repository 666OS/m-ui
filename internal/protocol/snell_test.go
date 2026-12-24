package protocol

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSnellInboundSchemaDefaultsAndCompile(t *testing.T) {
	p, err := Get(TypeSnell)
	if err != nil {
		t.Fatalf("Get(snell): %v", err)
	}
	if p.Label() != "Snell" {
		t.Fatalf("unexpected label: %q", p.Label())
	}
	caps := p.Capabilities()
	if caps.Network != "TCP+UDP" || caps.DefaultSecurity != SecurityNone || caps.RequiresCertForTLS {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(caps.SecurityModes) != 1 || caps.SecurityModes[0] != SecurityNone {
		t.Fatalf("unexpected security modes: %v", caps.SecurityModes)
	}
	if len(p.Schema()) != 6 {
		t.Fatalf("expected 6 schema fields, got %d", len(p.Schema()))
	}

	defRaw, err := p.Defaults()
	if err != nil {
		t.Fatalf("Defaults(): %v", err)
	}
	var defEnv SemanticConfigV2
	if err := json.Unmarshal([]byte(defRaw), &defEnv); err != nil || defEnv.SchemaVersion != SemanticSchemaVersion {
		t.Fatalf("expected schema_version=2 defaults, got %q err=%v", defRaw, err)
	}
	defOpts, err := decodeSnellOptions(string(defEnv.Options))
	if err != nil {
		t.Fatalf("decodeSnellOptions(Defaults()): %v", err)
	}
	if defOpts.version != SnellVersion5 || !defOpts.udp || len(defOpts.psk) < SnellV6MinPSKLen {
		t.Fatalf("unexpected default options: %+v", defOpts)
	}

	v5Node := Node{
		Name:       "snell-v5-in",
		Protocol:   TypeSnell,
		Listen:     "127.0.0.1",
		Port:       24001,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"snell-v5-secret-psk","version":"5","udp":true,"mode":"default","obfs_mode":"http","obfs_host":"bing.com"}}`,
	}
	listener, err := p.BuildListener(v5Node, nil)
	if err != nil {
		t.Fatalf("BuildListener(v5): %v", err)
	}
	if listener["type"] != "snell" || listener["version"] != 5 || listener["psk"] != "snell-v5-secret-psk" || listener["udp"] != true {
		t.Fatalf("unexpected v5 listener: %#v", listener)
	}
	if _, hasMode := listener["mode"]; hasMode {
		t.Fatalf("v5 listener must not emit mode: %#v", listener)
	}
	if _, hasUsers := listener["users"]; hasUsers {
		t.Fatalf("snell listener must not emit users: %#v", listener)
	}
	obfs, ok := listener["obfs-opts"].(map[string]any)
	if !ok || obfs["mode"] != "http" || obfs["host"] != "bing.com" {
		t.Fatalf("unexpected v5 obfs-opts: %#v", listener["obfs-opts"])
	}

	v6Node := Node{
		Name:       "snell-v6-in",
		Protocol:   TypeSnell,
		Listen:     "127.0.0.1",
		Port:       24002,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"snell-v6-secret-key-123","version":6,"udp":true,"mode":"unshaped","obfs_mode":"none"}}`,
	}
	v6Listener, err := p.BuildListener(v6Node, nil)
	if err != nil {
		t.Fatalf("BuildListener(v6): %v", err)
	}
	if v6Listener["version"] != 6 || v6Listener["mode"] != "unshaped" {
		t.Fatalf("unexpected v6 listener: %#v", v6Listener)
	}
	if _, hasObfs := v6Listener["obfs-opts"]; hasObfs {
		t.Fatalf("v6 listener must not emit obfs-opts: %#v", v6Listener)
	}

	link, err := p.ShareLink(v5Node, UserBinding{}, "example.com")
	if err != nil || len(link) < 8 || link[:8] != "snell://" {
		t.Fatalf("expected snell:// ShareLink, got %q err=%v", link, err)
	}

	badCases := []struct {
		name string
		cfg  string
	}{
		{"missing-psk", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"version":5}}`},
		{"bad-version", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"valid-psk-1234","version":3}}`},
		{"v6-psk-too-short", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"short-psk","version":6}}`},
		{"v6-psk-too-long", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"` + strings.Repeat("a", 256) + `","version":6}}`},
		{"v6-with-obfs-http", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"valid-v6-psk-1234","version":6,"obfs_mode":"http","obfs_host":"bing.com"}}`},
		{"v5-with-unshaped-mode", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"valid-v5-psk-1234","version":5,"mode":"unshaped"}}`},
		{"tls-security-rejected", `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"psk":"valid-v5-psk-1234","version":5}}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			n := Node{Name: "bad", Protocol: TypeSnell, Listen: "127.0.0.1", Port: 24099, Enabled: true, ConfigJSON: tc.cfg}
			if err := p.ValidateNode(n, nil); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestSnellOutboundSchemaCompileAndSymmetry(t *testing.T) {
	schema, ok := GetOutboundSchema(OutboundSnell)
	if !ok {
		t.Fatal("missing snell outbound schema")
	}
	if !schema.HasServer || schema.DefaultPort != 44046 || !schema.SupportsUDP || !schema.DefaultUDP || len(schema.Fields) != 5 {
		t.Fatalf("unexpected snell outbound schema: %+v", schema)
	}

	udpTrue := true
	obV5 := OutboundSpec{
		Name: "snell-out-v5", Type: OutboundSnell, Server: "127.0.0.1", Port: 24001, Enabled: true,
		Config: OutboundConfig{
			UDP: &udpTrue,
			Options: map[string]any{
				"psk":       "snell-v5-secret-psk",
				"version":   "5",
				"mode":      "default",
				"obfs_mode": "tls",
				"obfs_host": "bing.com",
			},
		},
	}
	cp, err := CompileOutboundClientProxy(obV5)
	if err != nil {
		t.Fatalf("CompileOutboundClientProxy(v5): %v", err)
	}
	m, err := CompileMihomoProxy(cp)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(v5): %v", err)
	}
	if m["type"] != "snell" || m["psk"] != "snell-v5-secret-psk" || m["version"] != 5 || m["udp"] != true {
		t.Fatalf("unexpected compiled snell v5 proxy: %#v", m)
	}
	obfs, ok := m["obfs-opts"].(map[string]any)
	if !ok || obfs["mode"] != "tls" || obfs["host"] != "bing.com" {
		t.Fatalf("unexpected snell v5 obfs-opts: %#v", m["obfs-opts"])
	}

	badV6 := OutboundSpec{
		Name: "snell-bad-v6", Type: OutboundSnell, Server: "127.0.0.1", Port: 24002, Enabled: true,
		Config: OutboundConfig{Options: map[string]any{"psk": "short", "version": 6}},
	}
	if _, err := NormalizeAndValidateOutbound(badV6); err == nil {
		t.Fatal("expected error for short v6 PSK on snell outbound")
	}

	badV6Obfs := OutboundSpec{
		Name: "snell-bad-v6-obfs", Type: OutboundSnell, Server: "127.0.0.1", Port: 24002, Enabled: true,
		Config: OutboundConfig{Options: map[string]any{"psk": "valid-v6-psk-1234", "version": 6, "obfs_mode": "http"}},
	}
	if _, err := NormalizeAndValidateOutbound(badV6Obfs); err == nil {
		t.Fatal("expected error for obfs_mode=http on snell v6 outbound")
	}

	ir := ResolvedInboundIR{
		Base:      BaseSpec{Name: "snell-sym", Protocol: TypeSnell, Listen: "127.0.0.1", Port: 24010, Enabled: true},
		Security:  SecuritySpec{Mode: SecurityNone},
		Transport: TransportSpec{Type: TransportRaw},
		Options:   json.RawMessage(`{"psk":"snell-v6-sym-secret","version":"6","udp":true,"mode":"unsafe-raw"}`),
	}
	symCP, err := CompileClientProxy(ir, UserBinding{}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CompileClientProxy: %v", err)
	}
	symProxy, err := CompileMihomoProxy(symCP)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(sym): %v", err)
	}
	if symProxy["type"] != "snell" || symProxy["psk"] != "snell-v6-sym-secret" || symProxy["version"] != 6 || symProxy["mode"] != "unsafe-raw" || symProxy["udp"] != true {
		t.Fatalf("unexpected symmetric proxy: %#v", symProxy)
	}
}

func TestSnellMihomoConfigValidation(t *testing.T) {
	mihomoBin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary is required for Snell config validation: %v", err)
	}

	tmpDir := t.TempDir()
	inbounds := []ResolvedInboundIR{
		{
			Base:      BaseSpec{Name: "snell-in-v4-obfs", Protocol: TypeSnell, Listen: "127.0.0.1", Port: 24001, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"psk":"snell-v4-secret-psk","version":4,"udp":true,"obfs_mode":"http","obfs_host":"bing.com"}`),
		},
		{
			Base:      BaseSpec{Name: "snell-in-v5", Protocol: TypeSnell, Listen: "127.0.0.1", Port: 24002, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"psk":"snell-v5-secret-psk","version":5,"udp":true}`),
		},
		{
			Base:      BaseSpec{Name: "snell-in-v6-default", Protocol: TypeSnell, Listen: "127.0.0.1", Port: 24003, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"psk":"snell-v6-secret-psk-123","version":6,"udp":true,"mode":"default"}`),
		},
		{
			Base:      BaseSpec{Name: "snell-in-v6-unshaped", Protocol: TypeSnell, Listen: "127.0.0.1", Port: 24004, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"psk":"snell-v6-secret-psk-456","version":6,"udp":true,"mode":"unshaped"}`),
		},
	}

	listeners := make([]map[string]any, 0, len(inbounds))
	for _, ir := range inbounds {
		l, err := CompileListener(ir, nil)
		if err != nil {
			t.Fatalf("CompileListener(%s): %v", ir.Base.Name, err)
		}
		listeners = append(listeners, l)
	}

	udpTrue := true
	outbounds := []OutboundSpec{
		{
			Name: "snell-out-v4-obfs", Type: OutboundSnell, Server: "127.0.0.1", Port: 24001, Enabled: true,
			Config: OutboundConfig{UDP: &udpTrue, Options: map[string]any{"psk": "snell-v4-secret-psk", "version": 4, "obfs_mode": "http", "obfs_host": "bing.com"}},
		},
		{
			Name: "snell-out-v5", Type: OutboundSnell, Server: "127.0.0.1", Port: 24002, Enabled: true,
			Config: OutboundConfig{UDP: &udpTrue, Options: map[string]any{"psk": "snell-v5-secret-psk", "version": 5}},
		},
		{
			Name: "snell-out-v6-default", Type: OutboundSnell, Server: "127.0.0.1", Port: 24003, Enabled: true,
			Config: OutboundConfig{UDP: &udpTrue, Options: map[string]any{"psk": "snell-v6-secret-psk-123", "version": 6, "mode": "default"}},
		},
		{
			Name: "snell-out-v6-unshaped", Type: OutboundSnell, Server: "127.0.0.1", Port: 24004, Enabled: true,
			Config: OutboundConfig{UDP: &udpTrue, Options: map[string]any{"psk": "snell-v6-secret-psk-456", "version": 6, "mode": "unshaped"}},
		},
	}

	proxies := make([]map[string]any, 0, len(outbounds))
	for _, ob := range outbounds {
		cp, err := CompileOutboundClientProxy(ob)
		if err != nil {
			t.Fatalf("CompileOutboundClientProxy(%s): %v", ob.Name, err)
		}
		p, err := CompileMihomoProxy(cp)
		if err != nil {
			t.Fatalf("CompileMihomoProxy(%s): %v", ob.Name, err)
		}
		proxies = append(proxies, p)
	}

	cfg := map[string]any{
		"log-level": "warning",
		"listeners": listeners,
		"proxies":   proxies,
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
