package protocol

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/666OS/m-ui/internal/errs"
	"gopkg.in/yaml.v3"
)

func TestMieruProtocolRegistryAndValidation(t *testing.T) {
	p, err := Get(TypeMieru)
	if err != nil {
		t.Fatalf("Get(mieru): %v", err)
	}
	if p.Label() != "Mieru" {
		t.Fatalf("unexpected label: %q", p.Label())
	}
	caps := p.Capabilities()
	if caps.DefaultSecurity != SecurityNone || len(caps.SecurityModes) != 1 || caps.SecurityModes[0] != SecurityNone || caps.RequiresCertForTLS {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(p.Schema()) != 4 {
		t.Fatalf("expected 4 schema fields, got %d", len(p.Schema()))
	}
	defaults, err := p.Defaults()
	if err != nil {
		t.Fatalf("Defaults(): %v", err)
	}
	var env SemanticConfigV2
	if err := json.Unmarshal([]byte(defaults), &env); err != nil || env.SchemaVersion != SemanticSchemaVersion {
		t.Fatalf("expected schema_version=2 defaults, got %q err=%v", defaults, err)
	}
	var opts MieruOptions
	if err := json.Unmarshal(env.Options, &opts); err != nil || opts.Transport != MieruTransportTCP {
		t.Fatalf("unexpected defaults %q err=%v", defaults, err)
	}

	key, credJSON, err := p.GenerateCredential("alice", defaults)
	if err != nil || key != "alice" {
		t.Fatalf("GenerateCredential failed: key=%q err=%v", key, err)
	}
	var cred UserPassCredential
	if err := json.Unmarshal([]byte(credJSON), &cred); err != nil || cred.Password == "" {
		t.Fatalf("invalid generated credential: %q err=%v", credJSON, err)
	}

	users := []UserBinding{{Username: "alice", InboundKey: key, CredentialJSON: credJSON}}
	validNode := Node{
		Name:       "mieru-1",
		Protocol:   TypeMieru,
		Listen:     "0.0.0.0",
		Port:       10818,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"UDP","tcp_idle_timeout":1800}}`,
	}
	listener, err := p.BuildListener(validNode, users)
	if err != nil {
		t.Fatalf("BuildListener valid: %v", err)
	}
	userMap, ok := listener["users"].(map[string]string)
	if !ok || userMap["alice"] != cred.Password {
		t.Fatalf("expected users map[string]string with alice, got %T %#v", listener["users"], listener["users"])
	}
	if listener["type"] != "mieru" || listener["transport"] != "UDP" || listener["tcp-idle-timeout"] != 1800 {
		t.Fatalf("unexpected listener: %#v", listener)
	}
	if _, hasPattern := listener["traffic-pattern"]; hasPattern {
		t.Fatalf("expected empty traffic-pattern omitted: %#v", listener)
	}
	if _, hasHint := listener["user-hint-is-mandatory"]; hasHint {
		t.Fatalf("expected user-hint-is-mandatory omitted when false: %#v", listener)
	}

	hintNode := validNode
	hintNode.ConfigJSON = `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"TCP","user_hint_is_mandatory":true}}`
	hintListener, err := p.BuildListener(hintNode, users)
	if err != nil {
		t.Fatalf("BuildListener user_hint_is_mandatory: %v", err)
	}
	if hintListener["user-hint-is-mandatory"] != true {
		t.Fatalf("expected user-hint-is-mandatory=true, got %#v", hintListener)
	}

	link, err := p.ShareLink(validNode, users[0], "example.com")
	if err != nil {
		t.Fatalf("ShareLink failed: %v", err)
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "mierus" || u.Host != "example.com" {
		t.Fatalf("expected mierus:// ShareLink without :port, got %q err=%v", link, err)
	}
	q := u.Query()
	if q.Get("port") != "10818" || q.Get("protocol") != "UDP" || q.Get("profile") != "default" || q.Get("multiplexing") != MieruMultiplexingLow || q.Get("handshake-mode") != MieruHandshakeStandard {
		t.Fatalf("unexpected mierus:// query: %v", q)
	}
	if q.Has("transport") || q.Has("portRange") {
		t.Fatalf("legacy params must not appear in mierus:// URI: %v", q)
	}

	badTransport := validNode
	badTransport.ConfigJSON = `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"QUIC"}}`
	if err := p.ValidateNode(badTransport, users); err == nil {
		t.Fatal("expected error for invalid mieru transport")
	}

	badPattern := validNode
	badPattern.ConfigJSON = `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"TCP","traffic_pattern":"not-base64!!!"}}`
	if err := p.ValidateNode(badPattern, users); err == nil {
		t.Fatal("expected error for invalid mieru traffic_pattern")
	}

	lowTimeout := validNode
	lowTimeout.ConfigJSON = `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"TCP","tcp_idle_timeout":30}}`
	if err := p.ValidateNode(lowTimeout, users); err == nil {
		t.Fatal("expected error for tcp_idle_timeout < 60")
	}

	dupUsers := []UserBinding{
		{Username: "alice", CredentialJSON: credJSON},
		{Username: "alice", CredentialJSON: credJSON},
	}
	if err := p.ValidateNode(validNode, dupUsers); err == nil {
		t.Fatal("expected error for duplicate mieru usernames")
	}
}

func TestMieruOutboundValidationAndCompile(t *testing.T) {
	schema, ok := GetOutboundSchema(OutboundMieru)
	if !ok {
		t.Fatal("missing mieru outbound schema")
	}
	if !schema.HasServer || !schema.SupportsAuth || !schema.RequiresAuth || len(schema.Fields) != 4 {
		t.Fatalf("unexpected mieru outbound schema: %+v", schema)
	}

	udpTrue := true
	ob := OutboundSpec{
		Name:    "mieru-out-1",
		Type:    OutboundMieru,
		Server:  "edge.example.com",
		Port:    2999,
		Enabled: true,
		Config: OutboundConfig{
			Username: "alice",
			Password: "secret-password",
			UDP:      &udpTrue,
			Options: map[string]any{
				"transport": "udp",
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
	if m["type"] != "mieru" || m["transport"] != "UDP" || m["username"] != "alice" || m["password"] != "secret-password" || m["multiplexing"] != MieruMultiplexingLow || m["handshake-mode"] != MieruHandshakeStandard {
		t.Fatalf("unexpected compiled mieru proxy: %#v", m)
	}
	if _, hasUDP := m["udp"]; hasUDP {
		t.Fatalf("expected generic udp flag omitted for mieru: %#v", m)
	}

	rangeProxy, err := CompileMihomoProxy(ClientProxyIR{
		Name:     "mieru-range",
		Protocol: OutboundMieru,
		Server:   "edge.example.com",
		Port:     2090,
		PortSpec: "2090-2099",
		Username: "alice",
		Password: "secret-password",
		Options: map[string]any{
			"transport":      "UDP",
			"multiplexing":   MieruMultiplexingHigh,
			"handshake_mode": MieruHandshakeNoWait,
		},
	})
	if err != nil {
		t.Fatalf("CompileMihomoProxy(range): %v", err)
	}
	if rangeProxy["port-range"] != "2090-2099" || rangeProxy["multiplexing"] != MieruMultiplexingHigh || rangeProxy["handshake-mode"] != MieruHandshakeNoWait {
		t.Fatalf("unexpected range proxy: %#v", rangeProxy)
	}
	if _, hasPort := rangeProxy["port"]; hasPort {
		t.Fatalf("port must be omitted when port-range is set: %#v", rangeProxy)
	}

	missingUser := ob
	missingUser.Config.Username = ""
	if _, err := NormalizeAndValidateOutbound(missingUser); err == nil {
		t.Fatal("expected error for missing mieru username")
	}

	missingPass := ob
	missingPass.Config.Password = ""
	if _, err := NormalizeAndValidateOutbound(missingPass); err == nil {
		t.Fatal("expected error for missing mieru password")
	}

	badTr := ob
	badTr.Config.Options = map[string]any{"transport": "SCTP"}
	if _, err := NormalizeAndValidateOutbound(badTr); err == nil {
		t.Fatal("expected error for invalid mieru outbound transport")
	}

	badPat := ob
	badPat.Config.Options = map[string]any{"transport": "TCP", "traffic_pattern": "bad!!!"}
	if _, err := NormalizeAndValidateOutbound(badPat); err == nil {
		t.Fatal("expected error for invalid mieru outbound traffic_pattern")
	}

	var appErr *errs.AppError
	badMux := ob
	badMux.Config.Options = map[string]any{"transport": "TCP", "multiplexing": "INVALID"}
	if _, err := NormalizeAndValidateOutbound(badMux); !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError for invalid multiplexing, got %v", err)
	}

	badHS := ob
	badHS.Config.Options = map[string]any{"transport": "TCP", "handshake_mode": "INVALID"}
	if _, err := NormalizeAndValidateOutbound(badHS); !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError for invalid handshake_mode, got %v", err)
	}

	ir := ResolvedInboundIR{
		Base:      BaseSpec{Name: "mieru-sym", Protocol: TypeMieru, Listen: "127.0.0.1", Port: 22010, Enabled: true},
		Security:  SecuritySpec{Mode: SecurityNone},
		Transport: TransportSpec{Type: TransportRaw},
		Options:   json.RawMessage(`{"transport":"TCP"}`),
	}
	symCP, err := CompileClientProxy(ir, UserBinding{Username: "alice", CredentialJSON: `{"password":"pw1"}`}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CompileClientProxy: %v", err)
	}
	symProxy, err := CompileMihomoProxy(symCP)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(sym): %v", err)
	}
	if symProxy["type"] != "mieru" || symProxy["transport"] != "TCP" || symProxy["username"] != "alice" || symProxy["password"] != "pw1" || symProxy["multiplexing"] != MieruMultiplexingLow || symProxy["handshake-mode"] != MieruHandshakeStandard {
		t.Fatalf("unexpected symmetric proxy: %#v", symProxy)
	}
}

func TestMieruMihomoConfigValidation(t *testing.T) {
	mihomoBin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary is required for Mieru config validation: %v", err)
	}

	tmpDir := t.TempDir()
	user := UserBinding{Username: "alice", CredentialJSON: `{"password":"mieru-secret-password"}`}

	inbounds := []ResolvedInboundIR{
		{
			Base:      BaseSpec{Name: "mieru-in-tcp", Protocol: TypeMieru, Listen: "127.0.0.1", Port: 22001, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"transport":"TCP","tcp_idle_timeout":1800,"user_hint_is_mandatory":true}`),
		},
		{
			Base:      BaseSpec{Name: "mieru-in-udp", Protocol: TypeMieru, Listen: "127.0.0.1", Port: 22002, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"transport":"UDP"}`),
		},
	}

	listeners := make([]map[string]any, 0, len(inbounds))
	for _, ir := range inbounds {
		l, err := CompileListener(ir, []UserBinding{user})
		if err != nil {
			t.Fatalf("CompileListener(%s): %v", ir.Base.Name, err)
		}
		listeners = append(listeners, l)
	}

	outbounds := []OutboundSpec{
		{
			Name: "mieru-out-tcp", Type: OutboundMieru, Server: "127.0.0.1", Port: 22001, Enabled: true,
			Config: OutboundConfig{Username: "alice", Password: "mieru-secret-password", Options: map[string]any{"transport": "TCP", "multiplexing": MieruMultiplexingHigh, "handshake_mode": MieruHandshakeNoWait}},
		},
		{
			Name: "mieru-out-udp", Type: OutboundMieru, Server: "127.0.0.1", Port: 22002, Enabled: true,
			Config: OutboundConfig{Username: "alice", Password: "mieru-secret-password", Options: map[string]any{"transport": "UDP"}},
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
