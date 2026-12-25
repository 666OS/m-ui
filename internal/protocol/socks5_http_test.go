package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSocks5ValidationBuildAndShareLink(t *testing.T) {
	p, err := Get(TypeSocks5)
	if err != nil {
		t.Fatalf("Get(socks5): %v", err)
	}
	if p.Label() != "SOCKS5" {
		t.Fatalf("expected label SOCKS5, got %q", p.Label())
	}

	key, cred, err := p.GenerateCredential("alice", "{}")
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	users := []UserBinding{{UserID: 1, Username: "alice", InboundKey: key, CredentialJSON: cred}}
	certRef := sampleCert()

	udpFalse := false
	plainNode := Node{
		ID: 1, Name: "socks-plain", Protocol: TypeSocks5, Listen: "127.0.0.1", Port: 1080, Enabled: true,
		ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportRaw}, Socks5Config{UDP: &udpFalse}),
	}
	listener, err := p.BuildListener(plainNode, users)
	if err != nil {
		t.Fatalf("BuildListener plain: %v", err)
	}
	if listener["type"] != "socks" {
		t.Fatalf("expected mihomo type=socks, got %#v", listener["type"])
	}
	if listener["udp"] != false {
		t.Fatalf("expected udp=false, got %#v", listener["udp"])
	}
	if _, hasAllowInsecure := listener["allow-insecure"]; hasAllowInsecure {
		t.Fatalf("unexpected allow-insecure on socks listener: %#v", listener)
	}
	if lu, ok := listener["users"].([]map[string]any); !ok || len(lu) != 1 || lu[0]["username"] != "alice" {
		t.Fatalf("unexpected users slice: %#v", listener["users"])
	}

	emptyListener, err := p.BuildListener(plainNode, nil)
	if err != nil {
		t.Fatalf("BuildListener empty users: %v", err)
	}
	if lu, ok := emptyListener["users"].([]map[string]any); !ok || lu == nil || len(lu) != 0 {
		t.Fatalf("expected non-nil empty users slice, got %#v", emptyListener["users"])
	}

	link, err := p.ShareLink(plainNode, users[0], "2001:db8::1")
	if err != nil {
		t.Fatalf("ShareLink plain: %v", err)
	}
	if !strings.HasPrefix(link, "socks5://alice:") || !strings.Contains(link, "@[2001:db8::1]:1080#socks-plain") {
		t.Fatalf("unexpected plain socks5 share link: %q", link)
	}

	tlsNode := Node{
		ID: 2, Name: "socks-tls", Protocol: TypeSocks5, Listen: "0.0.0.0", Port: 1081, Enabled: true, Cert: certRef,
		ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, Socks5Config{}),
	}
	tlsListener, err := p.BuildListener(tlsNode, users)
	if err != nil {
		t.Fatalf("BuildListener tls: %v", err)
	}
	if tlsListener["certificate"] != certRef.CertPath || tlsListener["private-key"] != certRef.KeyPath {
		t.Fatalf("expected cert/key on tls socks listener, got %#v", tlsListener)
	}
	if tlsListener["udp"] != true {
		t.Fatalf("expected default udp=true, got %#v", tlsListener["udp"])
	}
	tlsLink, err := p.ShareLink(tlsNode, users[0], "example.com")
	if err != nil {
		t.Fatalf("ShareLink tls: %v", err)
	}
	if !strings.Contains(tlsLink, "tls=1") || !strings.Contains(tlsLink, "sni="+certRef.CommonName) {
		t.Fatalf("unexpected tls socks5 share link (expected sni even when equal to host): %q", tlsLink)
	}
	tlsOtherHost, err := p.ShareLink(tlsNode, users[0], "192.0.2.10")
	if err != nil {
		t.Fatalf("ShareLink tls other host: %v", err)
	}
	if !strings.Contains(tlsOtherHost, "tls=1") || !strings.Contains(tlsOtherHost, "sni="+certRef.CommonName) {
		t.Fatalf("unexpected tls socks5 share link (expected sni when different from host): %q", tlsOtherHost)
	}

	badCases := []struct {
		name  string
		node  Node
		users []UserBinding
	}{
		{
			name:  "tls without cert",
			node:  Node{Name: "s", Protocol: TypeSocks5, Listen: "0.0.0.0", Port: 1080, ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, Socks5Config{})},
			users: users,
		},
		{
			name:  "reality unsupported",
			node:  Node{Name: "s", Protocol: TypeSocks5, Listen: "0.0.0.0", Port: 1080, ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityReality}, TransportSpec{Type: TransportRaw}, Socks5Config{})},
			users: users,
		},
		{
			name:  "ws unsupported",
			node:  Node{Name: "s", Protocol: TypeSocks5, Listen: "0.0.0.0", Port: 1080, ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportWS, WSPath: "/"}, Socks5Config{})},
			users: users,
		},
		{
			name:  "port range unsupported",
			node:  Node{Name: "s", Protocol: TypeSocks5, Listen: "0.0.0.0", Port: 1080, PortSpec: "1080-1085", ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportRaw}, Socks5Config{})},
			users: users,
		},
		{
			name:  "duplicate username",
			node:  plainNode,
			users: []UserBinding{users[0], users[0]},
		},
		{
			name:  "empty password",
			node:  plainNode,
			users: []UserBinding{{UserID: 2, Username: "bob", InboundKey: "bob", CredentialJSON: `{"password":""}`}},
		},
	}
	for _, tc := range badCases {
		if err := p.ValidateNode(tc.node, tc.users); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestHTTPValidationBuildAndShareLink(t *testing.T) {
	p, err := Get(TypeHTTP)
	if err != nil {
		t.Fatalf("Get(http): %v", err)
	}
	if p.Label() != "HTTP" {
		t.Fatalf("expected label HTTP, got %q", p.Label())
	}

	key, cred, err := p.GenerateCredential("alice", "{}")
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	users := []UserBinding{{UserID: 1, Username: "alice", InboundKey: key, CredentialJSON: cred}}
	certRef := sampleCert()

	plainNode := Node{
		ID: 10, Name: "http-plain", Protocol: TypeHTTP, Listen: "127.0.0.1", Port: 8080, Enabled: true,
		ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportRaw}, HTTPConfig{}),
	}
	listener, err := p.BuildListener(plainNode, users)
	if err != nil {
		t.Fatalf("BuildListener plain: %v", err)
	}
	if listener["type"] != "http" {
		t.Fatalf("expected mihomo type=http, got %#v", listener["type"])
	}
	if _, hasUDP := listener["udp"]; hasUDP {
		t.Fatalf("unexpected udp field on http listener: %#v", listener)
	}
	if _, hasAllowInsecure := listener["allow-insecure"]; hasAllowInsecure {
		t.Fatalf("unexpected allow-insecure on http listener: %#v", listener)
	}

	emptyListener, err := p.BuildListener(plainNode, nil)
	if err != nil {
		t.Fatalf("BuildListener empty users: %v", err)
	}
	if lu, ok := emptyListener["users"].([]map[string]any); !ok || lu == nil || len(lu) != 0 {
		t.Fatalf("expected non-nil empty users slice, got %#v", emptyListener["users"])
	}

	plainLink, err := p.ShareLink(plainNode, users[0], "192.0.2.4")
	if err != nil {
		t.Fatalf("ShareLink plain: %v", err)
	}
	if !strings.HasPrefix(plainLink, "http://alice:") || !strings.Contains(plainLink, "@192.0.2.4:8080#http-plain") {
		t.Fatalf("unexpected plain http share link: %q", plainLink)
	}

	tlsNode := Node{
		ID: 11, Name: "http-tls", Protocol: TypeHTTP, Listen: "0.0.0.0", Port: 8443, Enabled: true, Cert: certRef,
		ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, HTTPConfig{}),
	}
	tlsListener, err := p.BuildListener(tlsNode, users)
	if err != nil {
		t.Fatalf("BuildListener tls: %v", err)
	}
	if tlsListener["certificate"] != certRef.CertPath || tlsListener["private-key"] != certRef.KeyPath {
		t.Fatalf("expected cert/key on tls http listener, got %#v", tlsListener)
	}
	tlsLink, err := p.ShareLink(tlsNode, users[0], "2001:db8::2")
	if err != nil {
		t.Fatalf("ShareLink tls: %v", err)
	}
	if !strings.HasPrefix(tlsLink, "https://alice:") || !strings.Contains(tlsLink, "@[2001:db8::2]:8443#http-tls") {
		t.Fatalf("unexpected tls http share link: %q", tlsLink)
	}

	if err := p.ValidateNode(Node{Name: "h", Protocol: TypeHTTP, Listen: "0.0.0.0", Port: 8080, ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, HTTPConfig{})}, users); err == nil {
		t.Fatal("expected error for HTTP TLS without cert")
	}
	if err := p.ValidateNode(Node{Name: "h", Protocol: TypeHTTP, Listen: "0.0.0.0", Port: 8080, ConfigJSON: mustSemanticJSON(t, SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportGRPC, GRPCServiceName: "g"}, HTTPConfig{})}, users); err == nil {
		t.Fatal("expected error for HTTP gRPC transport")
	}
}

func mustSemanticJSON(t *testing.T, sec SecuritySpec, tr TransportSpec, opts any) string {
	t.Helper()
	bOpts, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("marshal opts: %v", err)
	}
	b, err := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security:      sec,
		Transport:     tr,
		Options:       bOpts,
	})
	if err != nil {
		t.Fatalf("marshal semantic config: %v", err)
	}
	return string(b)
}
