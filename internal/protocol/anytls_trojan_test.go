package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func makeSemanticJSON(t *testing.T, sec SecuritySpec, tr TransportSpec, opts any) string {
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
		t.Fatalf("marshal env: %v", err)
	}
	return string(b)
}

func TestAnyTLSPositiveAndNegative(t *testing.T) {
	p := AnyTLS{}
	certRef := &CertRef{ID: 1, CertPath: "/tmp/a.crt", KeyPath: "/tmp/a.key", CommonName: "any.example.com"}

	key, cred1, err := p.GenerateCredential("alice", "{}")
	if err != nil || key != "alice" {
		t.Fatalf("GenerateCredential alice: key=%q err=%v", key, err)
	}
	_, cred2, err := p.GenerateCredential("bob", "{}")
	if err != nil {
		t.Fatalf("GenerateCredential bob: %v", err)
	}

	validNode := Node{
		ID: 1, Name: "anytls-1", Protocol: TypeAnyTLS, Listen: "0.0.0.0", Port: 443, Enabled: true, Cert: certRef,
		ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, AnyTLSConfig{PaddingScheme: "stop=8"}),
	}
	users := []UserBinding{
		{UserID: 1, Username: "alice", InboundKey: "alice", CredentialJSON: cred1},
		{UserID: 2, Username: "bob", InboundKey: "bob", CredentialJSON: cred2},
	}

	listener, err := p.BuildListener(validNode, users)
	if err != nil {
		t.Fatalf("BuildListener valid anytls: %v", err)
	}
	if listener["type"] != "anytls" || listener["padding-scheme"] != "stop=8" {
		t.Fatalf("unexpected listener: %#v", listener)
	}
	lUsers, ok := listener["users"].(map[string]string)
	if !ok || len(lUsers) != 2 {
		t.Fatalf("expected users map of len 2, got %#v", listener["users"])
	}

	link, err := p.ShareLink(validNode, users[0], "2001:db8::1")
	if err != nil {
		t.Fatalf("ShareLink ipv6: %v", err)
	}
	if !strings.HasPrefix(link, "anytls://") || !strings.Contains(link, "@[2001:db8::1]:443") || !strings.Contains(link, "sni=any.example.com") {
		t.Fatalf("unexpected anytls ipv6 share link: %s", link)
	}

	cases := []struct {
		name  string
		node  Node
		users []UserBinding
	}{
		{
			name: "missing cert",
			node: Node{Name: "a", Protocol: TypeAnyTLS, Listen: "0.0.0.0", Port: 443, ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, AnyTLSConfig{})},
		},
		{
			name: "reality rejected",
			node: Node{Name: "a", Protocol: TypeAnyTLS, Listen: "0.0.0.0", Port: 443, Cert: certRef, ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityReality}, TransportSpec{Type: TransportRaw}, AnyTLSConfig{})},
		},
		{
			name: "ws transport rejected",
			node: Node{Name: "a", Protocol: TypeAnyTLS, Listen: "0.0.0.0", Port: 443, Cert: certRef, ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportWS, WSPath: "/"}, AnyTLSConfig{})},
		},
		{
			name: "duplicate password rejected",
			node: validNode,
			users: []UserBinding{
				{UserID: 1, Username: "alice", InboundKey: "alice", CredentialJSON: cred1},
				{UserID: 2, Username: "bob", InboundKey: "bob", CredentialJSON: cred1},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.ValidateNode(tc.node, tc.users); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestTrojanPositiveAndNegative(t *testing.T) {
	p := Trojan{}
	certRef := &CertRef{ID: 2, CertPath: "/tmp/t.crt", KeyPath: "/tmp/t.key", CommonName: "tr.example.com"}
	priv, pub, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}

	key, cred1, err := p.GenerateCredential("alice", "{}")
	if err != nil || key != "alice" {
		t.Fatalf("GenerateCredential: key=%q err=%v", key, err)
	}
	users := []UserBinding{{UserID: 1, Username: "alice", InboundKey: "alice", CredentialJSON: cred1}}

	realityNode := Node{
		ID: 10, Name: "trojan-r", Protocol: TypeTrojan, Listen: "0.0.0.0", Port: 443, Enabled: true,
		ConfigJSON: makeSemanticJSON(t,
			SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"abcd"}}},
			TransportSpec{Type: TransportRaw},
			TrojanConfig{},
		),
	}
	listener, err := p.BuildListener(realityNode, users)
	if err != nil {
		t.Fatalf("BuildListener reality: %v", err)
	}
	lUsers, ok := listener["users"].([]map[string]any)
	if !ok || len(lUsers) != 1 || lUsers[0]["username"] != "alice" {
		t.Fatalf("expected users slice of len 1, got %#v", listener["users"])
	}
	rLink, err := p.ShareLink(realityNode, users[0], "2001:db8::2")
	if err != nil {
		t.Fatalf("ShareLink reality ipv6: %v", err)
	}
	if !strings.HasPrefix(rLink, "trojan://") || !strings.Contains(rLink, "@[2001:db8::2]:443") || !strings.Contains(rLink, "pbk="+pub) || !strings.Contains(rLink, "security=reality") {
		t.Fatalf("unexpected trojan reality link: %s", rLink)
	}

	noneWS := Node{
		ID: 11, Name: "trojan-ws", Protocol: TypeTrojan, Listen: "0.0.0.0", Port: 8080, Enabled: true,
		ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportWS, WSPath: "/t"}, TrojanConfig{}),
	}
	wsListener, err := p.BuildListener(noneWS, users)
	if err != nil {
		t.Fatalf("BuildListener none+ws: %v", err)
	}
	if wsListener["allow-insecure"] != true || wsListener["ws-path"] != "/t" {
		t.Fatalf("unexpected trojan none+ws listener: %#v", wsListener)
	}

	cases := []struct {
		name  string
		node  Node
		users []UserBinding
	}{
		{
			name: "tls missing cert",
			node: Node{Name: "t", Protocol: TypeTrojan, Listen: "0.0.0.0", Port: 443, ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, TrojanConfig{})},
		},
		{
			name: "reality with cert rejected",
			node: Node{
				Name: "t", Protocol: TypeTrojan, Listen: "0.0.0.0", Port: 443, Cert: certRef,
				ConfigJSON: makeSemanticJSON(t,
					SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"abcd"}}},
					TransportSpec{Type: TransportRaw},
					TrojanConfig{},
				),
			},
		},
		{
			name: "quic transport rejected",
			node: Node{Name: "t", Protocol: TypeTrojan, Listen: "0.0.0.0", Port: 443, Cert: certRef, ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportQUIC}, TrojanConfig{})},
		},
		{
			name: "duplicate password rejected",
			node: noneWS,
			users: []UserBinding{
				{UserID: 1, Username: "alice", InboundKey: "alice", CredentialJSON: cred1},
				{UserID: 2, Username: "bob", InboundKey: "bob", CredentialJSON: cred1},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := p.ValidateNode(tc.node, tc.users); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
