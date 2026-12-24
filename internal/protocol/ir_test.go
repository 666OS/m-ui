package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIRPortSpecValidation(t *testing.T) {
	valid := []string{"", "443", "443,8443", "114-514/810-1919,65530", "1-65535"}
	for _, spec := range valid {
		if err := ValidatePortSpec(spec); err != nil {
			t.Fatalf("expected port_spec %q valid, got %v", spec, err)
		}
	}
	invalid := []string{"0", "65536", "+443", "+100-200", "100-+200", "500-400", "443,,8443", "1-2-3", "abc", "443/"}
	for _, spec := range invalid {
		if err := ValidatePortSpec(spec); err == nil {
			t.Fatalf("expected port_spec %q invalid", spec)
		}
	}
}

func TestIRCapabilitiesRejectIllegalCombinations(t *testing.T) {
	vp, _ := Get(TypeVLESS)
	hp, _ := Get(TypeHysteria2)
	sp, _ := Get(TypeSS2022)
	priv, pub, _ := GenerateRealityKeypair()

	tests := []struct {
		name string
		caps Capabilities
		ir   ResolvedInboundIR
	}{
		{
			name: "ss2022 rejects tls",
			caps: sp.Capabilities(),
			ir: ResolvedInboundIR{
				Base:      BaseSpec{Name: "s", Protocol: TypeSS2022, Listen: "0.0.0.0", Port: 10001},
				Security:  SecuritySpec{Mode: SecurityTLS, Cert: sampleCert()},
				Transport: TransportSpec{Type: TransportRaw},
			},
		},
		{
			name: "hysteria2 rejects none",
			caps: hp.Capabilities(),
			ir: ResolvedInboundIR{
				Base:      BaseSpec{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 443},
				Security:  SecuritySpec{Mode: SecurityNone},
				Transport: TransportSpec{Type: TransportQUIC},
			},
		},
		{
			name: "vless none rejects reality config",
			caps: vp.Capabilities(),
			ir: ResolvedInboundIR{
				Base:      BaseSpec{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443},
				Security:  SecuritySpec{Mode: SecurityNone, Reality: &RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}},
				Transport: TransportSpec{Type: TransportRaw},
			},
		},
		{
			name: "vless tls rejects missing cert",
			caps: vp.Capabilities(),
			ir: ResolvedInboundIR{
				Base:      BaseSpec{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443},
				Security:  SecuritySpec{Mode: SecurityTLS},
				Transport: TransportSpec{Type: TransportRaw},
			},
		},
		{
			name: "vless rejects port_spec when unsupported",
			caps: vp.Capabilities(),
			ir: ResolvedInboundIR{
				Base:      BaseSpec{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, PortSpec: "443,8443"},
				Security:  SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}},
				Transport: TransportSpec{Type: TransportRaw},
			},
		},
		{
			name: "hysteria2 rejects invalid port_spec",
			caps: hp.Capabilities(),
			ir: ResolvedInboundIR{
				Base:      BaseSpec{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 443, PortSpec: "+443,20000-19999"},
				Security:  SecuritySpec{Mode: SecurityTLS, Cert: sampleCert()},
				Transport: TransportSpec{Type: TransportQUIC},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCapabilities(tc.caps, tc.ir); err == nil {
				t.Fatalf("expected capabilities rejection for %s", tc.name)
			}
		})
	}

	wsVisionJSON, _ := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security:      SecuritySpec{Mode: SecurityTLS},
		Transport:     TransportSpec{Type: TransportWS, WSPath: "/ws"},
		Options:       json.RawMessage(`{"flow":"xtls-rprx-vision"}`),
	})
	if err := vp.ValidateNode(Node{
		Name: "v-ws-vision", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443,
		Cert: sampleCert(), ConfigJSON: string(wsVisionJSON),
	}, nil); err == nil {
		t.Fatal("expected VLESS ws + xtls-rprx-vision to fail validation")
	}

	for _, badDest := range []string{"", "www.microsoft.com", "www.microsoft.com:", ":443", "www.microsoft.com:abc", "2001:db8::1"} {
		badIR := ResolvedInboundIR{
			Base:      BaseSpec{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443},
			Security:  SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: badDest, PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}},
			Transport: TransportSpec{Type: TransportRaw},
		}
		if err := ValidateCapabilities(vp.Capabilities(), badIR); err == nil {
			t.Fatalf("expected bad reality dest %q to be rejected", badDest)
		}
	}
}

func TestVLESSFlowFollowsNodeOnTransportAndSecurityChange(t *testing.T) {
	vp, _ := Get(TypeVLESS)
	priv, pub, _ := GenerateRealityKeypair()
	realityRawCfg, _ := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security: SecuritySpec{
			Mode: SecurityReality,
			Reality: &RealitySpec{
				Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub,
				ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"},
			},
		},
		Transport: TransportSpec{Type: TransportRaw},
		Options:   json.RawMessage(`{"flow":"xtls-rprx-vision"}`),
	})

	key, credWithFlow, err := vp.GenerateCredential("alice", string(realityRawCfg))
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	userWithStaleFlow := UserBinding{UserID: 1, Username: "alice", InboundKey: key, CredentialJSON: credWithFlow}

	wsTLSConfig, _ := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security:      SecuritySpec{Mode: SecurityTLS},
		Transport:     TransportSpec{Type: TransportWS, WSPath: "/ws"},
		Options:       json.RawMessage(`{"flow":""}`),
	})
	wsNode := Node{ID: 1, Name: "v-ws", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Enabled: true, Cert: sampleCert(), ConfigJSON: string(wsTLSConfig)}
	listener, err := vp.BuildListener(wsNode, []UserBinding{userWithStaleFlow})
	if err != nil {
		t.Fatalf("BuildListener WS: %v", err)
	}
	users := listener["users"].([]map[string]any)
	if _, hasFlow := users[0]["flow"]; hasFlow {
		t.Fatalf("expected WS listener user to omit flow despite stale cred, got %#v", users[0])
	}
	link, err := vp.ShareLink(wsNode, userWithStaleFlow, "example.com")
	if err != nil || strings.Contains(link, "flow=") {
		t.Fatalf("expected WS share link to omit flow, got %q err=%v", link, err)
	}

	_, credEmptyFlow, err := vp.GenerateCredential("bob", string(wsTLSConfig))
	if err != nil {
		t.Fatalf("GenerateCredential ws: %v", err)
	}
	userEmptyFlow := UserBinding{UserID: 2, Username: "bob", InboundKey: "bob", CredentialJSON: credEmptyFlow}
	rawNode := Node{ID: 1, Name: "v-raw", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Enabled: true, ConfigJSON: string(realityRawCfg)}
	listener2, err := vp.BuildListener(rawNode, []UserBinding{userEmptyFlow})
	if err != nil {
		t.Fatalf("BuildListener Raw: %v", err)
	}
	users2 := listener2["users"].([]map[string]any)
	if users2[0]["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected Raw+Reality listener user to emit xtls-rprx-vision, got %#v", users2[0])
	}
	link2, err := vp.ShareLink(rawNode, userEmptyFlow, "example.com")
	if err != nil || !strings.Contains(link2, "flow=xtls-rprx-vision") {
		t.Fatalf("expected Raw+Reality share link to emit flow=xtls-rprx-vision, got %q err=%v", link2, err)
	}
}

func TestIRV2DecodeRejectsLegacyAndMirrorCompiles(t *testing.T) {
	priv, pub, _ := GenerateRealityKeypair()
	legacyJSON, _ := json.Marshal(VLESSConfig{
		Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub,
		ShortIDs: []string{"0123abcd"}, ServerNames: []string{"www.microsoft.com"}, Flow: "xtls-rprx-vision",
	})
	legacyNode := Node{ID: 1, Name: "vless-legacy", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Enabled: true, ConfigJSON: string(legacyJSON)}
	if _, err := DecodeNodeSpec(legacyNode); err == nil {
		t.Fatal("expected DecodeNodeSpec to reject legacy flat config_json")
	}

	opts, _ := json.Marshal(VLESSOptions{Flow: "xtls-rprx-vision"})
	v2JSON, _ := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security: SecuritySpec{
			Mode: SecurityReality,
			Reality: &RealitySpec{
				Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub,
				ShortIDs: []string{"0123abcd"}, ServerNames: []string{"www.microsoft.com"},
			},
		},
		Transport: TransportSpec{Type: TransportRaw},
		Options:   opts,
	})
	v2IR, err := DecodeNodeSpec(Node{
		ID: 1, Name: "vless-v2", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Enabled: true,
		ConfigJSON: string(v2JSON),
	})
	if err != nil {
		t.Fatalf("DecodeNodeSpec v2 failed: %v", err)
	}
	if v2IR.Security.Mode != SecurityReality || v2IR.Transport.Type != TransportRaw {
		t.Fatalf("unexpected v2 decoded IR: %+v", v2IR)
	}

	vp, _ := Get(TypeVLESS)
	key, cred, _ := vp.GenerateCredential("alice", string(v2JSON))
	user := UserBinding{UserID: 1, Username: "alice", InboundKey: key, CredentialJSON: cred}

	listener, err := CompileListener(v2IR, []UserBinding{user})
	if err != nil {
		t.Fatalf("CompileListener failed: %v", err)
	}
	for _, forbidden := range []string{"rule", "proxy", "routing-mark"} {
		if _, ok := listener[forbidden]; ok {
			t.Fatalf("listener must not carry routing key %q: %#v", forbidden, listener)
		}
	}

	cp, err := CompileClientProxy(v2IR, user, "vps.example.com")
	if err != nil {
		t.Fatalf("CompileClientProxy failed: %v", err)
	}
	link, err := EncodeShareLink(cp)
	if err != nil || !strings.Contains(link, "pbk="+pub) {
		t.Fatalf("EncodeShareLink mismatch: %q err=%v", link, err)
	}
}
