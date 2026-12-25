package protocol

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func sampleCert() *CertRef {
	return &CertRef{
		ID:                1,
		Source:            "self_signed",
		CertPath:          "/var/lib/m-ui/certs/cert-1.crt",
		KeyPath:           "/var/lib/m-ui/certs/cert-1.key",
		FingerprintSHA256: "AA:BB:CC:DD",
		CommonName:        "example.com",
	}
}

func testVLESSRealityConfig(t *testing.T) string {
	t.Helper()
	vp, _ := Get(TypeVLESS)
	raw, err := vp.Defaults()
	if err != nil {
		t.Fatalf("VLESS defaults: %v", err)
	}
	var env SemanticConfigV2
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("decode VLESS defaults: %v", err)
	}
	env.Security.Reality.Dest = "example.com:443"
	env.Security.Reality.ServerNames = []string{"example.com"}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("encode VLESS config: %v", err)
	}
	return string(out)
}

func TestAllFourProtocolsPositiveAndShareLinks(t *testing.T) {
	vp, _ := Get(TypeVLESS)
	emptyVCfg, err := vp.Defaults()
	if err != nil {
		t.Fatalf("VLESS defaults: %v", err)
	}
	if err := vp.ValidateNode(Node{Name: "vless-empty", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Enabled: true, ConfigJSON: emptyVCfg}, nil); err == nil {
		t.Fatal("expected VLESS Defaults() without dest/server_names to fail validation")
	}
	vCfg := testVLESSRealityConfig(t)
	vKey, vCred, err := vp.GenerateCredential("alice", vCfg)
	if err != nil || vKey != "alice" {
		t.Fatalf("VLESS GenerateCredential: key=%q err=%v", vKey, err)
	}
	vNode := Node{Name: "vless-1", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Enabled: true, ConfigJSON: vCfg}
	vUser := UserBinding{UserID: 1, Username: "alice", InboundKey: vKey, CredentialJSON: vCred}
	vListener, err := vp.BuildListener(vNode, []UserBinding{vUser})
	if err != nil {
		t.Fatalf("VLESS BuildListener: %v", err)
	}
	if vListener["type"] != "vless" || vListener["reality-config"] == nil {
		t.Fatalf("unexpected VLESS listener: %#v", vListener)
	}
	vLink, err := vp.ShareLink(vNode, vUser, "192.0.2.4")
	if err != nil || !strings.HasPrefix(vLink, "vless://") || !strings.Contains(vLink, "security=reality") {
		t.Fatalf("unexpected VLESS share link: %q err=%v", vLink, err)
	}

	hp, _ := Get(TypeHysteria2)
	hCfg, _ := hp.Defaults()
	hKey, hCred, _ := hp.GenerateCredential("alice", hCfg)
	hNode := Node{Name: "hy2-1", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 8443, Enabled: true, Cert: sampleCert(), ConfigJSON: hCfg}
	hUser := UserBinding{UserID: 1, Username: "alice", InboundKey: hKey, CredentialJSON: hCred}
	hListener, err := hp.BuildListener(hNode, []UserBinding{hUser})
	if err != nil {
		t.Fatalf("Hysteria2 BuildListener: %v", err)
	}
	if hListener["type"] != "hysteria2" || hListener["certificate"] == "" {
		t.Fatalf("unexpected Hysteria2 listener: %#v", hListener)
	}
	hLink, err := hp.ShareLink(hNode, hUser, "192.0.2.4")
	if err != nil || !strings.HasPrefix(hLink, "hysteria2://") || !strings.Contains(hLink, "pinSHA256=AA:BB:CC:DD") || !strings.Contains(hLink, "insecure=1") || strings.Contains(hLink, "%3A") {
		t.Fatalf("unexpected Hysteria2 share link (expected pinSHA256 and insecure=1 with unescaped colons): %q err=%v", hLink, err)
	}

	tp, _ := Get(TypeTUIC)
	tCfg, _ := tp.Defaults()
	tKey, tCred, _ := tp.GenerateCredential("alice", tCfg)
	if !IsValidUUID(tKey) {
		t.Fatalf("TUIC inbound_key must be UUID, got %q", tKey)
	}
	tNode := Node{Name: "tuic-1", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 10004, Enabled: true, Cert: sampleCert(), ConfigJSON: tCfg}
	tUser := UserBinding{UserID: 1, Username: "alice", InboundKey: tKey, CredentialJSON: tCred}
	tListener, err := tp.BuildListener(tNode, []UserBinding{tUser})
	if err != nil {
		t.Fatalf("TUIC BuildListener: %v", err)
	}
	if _, hasToken := tListener["token"]; hasToken {
		t.Fatal("TUIC v5 listener must not emit token field")
	}
	tUsers := tListener["users"].(map[string]string)
	if _, ok := tUsers[tKey]; !ok {
		t.Fatalf("TUIC listener.users must be keyed by UUID %q, got %#v", tKey, tUsers)
	}
	tLink, err := tp.ShareLink(tNode, tUser, "192.0.2.4")
	if err != nil || !strings.HasPrefix(tLink, "tuic://") {
		t.Fatalf("unexpected TUIC share link: %q err=%v", tLink, err)
	}

	sp, _ := Get(TypeSS2022)
	sCfg, _ := sp.Defaults()
	sKey, sCred, _ := sp.GenerateCredential("alice", sCfg)
	sNode := Node{Name: "ss-1", Protocol: TypeSS2022, Listen: "0.0.0.0", Port: 10001, Enabled: true, ConfigJSON: sCfg}
	sUser := UserBinding{UserID: 1, Username: "alice", InboundKey: sKey, CredentialJSON: sCred}
	sListener, err := sp.BuildListener(sNode, []UserBinding{sUser})
	if err != nil {
		t.Fatalf("SS2022 BuildListener: %v", err)
	}
	if sListener["type"] != "shadowsocks" || sListener["cipher"] != SS2022AES256 {
		t.Fatalf("unexpected SS2022 listener: %#v", sListener)
	}
	sLink, err := sp.ShareLink(sNode, sUser, "192.0.2.4")
	if err != nil || !strings.HasPrefix(sLink, "ss://") {
		t.Fatalf("unexpected SS2022 share link: %q err=%v", sLink, err)
	}
	encoded := strings.TrimPrefix(strings.Split(sLink, "@")[0], "ss://")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode SS2022 share link: %v", err)
	}
	var env SemanticConfigV2
	var sc SS2022Config
	var su SS2022Credential
	_ = json.Unmarshal([]byte(sCfg), &env)
	_ = json.Unmarshal(env.Options, &sc)
	_ = json.Unmarshal([]byte(sCred), &su)
	expected := sc.Cipher + ":" + sc.ServerPSK + ":" + su.UserPSK
	if string(decoded) != expected {
		t.Fatalf("expected SS2022 payload %q, got %q", expected, string(decoded))
	}
}

func TestHardConstraintNegativeCases(t *testing.T) {
	vp, _ := Get(TypeVLESS)
	validVCfg := testVLESSRealityConfig(t)
	hp, _ := Get(TypeHysteria2)
	tp, _ := Get(TypeTUIC)
	sp, _ := Get(TypeSS2022)

	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "vless reality with cert",
			run: func() error {
				return vp.ValidateNode(Node{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, Cert: sampleCert(), ConfigJSON: validVCfg}, nil)
			},
		},
		{
			name: "hysteria2 missing cert",
			run: func() error {
				return hp.ValidateNode(Node{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 8443, ConfigJSON: `{}`}, nil)
			},
		},
		{
			name: "hysteria2 salamander and masquerade conflict",
			run: func() error {
				cfg := `{"obfs":"salamander","obfs_password":"abc","masquerade":"https://example.com"}`
				return hp.ValidateNode(Node{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 8443, Cert: sampleCert(), ConfigJSON: cfg}, nil)
			},
		},
		{
			name: "hysteria2 duplicate user password",
			run: func() error {
				users := []UserBinding{
					{UserID: 1, Username: "alice", CredentialJSON: `{"password":"same"}`},
					{UserID: 2, Username: "bob", CredentialJSON: `{"password":"same"}`},
				}
				return hp.ValidateNode(Node{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 8443, Cert: sampleCert(), ConfigJSON: `{}`}, users)
			},
		},
		{
			name: "tuic missing cert",
			run: func() error {
				return tp.ValidateNode(Node{Name: "t", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 10004, ConfigJSON: `{}`}, nil)
			},
		},
		{
			name: "tuic non-uuid key",
			run: func() error {
				users := []UserBinding{{UserID: 1, Username: "alice", InboundKey: "alice", CredentialJSON: `{"uuid":"not-a-uuid","password":"pw"}`}}
				return tp.ValidateNode(Node{Name: "t", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 10004, Cert: sampleCert(), ConfigJSON: `{}`}, users)
			},
		},
		{
			name: "ss2022 chacha20 rejected for multi-user",
			run: func() error {
				key32, _ := RandomBase64Key(32)
				cfg, _ := json.Marshal(SS2022Config{Cipher: "2022-blake3-chacha20-poly1305", ServerPSK: key32, UDP: true})
				return sp.ValidateNode(Node{Name: "s", Protocol: TypeSS2022, Listen: "0.0.0.0", Port: 10001, ConfigJSON: string(cfg)}, nil)
			},
		},
		{
			name: "ss2022 wrong PSK length for aes-128",
			run: func() error {
				key32, _ := RandomBase64Key(32)
				cfg, _ := json.Marshal(SS2022Config{Cipher: SS2022AES128, ServerPSK: key32, UDP: true})
				return sp.ValidateNode(Node{Name: "s", Protocol: TypeSS2022, Listen: "0.0.0.0", Port: 10001, ConfigJSON: string(cfg)}, nil)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err == nil {
				t.Fatalf("expected validation error for case %q", tc.name)
			}
		})
	}
}

func TestProtocolConsistencyAndBounds(t *testing.T) {
	vp, _ := Get(TypeVLESS)
	priv, pub, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	_, wrongPub, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair 2: %v", err)
	}

	mismatchCfg := makeSemanticJSON(t,
		SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: priv, PublicKey: wrongPub, ShortIDs: []string{"0123abcd"}}},
		TransportSpec{Type: TransportRaw},
		VLESSOptions{Flow: "xtls-rprx-vision"},
	)
	if err := vp.ValidateNode(Node{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, ConfigJSON: mismatchCfg}, nil); err == nil {
		t.Fatal("expected mismatched reality public_key to fail validation")
	}

	emptyPubCfg := makeSemanticJSON(t,
		SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: priv, PublicKey: "", ShortIDs: []string{"0123abcd"}}},
		TransportSpec{Type: TransportRaw},
		VLESSOptions{Flow: ""},
	)
	vNode := Node{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, ConfigJSON: emptyPubCfg}
	if err := vp.ValidateNode(vNode, nil); err != nil {
		t.Fatalf("expected empty public_key with valid private_key to pass: %v", err)
	}
	vKey, vCred, _ := vp.GenerateCredential("alice", emptyPubCfg)
	vLink, err := vp.ShareLink(vNode, UserBinding{Username: "alice", InboundKey: vKey, CredentialJSON: vCred}, "vps.example.com")
	if err != nil || !strings.Contains(vLink, "pbk="+pub) {
		t.Fatalf("expected derived pbk=%s in share link, got %q err=%v", pub, vLink, err)
	}

	hp, _ := Get(TypeHysteria2)
	tp, _ := Get(TypeTUIC)
	invalidCases := []struct {
		name string
		run  func() error
	}{
		{
			name: "vless unsupported flow",
			run: func() error {
				c := makeSemanticJSON(t,
					SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: priv, PublicKey: pub, ShortIDs: []string{"0123abcd"}}},
					TransportSpec{Type: TransportRaw},
					VLESSOptions{Flow: "invalid-flow"},
				)
				return vp.ValidateNode(Node{Name: "v", Protocol: TypeVLESS, Listen: "0.0.0.0", Port: 443, ConfigJSON: c}, nil)
			},
		},
		{
			name: "hysteria2 negative up",
			run: func() error {
				c := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, Hysteria2Config{Up: -1, Down: 100})
				return hp.ValidateNode(Node{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 443, Cert: sampleCert(), ConfigJSON: c}, nil)
			},
		},
		{
			name: "hysteria2 negative down",
			run: func() error {
				c := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, Hysteria2Config{Up: 100, Down: -5})
				return hp.ValidateNode(Node{Name: "h", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 443, Cert: sampleCert(), ConfigJSON: c}, nil)
			},
		},
		{
			name: "tuic unsupported congestion_controller",
			run: func() error {
				c := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, TUICConfig{CongestionController: "reno_x"})
				return tp.ValidateNode(Node{Name: "t", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 8443, Cert: sampleCert(), ConfigJSON: c}, nil)
			},
		},
		{
			name: "tuic negative max_idle_time",
			run: func() error {
				c := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, TUICConfig{MaxIdleTime: -10})
				return tp.ValidateNode(Node{Name: "t", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 8443, Cert: sampleCert(), ConfigJSON: c}, nil)
			},
		},
		{
			name: "tuic negative authentication_timeout",
			run: func() error {
				c := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, TUICConfig{AuthenticationTimeout: -1})
				return tp.ValidateNode(Node{Name: "t", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 8443, Cert: sampleCert(), ConfigJSON: c}, nil)
			},
		},
		{
			name: "tuic negative max_udp_relay_packet_size",
			run: func() error {
				c := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, TUICConfig{MaxUDPRelayPacketSize: -100})
				return tp.ValidateNode(Node{Name: "t", Protocol: TypeTUIC, Listen: "0.0.0.0", Port: 8443, Cert: sampleCert(), ConfigJSON: c}, nil)
			},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	tCfg := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3", "h3-29"}}, TransportSpec{Type: TransportQUIC}, TUICConfig{CongestionController: "cubic", ALPN: []string{"h3", "h3-29"}})
	tKey, tCred, _ := tp.GenerateCredential("alice", tCfg)
	tLink, err := tp.ShareLink(Node{Name: "t", Protocol: TypeTUIC, Port: 8443, Cert: sampleCert(), ConfigJSON: tCfg}, UserBinding{Username: "alice", InboundKey: tKey, CredentialJSON: tCred}, "vps.example.com")
	if err != nil || !strings.Contains(tLink, "alpn=h3%2Ch3-29") {
		t.Fatalf("expected custom TUIC ALPN in share link, got %q err=%v", tLink, err)
	}

	hCustomCfg := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3-29"}}, TransportSpec{Type: TransportQUIC}, Hysteria2Config{ALPN: []string{"h3-29"}})
	hKey, hCred, _ := hp.GenerateCredential("alice", hCustomCfg)
	hCustomLink, err := hp.ShareLink(Node{Name: "h", Protocol: TypeHysteria2, Port: 443, Cert: sampleCert(), ConfigJSON: hCustomCfg}, UserBinding{Username: "alice", InboundKey: hKey, CredentialJSON: hCred}, "vps.example.com")
	if err != nil || !strings.Contains(hCustomLink, "alpn=h3-29") {
		t.Fatalf("expected custom Hysteria2 ALPN in share link, got %q err=%v", hCustomLink, err)
	}

	hDefaultCfg := makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, Hysteria2Config{ALPN: []string{"h3"}})
	hDefaultLink, err := hp.ShareLink(Node{Name: "h", Protocol: TypeHysteria2, Port: 443, Cert: sampleCert(), ConfigJSON: hDefaultCfg}, UserBinding{Username: "alice", InboundKey: hKey, CredentialJSON: hCred}, "vps.example.com")
	if err != nil || strings.Contains(hDefaultLink, "alpn=") {
		t.Fatalf("expected default h3 Hysteria2 link to omit alpn param, got %q err=%v", hDefaultLink, err)
	}
}

func TestReviewProtocolFixes(t *testing.T) {
	hp, _ := Get(TypeHysteria2)
	if err := hp.ValidateNode(Node{
		Name: "hy2-file", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 8443,
		Cert: sampleCert(), ConfigJSON: `{"masquerade":"file:///etc/passwd"}`,
	}, nil); err == nil {
		t.Fatal("expected file:// masquerade to be rejected")
	}

	listener, err := hp.BuildListener(Node{
		Name: "hy2-bw", Protocol: TypeHysteria2, Listen: "0.0.0.0", Port: 8443,
		Cert: sampleCert(), ConfigJSON: makeSemanticJSON(t, SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}}, TransportSpec{Type: TransportQUIC}, Hysteria2Config{Up: 100, Down: 200, IgnoreClientBandwidth: true}),
	}, nil)
	if err != nil {
		t.Fatalf("BuildListener failed: %v", err)
	}
	if _, hasUp := listener["up"]; hasUp {
		t.Fatal("expected up omitted when ignore_client_bandwidth=true")
	}
	if _, hasDown := listener["down"]; hasDown {
		t.Fatal("expected down omitted when ignore_client_bandwidth=true")
	}

	sp, _ := Get(TypeSS2022)
	sCfg, _ := sp.Defaults()
	_, cred, _ := sp.GenerateCredential("alice", sCfg)
	if err := sp.ValidateNode(Node{
		Name: "ss-dup", Protocol: TypeSS2022, Listen: "0.0.0.0", Port: 10001, ConfigJSON: sCfg,
	}, []UserBinding{
		{UserID: 1, Username: "alice", CredentialJSON: cred},
		{UserID: 2, Username: "bob", CredentialJSON: cred},
	}); err == nil {
		t.Fatal("expected duplicate SS2022 user_psk to be rejected")
	}

	ipv6 := "2001:db8::1"
	vp, _ := Get(TypeVLESS)
	vCfg := testVLESSRealityConfig(t)
	vKey, vCred, _ := vp.GenerateCredential("alice", vCfg)
	vLink, err := vp.ShareLink(Node{Name: "v", Protocol: TypeVLESS, Port: 443, ConfigJSON: vCfg}, UserBinding{Username: "alice", InboundKey: vKey, CredentialJSON: vCred}, ipv6)
	if err != nil || !strings.Contains(vLink, "@[2001:db8::1]:443") {
		t.Fatalf("expected bracketed IPv6 in VLESS link, got %q err=%v", vLink, err)
	}

	hCfg, _ := hp.Defaults()
	hKey, hCred, _ := hp.GenerateCredential("alice", hCfg)
	hLink, err := hp.ShareLink(Node{Name: "h", Protocol: TypeHysteria2, Port: 8443, Cert: sampleCert(), ConfigJSON: hCfg}, UserBinding{Username: "alice", InboundKey: hKey, CredentialJSON: hCred}, ipv6)
	if err != nil || !strings.Contains(hLink, "@[2001:db8::1]:8443") {
		t.Fatalf("expected bracketed IPv6 in Hysteria2 link, got %q err=%v", hLink, err)
	}

	tp, _ := Get(TypeTUIC)
	tCfg, _ := tp.Defaults()
	tKey, tCred, _ := tp.GenerateCredential("alice", tCfg)
	tLink, err := tp.ShareLink(Node{Name: "t", Protocol: TypeTUIC, Port: 10004, Cert: sampleCert(), ConfigJSON: tCfg}, UserBinding{Username: "alice", InboundKey: tKey, CredentialJSON: tCred}, ipv6)
	if err != nil || !strings.Contains(tLink, "@[2001:db8::1]:10004") {
		t.Fatalf("expected bracketed IPv6 in TUIC link, got %q err=%v", tLink, err)
	}

	sKey, sCred, _ := sp.GenerateCredential("alice", sCfg)
	sLink, err := sp.ShareLink(Node{Name: "s", Protocol: TypeSS2022, Port: 10001, ConfigJSON: sCfg}, UserBinding{Username: "alice", InboundKey: sKey, CredentialJSON: sCred}, ipv6)
	if err != nil || !strings.Contains(sLink, "@[2001:db8::1]:10001") {
		t.Fatalf("expected bracketed IPv6 in SS2022 link, got %q err=%v", sLink, err)
	}

	var sc SS2022Config
	_ = json.Unmarshal([]byte(sCfg), &sc)
	_, cred2, _ := sp.GenerateCredential("bob", sCfg)
	if err := sp.ValidateNode(Node{
		Name: "ss-ok", Protocol: TypeSS2022, Listen: "0.0.0.0", Port: 10001, ConfigJSON: sCfg,
	}, []UserBinding{
		{UserID: 1, Username: "alice", CredentialJSON: cred},
		{UserID: 2, Username: "bob", CredentialJSON: cred2},
	}); err != nil {
		t.Fatalf("expected unique SS2022 user_psks to pass, got %v", err)
	}
}
