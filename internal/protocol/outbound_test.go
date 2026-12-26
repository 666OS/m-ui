package protocol

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/errs"
)

func TestOutboundReservedNamesRejected(t *testing.T) {
	for _, name := range []string{"DIRECT", "direct", "REJECT", "reject-drop", "COMPATIBLE", "pass", "GLOBAL", "global"} {
		_, err := CompileOutboundProxy(OutboundSpec{
			Name: name,
			Type: OutboundDirect,
		})
		var appErr *errs.AppError
		if !errors.As(err, &appErr) || appErr.Code != errs.CodeConflict {
			t.Fatalf("expected conflict error for reserved name %q, got %v", name, err)
		}
	}
}

func TestOutboundFullMatrixCompile(t *testing.T) {
	_, pubKey, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	uuid, err := NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	psk16 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 16))
	psk32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	userPsk32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	udpTrue := true
	udpFalse := false

	cases := []struct {
		name  string
		spec  OutboundSpec
		check func(t *testing.T, m map[string]any)
	}{
		{
			name: "direct-custom",
			spec: OutboundSpec{
				Name: "out-direct", Type: OutboundDirect,
				Config: OutboundConfig{UDP: &udpTrue, InterfaceName: "eth0", RoutingMark: 1234},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "direct" || m["interface-name"] != "eth0" || m["routing-mark"] != 1234 || m["udp"] != true {
					t.Fatalf("unexpected direct map: %#v", m)
				}
			},
		},
		{
			name: "reject-custom",
			spec: OutboundSpec{
				Name: "out-reject", Type: OutboundReject,
				Config: OutboundConfig{UDP: &udpFalse},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "reject" || m["udp"] != false {
					t.Fatalf("unexpected reject map: %#v", m)
				}
			},
		},
		{
			name: "socks5-tls",
			spec: OutboundSpec{
				Name: "out-socks", Type: OutboundSocks5, Server: "192.0.2.4", Port: 1080,
				Config: OutboundConfig{
					Username: "u", Password: "p",
					Security: SecuritySpec{Mode: SecurityTLS},
					TLS:      &OutboundTLSOptions{ServerName: "sni.example.com", SkipCertVerify: true},
					UDP:      &udpTrue,
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "socks5" || m["tls"] != true || m["skip-cert-verify"] != true || m["username"] != "u" {
					t.Fatalf("unexpected socks5 map: %#v", m)
				}
			},
		},
		{
			name: "http-tls",
			spec: OutboundSpec{
				Name: "out-http", Type: OutboundHTTP, Server: "proxy.example.com", Port: 8443,
				Config: OutboundConfig{
					Username: "alice", Password: "secret",
					Security: SecuritySpec{Mode: SecurityTLS},
					TLS:      &OutboundTLSOptions{ServerName: "edge.example.com", SkipCertVerify: false},
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "http" || m["tls"] != true || m["sni"] != "edge.example.com" {
					t.Fatalf("unexpected http map: %#v", m)
				}
			},
		},
		{
			name: "vless-reality-raw",
			spec: OutboundSpec{
				Name: "out-vless-reality", Type: OutboundVLESS, Server: "v.example.com", Port: 443,
				Config: OutboundConfig{
					UUID: uuid, Flow: "xtls-rprx-vision",
					Security:  SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{PublicKey: pubKey, ShortIDs: []string{"01ABcd"}}},
					Transport: TransportSpec{Type: TransportRaw},
					TLS:       &OutboundTLSOptions{ServerName: "www.microsoft.com", ClientFingerprint: "ios"},
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "vless" || m["tls"] != true || m["servername"] != "www.microsoft.com" || m["client-fingerprint"] != "iOS" || m["flow"] != "xtls-rprx-vision" {
					t.Fatalf("unexpected vless reality map: %#v", m)
				}
				ro := m["reality-opts"].(map[string]any)
				if ro["public-key"] != pubKey || ro["short-id"] != "01abcd" {
					t.Fatalf("unexpected reality-opts: %#v", ro)
				}
			},
		},
		{
			name: "vless-tls-ws",
			spec: OutboundSpec{
				Name: "out-vless-ws", Type: OutboundVLESS, Server: "ws.example.com", Port: 443,
				Config: OutboundConfig{
					UUID:      uuid,
					Security:  SecuritySpec{Mode: SecurityTLS},
					Transport: TransportSpec{Type: TransportWS, WSPath: "/vless"},
					WSHeaders: map[string]string{"Host": "cdn.example.com"},
					TLS:       &OutboundTLSOptions{ServerName: "cdn.example.com", SkipCertVerify: true, ClientFingerprint: "chrome"},
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["network"] != "ws" || m["flow"] != nil {
					t.Fatalf("unexpected vless ws map: %#v", m)
				}
				ws := m["ws-opts"].(map[string]any)
				if ws["path"] != "/vless" {
					t.Fatalf("unexpected ws-opts: %#v", ws)
				}
			},
		},
		{
			name: "vless-none-grpc",
			spec: OutboundSpec{
				Name: "out-vless-grpc", Type: OutboundVLESS, Server: "127.0.0.1", Port: 10086,
				Config: OutboundConfig{
					UUID:      uuid,
					Security:  SecuritySpec{Mode: SecurityNone},
					Transport: TransportSpec{Type: TransportGRPC, GRPCServiceName: "GunService"},
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["network"] != "grpc" || m["tls"] != nil {
					t.Fatalf("unexpected vless grpc map: %#v", m)
				}
			},
		},
		{
			name: "trojan-tls-ws",
			spec: OutboundSpec{
				Name: "out-trojan-ws", Type: OutboundTrojan, Server: "t.example.com", Port: 443,
				Config: OutboundConfig{
					Password:  "pw123",
					Security:  SecuritySpec{Mode: SecurityTLS},
					Transport: TransportSpec{Type: TransportWS, WSPath: "/tr"},
					WSHeaders: map[string]string{"Host": "t.example.com"},
					TLS:       &OutboundTLSOptions{ServerName: "t.example.com", ClientFingerprint: "safari"},
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "trojan" || m["sni"] != "t.example.com" || m["network"] != "ws" {
					t.Fatalf("unexpected trojan ws map: %#v", m)
				}
			},
		},
		{
			name: "ss-classic-aead",
			spec: OutboundSpec{
				Name: "out-ss-aead", Type: OutboundShadowsocks, Server: "ss.example.com", Port: 8388,
				Config: OutboundConfig{Cipher: SSCipherChacha20Poly1305, Password: "plain-password", UDP: &udpTrue},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "ss" || m["cipher"] != SSCipherChacha20Poly1305 {
					t.Fatalf("unexpected ss aead map: %#v", m)
				}
			},
		},
		{
			name: "ss-2022-128",
			spec: OutboundSpec{
				Name: "out-ss-2022-128", Type: OutboundShadowsocks, Server: "ss.example.com", Port: 8389,
				Config: OutboundConfig{Cipher: SS2022AES128, Password: psk16},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "ss" || m["cipher"] != SS2022AES128 {
					t.Fatalf("unexpected ss2022-128 map: %#v", m)
				}
			},
		},
		{
			name: "ss-2022-256-multi",
			spec: OutboundSpec{
				Name: "out-ss-2022-256", Type: OutboundShadowsocks, Server: "ss.example.com", Port: 8390,
				Config: OutboundConfig{Cipher: SS2022AES256, Password: psk32 + ":" + userPsk32},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "ss" || m["cipher"] != SS2022AES256 {
					t.Fatalf("unexpected ss2022-256 map: %#v", m)
				}
			},
		},
		{
			name: "hysteria2-tls",
			spec: OutboundSpec{
				Name: "out-hy2", Type: OutboundHysteria2, Server: "hy2.example.com", Port: 443,
				Config: OutboundConfig{
					Password: "hy2-password",
					Security: SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3", " h3 "}},
					TLS:      &OutboundTLSOptions{ServerName: "hy2.example.com", SkipCertVerify: true, ClientFingerprint: "chrome"},
					UDP:      &udpTrue,
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "hysteria2" || m["password"] != "hy2-password" || m["sni"] != "hy2.example.com" || m["skip-cert-verify"] != true || m["udp"] != true {
					t.Fatalf("unexpected hysteria2 map: %#v", m)
				}
				if _, hasFP := m["client-fingerprint"]; hasFP {
					t.Fatalf("hysteria2 must not emit client-fingerprint: %#v", m)
				}
				alpn, _ := m["alpn"].([]string)
				if len(alpn) != 1 || alpn[0] != "h3" {
					t.Fatalf("expected deduplicated alpn [h3], got %#v", m["alpn"])
				}
			},
		},
		{
			name: "tuic-tls",
			spec: OutboundSpec{
				Name: "out-tuic", Type: OutboundTUIC, Server: "tuic.example.com", Port: 443,
				Config: OutboundConfig{
					UUID:     uuid,
					Password: "tuic-password",
					Security: SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3"}},
					TLS:      &OutboundTLSOptions{ServerName: "tuic.example.com", SkipCertVerify: true, ClientFingerprint: "firefox"},
					UDP:      &udpTrue,
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "tuic" || m["uuid"] != uuid || m["password"] != "tuic-password" || m["sni"] != "tuic.example.com" || m["skip-cert-verify"] != true || m["udp"] != true {
					t.Fatalf("unexpected tuic map: %#v", m)
				}
				if _, hasFP := m["client-fingerprint"]; hasFP {
					t.Fatalf("tuic must not emit client-fingerprint: %#v", m)
				}
			},
		},
		{
			name: "anytls-tls",
			spec: OutboundSpec{
				Name: "out-anytls", Type: OutboundAnyTLS, Server: "any.example.com", Port: 443,
				Config: OutboundConfig{
					Password: "anytls-password",
					Security: SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h2", "http/1.1"}},
					TLS:      &OutboundTLSOptions{ServerName: "any.example.com", SkipCertVerify: false, ClientFingerprint: "chrome"},
					UDP:      &udpTrue,
				},
			},
			check: func(t *testing.T, m map[string]any) {
				if m["type"] != "anytls" || m["password"] != "anytls-password" || m["sni"] != "any.example.com" || m["client-fingerprint"] != "chrome" || m["udp"] != true {
					t.Fatalf("unexpected anytls map: %#v", m)
				}
				alpn, _ := m["alpn"].([]string)
				if len(alpn) != 2 || alpn[0] != "h2" || alpn[1] != "http/1.1" {
					t.Fatalf("unexpected anytls alpn: %#v", m["alpn"])
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m1, err := CompileOutboundProxy(tc.spec)
			if err != nil {
				t.Fatalf("CompileOutboundProxy failed: %v", err)
			}
			tc.check(t, m1)
			m2, err := CompileOutboundProxy(tc.spec)
			if err != nil {
				t.Fatalf("second CompileOutboundProxy failed: %v", err)
			}
			b1, _ := yaml.Marshal(m1)
			b2, _ := yaml.Marshal(m2)
			if !bytes.Equal(b1, b2) {
				t.Fatalf("non-deterministic YAML:\n%s\n---\n%s", b1, b2)
			}
		})
	}
}

func TestOutboundValidationEdgesAndCleanHints(t *testing.T) {
	uuid, _ := NewUUID()
	_, pubKey, _ := GenerateRealityKeypair()

	forbiddenHints := []string{"config_json", "routing_json", "ws_path", "grpc_service_name", "skip_cert_verify", "client_fingerprint", "server_name", "short_id", "public_key"}

	badCases := []struct {
		name string
		spec OutboundSpec
	}{
		{"empty-name", OutboundSpec{Type: OutboundDirect}},
		{"control-char-name", OutboundSpec{Name: "out\n1", Type: OutboundDirect}},
		{"nul-char-name", OutboundSpec{Name: "out\x001", Type: OutboundDirect}},
		{"bad-type", OutboundSpec{Name: "x", Type: "wireguard"}},
		{"neg-routing-mark", OutboundSpec{Name: "x", Type: OutboundDirect, Config: OutboundConfig{RoutingMark: -1}}},
		{"missing-server", OutboundSpec{Name: "x", Type: OutboundSocks5, Port: 1080}},
		{"scheme-in-server", OutboundSpec{Name: "x", Type: OutboundHTTP, Server: "https://example.com", Port: 443}},
		{"query-in-server", OutboundSpec{Name: "x", Type: OutboundSocks5, Server: "example.com?a=1", Port: 1080}},
		{"fragment-in-server", OutboundSpec{Name: "x", Type: OutboundSocks5, Server: "example.com#frag", Port: 1080}},
		{"at-in-server", OutboundSpec{Name: "x", Type: OutboundSocks5, Server: "user@example.com", Port: 1080}},
		{"ctrl-in-server", OutboundSpec{Name: "x", Type: OutboundSocks5, Server: "example.com\x7f", Port: 1080}},
		{"bad-port-zero", OutboundSpec{Name: "x", Type: OutboundSocks5, Server: "192.0.2.4", Port: 0}},
		{"bad-port-high", OutboundSpec{Name: "x", Type: OutboundSocks5, Server: "192.0.2.4", Port: 70000}},
		{"bad-reality-pubkey", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Security: SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{PublicKey: "not-a-key"}}}}},
		{"bad-reality-shortid", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Security: SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{PublicKey: pubKey, ShortIDs: []string{"zz"}}}}}},
		{"bad-fingerprint", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Security: SecuritySpec{Mode: SecurityTLS}, TLS: &OutboundTLSOptions{ClientFingerprint: "curl"}}}},
		{"vision-on-ws", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Flow: "xtls-rprx-vision", Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS, WSPath: "/ws"}}}},
		{"vision-on-none", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Flow: "xtls-rprx-vision", Security: SecuritySpec{Mode: SecurityNone}}}},
		{"trojan-none-security", OutboundSpec{Name: "x", Type: OutboundTrojan, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityNone}}}},
		{"ws-missing-path", OutboundSpec{Name: "x", Type: OutboundTrojan, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS}}}},
		{"ws-path-no-slash", OutboundSpec{Name: "x", Type: OutboundTrojan, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS, WSPath: "ws"}}}},
		{"ws-path-crlf", OutboundSpec{Name: "x", Type: OutboundTrojan, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS, WSPath: "/ws\r\nX: 1"}}}},
		{"grpc-missing-service", OutboundSpec{Name: "x", Type: OutboundTrojan, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportGRPC}}}},
		{"ws-empty-header-key", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS, WSPath: "/"}, WSHeaders: map[string]string{"   ": "cdn.example.com"}}}},
		{"ws-bad-header-crlf", OutboundSpec{Name: "x", Type: OutboundVLESS, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS, WSPath: "/"}, WSHeaders: map[string]string{"Host": "a\r\nb"}}}},
		{"ss-bad-cipher", OutboundSpec{Name: "x", Type: OutboundShadowsocks, Server: "a.example.com", Port: 8388, Config: OutboundConfig{Cipher: "rc4-md5", Password: "pw"}}},
		{"ss2022-bad-keylen", OutboundSpec{Name: "x", Type: OutboundShadowsocks, Server: "a.example.com", Port: 8388, Config: OutboundConfig{Cipher: SS2022AES256, Password: base64.StdEncoding.EncodeToString([]byte("short"))}}},
		{"hy2-missing-password", OutboundSpec{Name: "x", Type: OutboundHysteria2, Server: "a.example.com", Port: 443, Config: OutboundConfig{Security: SecuritySpec{Mode: SecurityTLS}}}},
		{"hy2-none-security", OutboundSpec{Name: "x", Type: OutboundHysteria2, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityNone}}}},
		{"hy2-alpn-crlf", OutboundSpec{Name: "x", Type: OutboundHysteria2, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h3\r\nbad"}}}}},
		{"tuic-missing-uuid", OutboundSpec{Name: "x", Type: OutboundTUIC, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}}},
		{"tuic-missing-password", OutboundSpec{Name: "x", Type: OutboundTUIC, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Security: SecuritySpec{Mode: SecurityTLS}}}},
		{"tuic-reality-security", OutboundSpec{Name: "x", Type: OutboundTUIC, Server: "a.example.com", Port: 443, Config: OutboundConfig{UUID: uuid, Password: "pw", Security: SecuritySpec{Mode: SecurityReality}}}},
		{"anytls-missing-password", OutboundSpec{Name: "x", Type: OutboundAnyTLS, Server: "a.example.com", Port: 443, Config: OutboundConfig{Security: SecuritySpec{Mode: SecurityTLS}}}},
		{"anytls-none-security", OutboundSpec{Name: "x", Type: OutboundAnyTLS, Server: "a.example.com", Port: 443, Config: OutboundConfig{Password: "pw", Security: SecuritySpec{Mode: SecurityNone}}}},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileOutboundProxy(tc.spec)
			var appErr *errs.AppError
			if !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
				t.Fatalf("expected CodeValidationError, got %v", err)
			}
			combined := strings.ToLower(appErr.Message + " " + appErr.Hint)
			for _, bad := range forbiddenHints {
				if strings.Contains(combined, bad) {
					t.Fatalf("error leaked internal field name %q: msg=%q hint=%q", bad, appErr.Message, appErr.Hint)
				}
			}
			if tc.name == "scheme-in-server" && !strings.Contains(appErr.Hint, "without http:// or https://") {
				t.Fatalf("expected updated server hint, got %q", appErr.Hint)
			}
		})
	}
}

func TestOutboundSchemasSSOT(t *testing.T) {
	s := OutboundSchemas()
	expectedTypes := []string{
		OutboundDirect,
		OutboundReject,
		OutboundSocks5,
		OutboundHTTP,
		OutboundVLESS,
		OutboundVMess,
		OutboundMieru,
		OutboundTrustTunnel,
		OutboundSnell,
		OutboundShadowQUIC,
		OutboundTrojan,
		OutboundShadowsocks,
		OutboundHysteria2,
		OutboundTUIC,
		OutboundAnyTLS,
	}
	if len(s.Types) != len(expectedTypes) {
		t.Fatalf("expected %d outbound schemas, got %d", len(expectedTypes), len(s.Types))
	}
	for i, want := range expectedTypes {
		if s.Types[i].Type != want {
			t.Fatalf("schema[%d].Type = %q, want %q", i, s.Types[i].Type, want)
		}
		if s.Types[i].Label == "" {
			t.Fatalf("schema[%q].Label must not be empty", want)
		}
		got, ok := GetOutboundSchema(want)
		if !ok || got.Type != want {
			t.Fatalf("GetOutboundSchema(%q) failed: ok=%v got=%+v", want, ok, got)
		}
	}
	if len(s.Fingerprints) == 0 || len(s.SSCiphers) == 0 {
		t.Fatalf("expected non-empty fingerprints and ss_ciphers, got %d / %d", len(s.Fingerprints), len(s.SSCiphers))
	}

	vless, _ := GetOutboundSchema(OutboundVLESS)
	if !vless.HasServer || vless.DefaultPort != 443 || !vless.SupportsUUID || !vless.SupportsFlow || !vless.SupportsClientFingerprint || len(vless.Flows) != 1 || vless.Flows[0] != VLESSVisionFlow {
		t.Fatalf("unexpected vless schema: %+v", vless)
	}
	reject, _ := GetOutboundSchema(OutboundReject)
	if reject.HasServer || reject.DefaultPort != 0 || reject.SupportsUDP || reject.DefaultUDP {
		t.Fatalf("unexpected reject schema: %+v", reject)
	}
	ss, _ := GetOutboundSchema(OutboundShadowsocks)
	if !ss.HasServer || !ss.SupportsCipher || !ss.SupportsPassword || ss.DefaultPort != 8388 {
		t.Fatalf("unexpected shadowsocks schema: %+v", ss)
	}
	hy2, _ := GetOutboundSchema(OutboundHysteria2)
	if !hy2.HasServer || !hy2.SupportsPassword || !hy2.SupportsALPN || hy2.SupportsUUID || hy2.SupportsClientFingerprint || hy2.DefaultSecurity != SecurityTLS {
		t.Fatalf("unexpected hysteria2 schema: %+v", hy2)
	}
	tuic, _ := GetOutboundSchema(OutboundTUIC)
	if !tuic.HasServer || !tuic.SupportsUUID || !tuic.SupportsPassword || !tuic.SupportsALPN || tuic.SupportsClientFingerprint || tuic.DefaultSecurity != SecurityTLS {
		t.Fatalf("unexpected tuic schema: %+v", tuic)
	}
	anytls, _ := GetOutboundSchema(OutboundAnyTLS)
	if !anytls.HasServer || !anytls.SupportsPassword || !anytls.SupportsALPN || !anytls.SupportsClientFingerprint || anytls.SupportsUUID || anytls.DefaultSecurity != SecurityTLS {
		t.Fatalf("unexpected anytls schema: %+v", anytls)
	}

	s.Fingerprints[0] = "tampered"
	s.SSCiphers[0] = "tampered"
	vless.SecurityModes[0] = "tampered"
	s2 := OutboundSchemas()
	if s2.Fingerprints[0] == "tampered" || s2.SSCiphers[0] == "tampered" {
		t.Fatalf("OutboundSchemas returned mutable shared slices")
	}
	vless2, _ := GetOutboundSchema(OutboundVLESS)
	if vless2.SecurityModes[0] == "tampered" {
		t.Fatalf("GetOutboundSchema returned mutable SecurityModes slice")
	}

	for _, fp := range s2.Fingerprints {
		norm, err := normalizeClientFingerprint(fp)
		if err != nil || norm != fp {
			t.Fatalf("fingerprint %q failed normalization: norm=%q err=%v", fp, norm, err)
		}
	}
}

func TestOutboundNameRejectsComma(t *testing.T) {
	_, err := NormalizeAndValidateOutbound(OutboundSpec{Name: "bad,out", Type: OutboundDirect})
	if err == nil {
		t.Fatal("expected comma in outbound name to be rejected")
	}
}

func TestOutboundNameUsesValidateRouteName(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", "/lead", "trail/", `a\b`, `..\etc`, "a,b", "a\nb"} {
		_, err := NormalizeAndValidateOutbound(OutboundSpec{Name: bad, Type: OutboundDirect})
		var appErr *errs.AppError
		if !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
			t.Fatalf("expected CodeValidationError for %q, got %v", bad, err)
		}
	}
	for _, good := range []string{"测试出站", "🚀-node", "out-1", "123", "true", "node.example", "a b"} {
		spec, err := NormalizeAndValidateOutbound(OutboundSpec{Name: good, Type: OutboundDirect})
		if err != nil {
			t.Fatalf("expected valid outbound name %q, got %v", good, err)
		}
		if spec.Name != good {
			t.Fatalf("got %q want %q", spec.Name, good)
		}
		raw, err := CompileOutboundProxy(spec)
		if err != nil {
			t.Fatalf("CompileOutboundProxy %q failed: %v", good, err)
		}
		b, err := yaml.Marshal(raw)
		if err != nil {
			t.Fatalf("yaml.Marshal %q failed: %v", good, err)
		}
		var roundTrip map[string]any
		if err := yaml.Unmarshal(b, &roundTrip); err != nil {
			t.Fatalf("yaml.Unmarshal %q failed: %v", good, err)
		}
		if got, ok := roundTrip["name"].(string); !ok || got != good {
			t.Fatalf("YAML round-trip altered name %q -> %#v:\n%s", good, roundTrip["name"], b)
		}
	}
}
