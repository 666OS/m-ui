package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/errs"
)

func TestParseOutboundURI_MVPAllProtocols(t *testing.T) {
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

	vmessMap := map[string]any{
		"v":             "2",
		"ps":            "测试出站",
		"add":           "2001:db8::10",
		"port":          "443",
		"id":            uuid,
		"aid":           0,
		"scy":           "auto",
		"net":           "ws",
		"type":          "none",
		"host":          "cdn.example.com",
		"path":          "/ws",
		"tls":           "tls",
		"sni":           "sni.example.com",
		"alpn":          "h2,http/1.1",
		"fp":            "chrome",
		"allowInsecure": "1",
		"extra_meta":    "ignored-val",
	}
	vmessJSON, _ := json.Marshal(vmessMap)
	vmessUnpadded := base64.RawStdEncoding.EncodeToString(vmessJSON)

	vmessRealityJSON, _ := json.Marshal(map[string]any{
		"v": "2", "add": "198.51.100.2", "port": 8443, "id": uuid, "aid": "2",
		"net": "grpc", "path": "GrpcSvc", "tls": "reality", "sni": "www.example.com",
		"pbk": pubKey, "sid": "01abcd", "fp": "safari",
	})

	ssSIP := base64.RawURLEncoding.EncodeToString([]byte(SS2022AES256 + ":" + psk32 + ":" + userPsk32))
	ssLegacy := base64.StdEncoding.EncodeToString([]byte(SSCipherAES256GCM + ":secret-pass-1@198.51.100.3:8388"))
	ssLegacyIPv6 := base64.StdEncoding.EncodeToString([]byte(SSCipherAES128GCM + ":secret-pass-2@[2001:db8::2]:8389"))
	socksLegacyB64 := base64.RawURLEncoding.EncodeToString([]byte("alice:pass123"))

	cases := []struct {
		name      string
		uri       string
		check     func(t *testing.T, got ParsedOutboundURI)
		warnCount int
	}{
		{
			name: "vless-reality-vision-ipv6",
			uri:  "vless://" + uuid + "@[2001:db8::1]:443?type=tcp&security=reality&pbk=" + pubKey + "&sid=01abcd&sni=www.example.com&fp=chrome&flow=xtls-rprx-vision#%E6%B5%8B%E8%AF%95+out",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundVLESS || got.Name != "测试 out" || got.Server != "2001:db8::1" || got.Port != 443 {
					t.Fatalf("unexpected vless header: %+v", got)
				}
				if got.Config.UUID != uuid || got.Config.Flow != VLESSVisionFlow || got.Config.Security.Mode != SecurityReality || got.Config.Security.Reality.PublicKey != pubKey || got.Config.TLS.ClientFingerprint != "chrome" {
					t.Fatalf("unexpected vless config: %+v", got.Config)
				}
			},
		},
		{
			name:      "vless-tls-ws-insecure",
			uri:       "vless://" + uuid + "@example.com:8443?type=ws&path=%2Fedge&host=cdn.example.com&security=tls&sni=sni.example.com&alpn=h2,http/1.1&allowInsecure=1&foo=secretval#out-1",
			warnCount: 2,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Config.Transport.Type != TransportWS || got.Config.Transport.WSPath != "/edge" || got.Config.WSHeaders["Host"] != "cdn.example.com" {
					t.Fatalf("unexpected ws transport: %+v", got.Config)
				}
				if !got.Config.TLS.SkipCertVerify || len(got.Config.Security.ALPN) != 2 {
					t.Fatalf("unexpected tls opts: %+v", got.Config)
				}
				if strings.Contains(strings.Join(got.Warnings, " "), "secretval") {
					t.Fatalf("warning leaked parameter value: %+v", got.Warnings)
				}
			},
		},
		{
			name: "vless-grpc-none",
			uri:  "vless://" + uuid + "@198.51.100.1:10000?type=grpc&serviceName=EdgeGrpc&security=none#out-grpc",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Config.Transport.Type != TransportGRPC || got.Config.Transport.GRPCServiceName != "EdgeGrpc" || got.Config.Security.Mode != SecurityNone {
					t.Fatalf("unexpected vless grpc: %+v", got.Config)
				}
			},
		},
		{
			name:      "vmess-ws-tls-unpadded",
			uri:       "vmess://" + vmessUnpadded + "#ignored-frag",
			warnCount: 2,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundVMess || got.Name != "测试出站" || got.Server != "2001:db8::10" || got.Port != 443 {
					t.Fatalf("unexpected vmess header: %+v", got)
				}
				if got.Config.UUID != uuid || got.Config.AlterID != 0 || got.Config.WSHeaders["Host"] != "cdn.example.com" || !got.Config.TLS.SkipCertVerify {
					t.Fatalf("unexpected vmess config: %+v", got.Config)
				}
				if strings.Contains(strings.Join(got.Warnings, " "), "ignored-val") {
					t.Fatalf("warning leaked vmess extra value: %+v", got.Warnings)
				}
			},
		},
		{
			name: "vmess-reality-grpc",
			uri:  "vmess://" + base64.StdEncoding.EncodeToString(vmessRealityJSON) + "#%F0%9F%9A%80-node",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Name != "🚀-node" || got.Port != 8443 || got.Config.AlterID != 2 || got.Config.Transport.GRPCServiceName != "GrpcSvc" || got.Config.Security.Mode != SecurityReality {
					t.Fatalf("unexpected vmess reality: %+v", got)
				}
			},
		},
		{
			name: "trojan-tls-ws-and-colon-pass",
			uri:  "trojan://user:pass@example.com:443?type=ws&path=/tws&host=t.example.com&security=tls&sni=t.example.com#tr-1",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundTrojan || got.Config.Password != "user:pass" || got.Config.Transport.WSPath != "/tws" {
					t.Fatalf("unexpected trojan: %+v", got)
				}
			},
		},
		{
			name: "trojan-reality",
			uri:  "trojan://pw123@example.com:443?security=reality&pbk=" + pubKey + "&sid=deadbeef&sni=www.example.com&fp=firefox#tr-r",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Config.Security.Mode != SecurityReality || got.Config.TLS.ClientFingerprint != "firefox" {
					t.Fatalf("unexpected trojan reality: %+v", got.Config)
				}
			},
		},
		{
			name:      "ss-sip002-2022-with-plugin-warning",
			uri:       "ss://" + ssSIP + "@198.51.100.1:8388?plugin=obfs-local%3Bsecret%3Dplugin-secret-xyz#ss-2022",
			warnCount: 1,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundShadowsocks || got.Config.Cipher != SS2022AES256 || got.Config.Password != psk32+":"+userPsk32 {
					t.Fatalf("unexpected ss2022: %+v", got)
				}
				if strings.Contains(strings.Join(got.Warnings, " "), "plugin-secret-xyz") {
					t.Fatalf("warning leaked plugin secret: %+v", got.Warnings)
				}
			},
		},
		{
			name: "ss-legacy",
			uri:  "ss://" + ssLegacy + "#ss-leg",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Server != "198.51.100.3" || got.Port != 8388 || got.Config.Cipher != SSCipherAES256GCM || got.Config.Password != "secret-pass-1" {
					t.Fatalf("unexpected legacy ss: %+v", got)
				}
			},
		},
		{
			name: "ss-legacy-ipv6",
			uri:  "ss://" + ssLegacyIPv6 + "#ss-v6",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Server != "2001:db8::2" || got.Port != 8389 || got.Config.Password != "secret-pass-2" {
					t.Fatalf("unexpected legacy ss v6: %+v", got)
				}
			},
		},
		{
			name: "ss-sip002-128",
			uri:  "ss://" + base64.RawURLEncoding.EncodeToString([]byte(SS2022AES128+":"+psk16)) + "@example.com:8390#ss-128",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Config.Cipher != SS2022AES128 || got.Config.Password != psk16 {
					t.Fatalf("unexpected ss 128: %+v", got)
				}
			},
		},
		{
			name:      "hysteria2-alias-warnings",
			uri:       "hy2://hy2pass@example.com:443?sni=hy.example.com&alpn=h3&insecure=1&obfs=salamander&obfs-password=obfspw&mport=20000-30000&pinSHA256=AA:BB#hy-1",
			warnCount: 3,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundHysteria2 || got.Config.Password != "hy2pass" || !got.Config.TLS.SkipCertVerify || got.Config.TLS.ServerName != "hy.example.com" {
					t.Fatalf("unexpected hy2: %+v", got)
				}
				if got.Config.Options["obfs"] != "salamander" || got.Config.Options["obfs_password"] != "obfspw" {
					t.Fatalf("expected hy2 obfs mapped, got %+v", got.Config.Options)
				}
				if strings.Contains(strings.Join(got.Warnings, " "), "obfspw") {
					t.Fatalf("warning leaked obfs password: %+v", got.Warnings)
				}
			},
		},
		{
			name:      "tuic-with-cc-and-insecure-warnings",
			uri:       "tuic://" + uuid + ":tuicpw@example.com:443?congestion_control=bbr&alpn=h3&sni=tu.example.com&allow_insecure=1#tu-1",
			warnCount: 1,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundTUIC || got.Config.UUID != uuid || got.Config.Password != "tuicpw" || !got.Config.TLS.SkipCertVerify {
					t.Fatalf("unexpected tuic: %+v", got)
				}
				if got.Config.Options["congestion_controller"] != "bbr" {
					t.Fatalf("expected tuic congestion_controller=bbr, got %+v", got.Config.Options)
				}
			},
		},
		{
			name:      "anytls-tls-insecure",
			uri:       "anytls://anypw@example.com:443?sni=any.example.com&fp=chrome&alpn=h2,http/1.1&insecure=true#any-1",
			warnCount: 1,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundAnyTLS || got.Config.Password != "anypw" || got.Config.TLS.ClientFingerprint != "chrome" || !got.Config.TLS.SkipCertVerify {
					t.Fatalf("unexpected anytls: %+v", got)
				}
			},
		},
		{
			name:      "socks5-tls",
			uri:       "socks5://alice:bob@198.51.100.4:1080?tls=1&sni=s.example.com&allowInsecure=1#sk-1",
			warnCount: 1,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundSocks5 || got.Config.Username != "alice" || got.Config.Password != "bob" || got.Config.Security.Mode != SecurityTLS {
					t.Fatalf("unexpected socks5: %+v", got)
				}
			},
		},
		{
			name: "socks-legacy-alias",
			uri:  "socks://" + socksLegacyB64 + "@198.51.100.5:1080#sk-2",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundSocks5 || got.Config.Username != "alice" || got.Config.Password != "pass123" || got.Config.Security.Mode != SecurityNone {
					t.Fatalf("unexpected socks alias: %+v", got)
				}
			},
		},
		{
			name: "http-with-port-no-auth",
			uri:  "http://198.51.100.6:8080#http-1",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundHTTP || got.Port != 8080 || got.Config.Security.Mode != SecurityNone {
					t.Fatalf("unexpected http: %+v", got)
				}
			},
		},
		{
			name: "https-with-auth-default-port",
			uri:  "https://alice:secret@proxy.example.com#https-1",
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundHTTP || got.Port != 443 || got.Config.Security.Mode != SecurityTLS || got.Config.Username != "alice" || got.Config.Password != "secret" {
					t.Fatalf("unexpected https: %+v", got)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseOutboundURI(tc.uri)
			if err != nil {
				t.Fatalf("ParseOutboundURI failed: %v", err)
			}
			tc.check(t, got)
			if len(got.Warnings) != tc.warnCount {
				t.Fatalf("expected %d warnings, got %d: %+v", tc.warnCount, len(got.Warnings), got.Warnings)
			}
		})
	}
}

func TestParseOutboundURI_NameDowngradeAndRejections(t *testing.T) {
	uuid, _ := NewUUID()

	for _, badFrag := range []string{"bad/name", "bad,name", "..", "DIRECT", "global"} {
		got, err := ParseOutboundURI("vless://" + uuid + "@example.com:443?security=none#" + badFrag)
		if err != nil {
			t.Fatalf("invalid fragment %q should downgrade instead of failing: %v", badFrag, err)
		}
		if got.Name != "" {
			t.Fatalf("expected cleared name for %q, got %q", badFrag, got.Name)
		}
		if len(got.Warnings) == 0 {
			t.Fatalf("expected warning for downgraded name %q", badFrag)
		}
	}

	secret := "SUPERSECRET_PASS_999"
	rejectCases := []struct {
		name string
		uri  string
	}{
		{"empty", ""},
		{"spaces", "   "},
		{"oversized", "vless://" + uuid + "@example.com:443#" + strings.Repeat("a", MaxOutboundURILen)},
		{"multiline", "vless://" + uuid + "@example.com:443\ntrojan://" + secret + "@example.com:443"},
		{"crlf", "trojan://" + secret + "@example.com:443\r\n"},
		{"nul", "trojan://" + secret + "@example.com:443\x00"},
		{"missing-scheme", "example.com:443"},
		{"unsupported-wireguard", "wireguard://" + secret + "@example.com:51820"},
		{"unsupported-ssh", "ssh://root:" + secret + "@example.com:22"},
		{"unsupported-ssr", "ssr://YWJj"},
		{"unsupported-hy1", "hysteria://example.com:443"},
		{"unsupported-naive", "naive+https://u:" + secret + "@example.com:443"},
		{"unsupported-juicity", "juicity://" + uuid + ":" + secret + "@example.com:443"},
		{"sub-url-path", "https://example.com/sub/token-" + secret},
		{"sub-url-query", "https://example.com/?token=" + secret},
		{"bare-webpage", "https://example.com"},
		{"bad-vmess-b64", "vmess://!!!not-base64-" + secret},
		{"bad-transport", "vless://" + uuid + "@example.com:443?type=xhttp&security=none"},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseOutboundURI(tc.uri)
			var ae *errs.AppError
			if !errors.As(err, &ae) || ae.Code != errs.CodeValidationError {
				t.Fatalf("expected CodeValidationError, got %v", err)
			}
			combined := ae.Message + " " + ae.Hint
			if strings.Contains(combined, secret) || strings.Contains(combined, uuid) {
				t.Fatalf("error leaked secret/credential: %q", combined)
			}
		})
	}
}

func TestParseOutboundURI_ReviewSecurityRegressions(t *testing.T) {
	uuid, _ := NewUUID()
	secret := "LEAK_GUARD_TOKEN_777"

	// 1. Decoded control characters across URL percent-encoding, base64, and JSON.
	vmessCtrl := func(field, val string) string {
		m := map[string]any{
			"v": "2", "add": "example.com", "port": 443, "id": uuid,
			"aid": 0, "net": "ws", "path": "/ws", "tls": "tls", "sni": "sni.example.com",
		}
		m[field] = val
		b, _ := json.Marshal(m)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	ssCtrl := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(SSCipherAES256GCM+":pw\r\n"+secret)) + "@example.com:8388"
	ssNul := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(SSCipherAES256GCM+":pw\x00"+secret)) + "@example.com:8388"

	ctrlCases := []struct {
		name string
		uri  string
	}{
		{"vless-sni-crlf", "vless://" + uuid + "@example.com:443?security=tls&sni=bad%0d%0a" + secret},
		{"vless-grpc-lf", "vless://" + uuid + "@example.com:443?type=grpc&security=none&serviceName=svc%0a" + secret},
		{"vless-host-nul", "vless://" + uuid + "@example.com:443?type=ws&security=none&host=cdn%00" + secret},
		{"vmess-sni-crlf", vmessCtrl("sni", "sni\r\n"+secret)},
		{"vmess-path-lf", vmessCtrl("path", "/ws\n"+secret)},
		{"vmess-host-nul", vmessCtrl("host", "cdn\x00"+secret)},
		{"vmess-add-crlf", vmessCtrl("add", "example.com\r\n"+secret)},
		{"ss-pass-crlf", ssCtrl},
		{"ss-pass-nul", ssNul},
	}
	for _, tc := range ctrlCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseOutboundURI(tc.uri)
			var ae *errs.AppError
			if !errors.As(err, &ae) || ae.Code != errs.CodeValidationError {
				t.Fatalf("expected CodeValidationError for %s, got %v", tc.name, err)
			}
			if strings.Contains(ae.Message+" "+ae.Hint, secret) {
				t.Fatalf("error leaked secret: %q %q", ae.Message, ae.Hint)
			}
		})
	}

	// 2. Unknown query keys (including bare keys without '=') and obfsType must not echo values.
	gotQ, err := ParseOutboundURI("vless://" + uuid + "@example.com:443?security=none&my_secret_token_value")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(gotQ.Warnings) != 1 || strings.Contains(gotQ.Warnings[0], "my_secret_token_value") {
		t.Fatalf("expected generic aggregated warning without key echo, got %+v", gotQ.Warnings)
	}

	vmessWarnJSON, _ := json.Marshal(map[string]any{
		"v": "2", "add": "example.com", "port": 443, "id": uuid, "aid": 0,
		"type": "my_weird_secret_obfs", "my_secret_vmess_key": "val",
	})
	gotV, err := ParseOutboundURI("vmess://" + base64.StdEncoding.EncodeToString(vmessWarnJSON))
	if err != nil {
		t.Fatalf("unexpected vmess error: %v", err)
	}
	joined := strings.Join(gotV.Warnings, " ")
	if len(gotV.Warnings) != 2 || strings.Contains(joined, "my_weird_secret_obfs") || strings.Contains(joined, "my_secret_vmess_key") {
		t.Fatalf("vmess warnings must not echo raw obfsType or unknown keys: %+v", gotV.Warnings)
	}

	// 3. VMess numeric float/bounds validation (prevent arm64 saturation).
	badNums := []struct {
		name string
		raw  string
	}{
		{"aid-1e30", `{"v":"2","add":"example.com","port":443,"id":"` + uuid + `","aid":1e30}`},
		{"aid-neg", `{"v":"2","add":"example.com","port":443,"id":"` + uuid + `","aid":-1}`},
		{"aid-frac", `{"v":"2","add":"example.com","port":443,"id":"` + uuid + `","aid":1.5}`},
		{"aid-over", `{"v":"2","add":"example.com","port":443,"id":"` + uuid + `","aid":65536}`},
		{"port-1e30", `{"v":"2","add":"example.com","port":1e30,"id":"` + uuid + `","aid":0}`},
		{"port-1e308", `{"v":"2","add":"example.com","port":1e308,"id":"` + uuid + `","aid":0}`},
		{"port-zero", `{"v":"2","add":"example.com","port":0,"id":"` + uuid + `","aid":0}`},
		{"port-high", `{"v":"2","add":"example.com","port":65536,"id":"` + uuid + `","aid":0}`},
	}
	for _, tc := range badNums {
		t.Run(tc.name, func(t *testing.T) {
			u := "vmess://" + base64.StdEncoding.EncodeToString([]byte(tc.raw))
			if _, err := ParseOutboundURI(u); err == nil {
				t.Fatalf("expected rejection for %s", tc.name)
			}
		})
	}

	// 4. Grammar fix for pinSHA256 warning.
	hy, err := ParseOutboundURI("hy2://pw@example.com:443?pinSHA256=AA:BB")
	if err != nil {
		t.Fatalf("hy2 parse failed: %v", err)
	}
	if len(hy.Warnings) != 1 || !strings.Contains(hy.Warnings[0], "was ignored.") {
		t.Fatalf("expected singular grammar in pinSHA256 warning, got %+v", hy.Warnings)
	}
}

func buildTestTTURI(t *testing.T, fields func(buf []byte) []byte) string {
	t.Helper()
	var buf []byte
	buf, err := appendTTLV(buf, ttTagVersion, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	buf = fields(buf)
	return "tt://?" + base64.RawURLEncoding.EncodeToString(buf)
}

func TestParseOutboundURI_Batch2Protocols(t *testing.T) {
	// 1. TrustTunnel (tt://): round-trip with HTTP/3, custom SNI, insecure TLS, explicit TLV name.
	ttURI, err := EncodeTrustTunnelURI(ClientProxyIR{
		Name:           "tt-node",
		Server:         "198.51.100.10",
		Port:           8443,
		Username:       "alice",
		Password:       "tt-pass",
		ServerName:     "sni.example.com",
		SkipCertVerify: true,
		Options:        map[string]any{"quic": true},
	})
	if err != nil {
		t.Fatalf("EncodeTrustTunnelURI: %v", err)
	}
	gotTT, err := ParseOutboundURI(ttURI)
	if err != nil {
		t.Fatalf("ParseOutboundURI(tt): %v", err)
	}
	if gotTT.Type != OutboundTrustTunnel || gotTT.Name != "tt-node" || gotTT.Server != "198.51.100.10" || gotTT.Port != 8443 {
		t.Fatalf("unexpected tt base: %+v", gotTT)
	}
	if gotTT.Config.Username != "alice" || gotTT.Config.Password != "tt-pass" || gotTT.Config.TLS == nil || gotTT.Config.TLS.ServerName != "sni.example.com" || !gotTT.Config.TLS.SkipCertVerify {
		t.Fatalf("unexpected tt tls/auth: %+v", gotTT.Config)
	}
	if quic, _ := gotTT.Config.Options["quic"].(bool); !quic {
		t.Fatalf("expected quic=true, got %+v", gotTT.Config.Options)
	}
	if len(gotTT.Warnings) != 1 || !strings.Contains(gotTT.Warnings[0], "insecure") {
		t.Fatalf("expected insecure TLS warning, got %+v", gotTT.Warnings)
	}

	// tt:// multiple addresses warning and NO auto-fill name when fragment & tlvName are absent.
	ttMulti := buildTestTTURI(t, func(buf []byte) []byte {
		buf, _ = appendTTLVString(buf, ttTagHostname, "tt.example.com")
		buf, _ = appendTTLVString(buf, ttTagAddresses, "198.51.100.11:443")
		buf, _ = appendTTLVString(buf, ttTagAddresses, "198.51.100.12:443")
		buf, _ = appendTTLVString(buf, ttTagUsername, "bob")
		buf, _ = appendTTLVString(buf, ttTagPassword, "secret")
		return buf
	})
	gotTTMulti, err := ParseOutboundURI(ttMulti)
	if err != nil {
		t.Fatalf("tt multi failed: %v", err)
	}
	if gotTTMulti.Server != "198.51.100.11" || gotTTMulti.Port != 443 || gotTTMulti.Name != "" {
		t.Fatalf("expected first address and empty explicit name, got %+v", gotTTMulti)
	}
	if len(gotTTMulti.Warnings) != 1 || !strings.Contains(gotTTMulti.Warnings[0], "multiple addresses") {
		t.Fatalf("expected multiple addresses warning, got %+v", gotTTMulti.Warnings)
	}

	// tt:// fallback Hostname:443 when Addresses is empty.
	ttHostOnly := buildTestTTURI(t, func(buf []byte) []byte {
		buf, _ = appendTTLVString(buf, ttTagHostname, "edge.example.com")
		buf, _ = appendTTLVString(buf, ttTagUsername, "bob")
		buf, _ = appendTTLVString(buf, ttTagPassword, "secret")
		return buf
	})
	gotTTHost, err := ParseOutboundURI(ttHostOnly)
	if err != nil {
		t.Fatalf("tt host-only failed: %v", err)
	}
	if gotTTHost.Server != "edge.example.com" || gotTTHost.Port != 443 || gotTTHost.Name != "" || gotTTHost.Config.TLS.ServerName != "edge.example.com" {
		t.Fatalf("unexpected tt host-only: %+v", gotTTHost)
	}

	// tt:// bad TLV address must NOT echo raw addr value.
	badAddr := "SECRET_TLV_ADDR_999"
	ttBadAddr := buildTestTTURI(t, func(buf []byte) []byte {
		buf, _ = appendTTLVString(buf, ttTagHostname, "edge.example.com")
		buf, _ = appendTTLVString(buf, ttTagAddresses, badAddr)
		buf, _ = appendTTLVString(buf, ttTagUsername, "bob")
		buf, _ = appendTTLVString(buf, ttTagPassword, "secret")
		return buf
	})
	_, err = ParseOutboundURI(ttBadAddr)
	if err == nil || strings.Contains(err.Error(), badAddr) {
		t.Fatalf("expected sanitized address error without %q, got %v", badAddr, err)
	}

	// tt:// decoded control char rejected without echoing secret.
	ttCtrl := buildTestTTURI(t, func(buf []byte) []byte {
		buf, _ = appendTTLVString(buf, ttTagHostname, "edge.example.com")
		buf, _ = appendTTLVString(buf, ttTagUsername, "bob\r\nSECRET_CTRL")
		buf, _ = appendTTLVString(buf, ttTagPassword, "secret")
		return buf
	})
	_, err = ParseOutboundURI(ttCtrl)
	if err == nil || strings.Contains(err.Error(), "SECRET_CTRL") {
		t.Fatalf("expected control char rejection without leak, got %v", err)
	}

	// 2. Snell (snell://): v4/v5 obfs, v6 mode, v3 reject, PSK conflict/length, mode/obfs warnings.
	gotSnellV4, err := ParseOutboundURI("snell://example.com:44046?psk=shortpw&ver=4&obfs=http&obfs-host=www.example.com&udp=1#sn-4")
	if err != nil {
		t.Fatalf("snell v4 failed: %v", err)
	}
	if gotSnellV4.Type != OutboundSnell || gotSnellV4.Name != "sn-4" || gotSnellV4.Config.Options["version"] != 4 || gotSnellV4.Config.Options["obfs_mode"] != "http" || gotSnellV4.Config.Options["obfs_host"] != "www.example.com" || gotSnellV4.Config.UDP == nil || !*gotSnellV4.Config.UDP {
		t.Fatalf("unexpected snell v4: %+v", gotSnellV4)
	}
	if len(gotSnellV4.Warnings) != 0 {
		t.Fatalf("expected no warnings for valid snell v4, got %+v", gotSnellV4.Warnings)
	}

	// Userinfo PSK + v5 default + mode warning ignored.
	gotSnellV5, err := ParseOutboundURI("snell://userinfopsk@example.com:44046?mode=unshaped#sn-5")
	if err != nil {
		t.Fatalf("snell v5 failed: %v", err)
	}
	if gotSnellV5.Config.Password != "userinfopsk" || gotSnellV5.Config.Options["version"] != 5 || len(gotSnellV5.Warnings) != 1 {
		t.Fatalf("unexpected snell v5: %+v", gotSnellV5)
	}

	// v6 with mode and ignored obfs warning.
	gotSnellV6, err := ParseOutboundURI("snell://example.com:44046?psk=twelve-bytes-key&version=6&mode=unsafe-raw&obfs=tls&obfs-host=cdn.example.com#sn-6")
	if err != nil {
		t.Fatalf("snell v6 failed: %v", err)
	}
	if gotSnellV6.Config.Options["version"] != 6 || gotSnellV6.Config.Options["mode"] != "unsafe-raw" || len(gotSnellV6.Warnings) != 1 {
		t.Fatalf("unexpected snell v6: %+v", gotSnellV6)
	}
	if _, hasObfs := gotSnellV6.Config.Options["obfs_mode"]; hasObfs {
		t.Fatalf("expected obfs_mode dropped on snell v6: %+v", gotSnellV6.Config.Options)
	}

	for _, bad := range []struct {
		name string
		uri  string
	}{
		{"snell-v3", "snell://example.com:44046?psk=abcdefghijkl&version=3"},
		{"snell-v6-short-psk", "snell://example.com:44046?psk=short&version=6"},
		{"snell-psk-conflict", "snell://pskA@example.com:44046?psk=pskB&version=5"},
		{"snell-ctrl-psk", "snell://example.com:44046?psk=abc%0d%0adef&version=5"},
		{"snell-ctrl-obfs-host", "snell://example.com:44046?psk=abc&version=5&obfs=tls&obfs-host=a%0ab"},
	} {
		if _, err := ParseOutboundURI(bad.uri); err == nil {
			t.Fatalf("expected rejection for %s", bad.name)
		}
	}

	// 3. Mieru (mierus:// and mieru:// alias): round-trip with profile silently consumed.
	pat := base64.StdEncoding.EncodeToString([]byte("pattern"))
	gotMieru, err := ParseOutboundURI("mierus://alice:mpw@example.com?port=2999&protocol=TCP&profile=default&multiplexing=MULTIPLEXING_MIDDLE&handshake-mode=HANDSHAKE_NO_WAIT&traffic-pattern=" + url.QueryEscape(pat) + "#mr-1")
	if err != nil {
		t.Fatalf("mierus failed: %v", err)
	}
	if gotMieru.Type != OutboundMieru || gotMieru.Name != "mr-1" || gotMieru.Port != 2999 || gotMieru.Config.Username != "alice" || gotMieru.Config.Password != "mpw" {
		t.Fatalf("unexpected mieru: %+v", gotMieru)
	}
	if gotMieru.Config.Options["transport"] != "TCP" || gotMieru.Config.Options["multiplexing"] != "MULTIPLEXING_MIDDLE" || gotMieru.Config.Options["handshake_mode"] != "HANDSHAKE_NO_WAIT" || gotMieru.Config.Options["traffic_pattern"] != pat {
		t.Fatalf("unexpected mieru options: %+v", gotMieru.Config.Options)
	}
	if len(gotMieru.Warnings) != 0 {
		t.Fatalf("expected profile consumed silently with 0 warnings, got %+v", gotMieru.Warnings)
	}

	gotMieruAlias, err := ParseOutboundURI("mieru://alice:mpw@example.com:3001?transport=UDP#mr-2")
	if err != nil {
		t.Fatalf("mieru alias failed: %v", err)
	}
	if gotMieruAlias.Port != 3001 || gotMieruAlias.Config.Options["transport"] != "UDP" {
		t.Fatalf("unexpected mieru alias: %+v", gotMieruAlias)
	}

	for _, bad := range []struct {
		name string
		uri  string
	}{
		{"mieru-port-range-dash", "mierus://u:p@example.com?port=2000-3000"},
		{"mieru-port-range-comma", "mierus://u:p@example.com?port=2000,3000"},
		{"mieru-port-range-param", "mierus://u:p@example.com?port-range=2000-3000"},
		{"mieru-port-conflict", "mierus://u:p@example.com:2000?port=3000"},
		{"mieru-ctrl-user", "mierus://u%0d%0a:p@example.com?port=2999"},
	} {
		if _, err := ParseOutboundURI(bad.uri); err == nil {
			t.Fatalf("expected rejection for %s", bad.name)
		}
	}

	// 4. ShadowQUIC (shadowquic://): full params + unknown param non-echoing warning.
	gotSQ, err := ParseOutboundURI("shadowquic://alice:sqpw@example.com:443?sni=sq.example.com&alpn=h3,h2&zero-rtt=1&congestion-controller=bbr&my_secret_sq_key=val#sq-1")
	if err != nil {
		t.Fatalf("shadowquic failed: %v", err)
	}
	if gotSQ.Type != OutboundShadowQUIC || gotSQ.Name != "sq-1" || gotSQ.Port != 443 || gotSQ.Config.Username != "alice" || gotSQ.Config.Password != "sqpw" {
		t.Fatalf("unexpected shadowquic: %+v", gotSQ)
	}
	if gotSQ.Config.Options["sni"] != "sq.example.com" || gotSQ.Config.Options["zero_rtt"] != true || gotSQ.Config.Options["congestion_controller"] != "bbr" {
		t.Fatalf("unexpected shadowquic options: %+v", gotSQ.Config.Options)
	}
	if len(gotSQ.Warnings) != 1 || strings.Contains(gotSQ.Warnings[0], "my_secret_sq_key") {
		t.Fatalf("expected aggregated warning without key echo, got %+v", gotSQ.Warnings)
	}

	if _, err := ParseOutboundURI("shadowquic://u:p%0a@example.com:443"); err == nil {
		t.Fatalf("expected control char rejection for shadowquic")
	}
	if _, err := ParseOutboundURI("shadowquic://u:p@example.com:443?sni=bad%00sni"); err == nil {
		t.Fatalf("expected control char rejection for shadowquic sni")
	}
}

func TestOutboundHysteria2ObfsAndTUICCongestion(t *testing.T) {
	uuid, _ := NewUUID()

	// Hysteria2 salamander round-trip: URI -> validate -> compile IR -> Mihomo YAML map.
	gotHy, err := ParseOutboundURI("hy2://hy2pw@example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfs-secret#hy-obfs")
	if err != nil {
		t.Fatalf("hy2 salamander parse failed: %v", err)
	}
	if len(gotHy.Warnings) != 0 {
		t.Fatalf("expected 0 warnings for salamander, got %+v", gotHy.Warnings)
	}
	cpHy, err := CompileOutboundClientProxy(OutboundSpec{
		Name:    gotHy.Name,
		Type:    gotHy.Type,
		Server:  gotHy.Server,
		Port:    gotHy.Port,
		Enabled: true,
		Config:  gotHy.Config,
	})
	if err != nil {
		t.Fatalf("CompileOutboundClientProxy(hy2): %v", err)
	}
	mihomoHy, err := CompileMihomoProxy(cpHy)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(hy2): %v", err)
	}
	if mihomoHy["obfs"] != "salamander" || mihomoHy["obfs-password"] != "obfs-secret" {
		t.Fatalf("unexpected compiled hy2 obfs: %+v", mihomoHy)
	}

	// Empty obfs clears obfs_password in validator.
	normCleared, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundHysteria2, Server: "example.com", Port: 443, Enabled: true,
		Config: OutboundConfig{
			Password: "pw",
			Security: SecuritySpec{Mode: SecurityTLS},
			Options:  map[string]any{"obfs": "", "obfs_password": "stale"},
		},
	})
	if err != nil || normCleared.Config.Options != nil {
		t.Fatalf("expected empty obfs to clear options, got norm=%+v err=%v", normCleared.Config.Options, err)
	}

	// Missing obfs_password when salamander is rejected (URI + validator).
	if _, err := ParseOutboundURI("hy2://pw@example.com:443?obfs=salamander"); err == nil {
		t.Fatalf("expected error for salamander without obfs-password")
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundHysteria2, Server: "example.com", Port: 443, Enabled: true,
		Config: OutboundConfig{
			Password: "pw",
			Security: SecuritySpec{Mode: SecurityTLS},
			Options:  map[string]any{"obfs": "salamander"},
		},
	}); err == nil {
		t.Fatalf("expected validator error for salamander without obfs_password")
	}

	// Control chars in obfs_password rejected without echoing secret.
	secretObfs := "SECRET_OBFS_CTRL_99"
	if _, err := ParseOutboundURI("hy2://pw@example.com:443?obfs=salamander&obfs-password=bad%0d%0a" + secretObfs); err == nil || strings.Contains(err.Error(), secretObfs) {
		t.Fatalf("expected sanitized control char error for obfs-password, got %v", err)
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundHysteria2, Server: "example.com", Port: 443, Enabled: true,
		Config: OutboundConfig{
			Password: "pw",
			Security: SecuritySpec{Mode: SecurityTLS},
			Options:  map[string]any{"obfs": "salamander", "obfs_password": "bad\n" + secretObfs},
		},
	}); err == nil || strings.Contains(err.Error(), secretObfs) {
		t.Fatalf("expected sanitized validator error for obfs_password control char, got %v", err)
	}

	// Unsupported obfs in URI warns neutrally without echoing value or password; validator rejects.
	gotBadObfs, err := ParseOutboundURI("hy2://pw@example.com:443?obfs=custom_obfs_val&obfs-password=" + secretObfs)
	if err != nil {
		t.Fatalf("unexpected error for unsupported obfs URI: %v", err)
	}
	joined := strings.Join(gotBadObfs.Warnings, " ")
	if len(gotBadObfs.Warnings) != 1 || strings.Contains(joined, "custom_obfs_val") || strings.Contains(joined, secretObfs) {
		t.Fatalf("expected neutral warning without echo, got %+v", gotBadObfs.Warnings)
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundHysteria2, Server: "example.com", Port: 443, Enabled: true,
		Config: OutboundConfig{
			Password: "pw",
			Security: SecuritySpec{Mode: SecurityTLS},
			Options:  map[string]any{"obfs": "custom_obfs_val"},
		},
	}); err == nil || strings.Contains(err.Error(), "custom_obfs_val") {
		t.Fatalf("expected neutral validator rejection for unsupported obfs, got %v", err)
	}

	// obfs-password without obfs warns neutrally without echoing password.
	gotOrphanObfsPw, err := ParseOutboundURI("hy2://pw@example.com:443?obfs-password=" + secretObfs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(gotOrphanObfsPw.Warnings) != 1 || strings.Contains(gotOrphanObfsPw.Warnings[0], secretObfs) || gotOrphanObfsPw.Config.Options != nil {
		t.Fatalf("expected orphan obfs-password ignored with neutral warning, got %+v", gotOrphanObfsPw)
	}

	// TUIC congestion_control aliases round-trip -> compile IR -> Mihomo YAML map.
	for _, tc := range []struct {
		param string
		val   string
	}{
		{"congestion_control", "cubic"},
		{"congestion-control", "new_reno"},
		{"congestion-controller", "bbr"},
	} {
		gotT, err := ParseOutboundURI("tuic://" + uuid + ":tpw@example.com:443?" + tc.param + "=" + tc.val + "#tu-cc")
		if err != nil {
			t.Fatalf("tuic %s=%s parse failed: %v", tc.param, tc.val, err)
		}
		if len(gotT.Warnings) != 0 {
			t.Fatalf("expected 0 warnings for %s=%s, got %+v", tc.param, tc.val, gotT.Warnings)
		}
		cpT, err := CompileOutboundClientProxy(OutboundSpec{
			Name: gotT.Name, Type: gotT.Type, Server: gotT.Server, Port: gotT.Port, Enabled: true, Config: gotT.Config,
		})
		if err != nil {
			t.Fatalf("CompileOutboundClientProxy(tuic): %v", err)
		}
		mihomoT, err := CompileMihomoProxy(cpT)
		if err != nil {
			t.Fatalf("CompileMihomoProxy(tuic): %v", err)
		}
		if mihomoT["congestion-controller"] != tc.val {
			t.Fatalf("expected congestion-controller=%s, got %+v", tc.val, mihomoT)
		}
	}

	// TUIC invalid congestion_control warns neutrally; udp_relay_mode keeps warning.
	gotBadCC, err := ParseOutboundURI("tuic://" + uuid + ":tpw@example.com:443?congestion_control=weird_cc_val&udp_relay_mode=quic")
	if err != nil {
		t.Fatalf("unexpected error for tuic bad cc: %v", err)
	}
	ccWarn := strings.Join(gotBadCC.Warnings, " ")
	if len(gotBadCC.Warnings) != 2 || strings.Contains(ccWarn, "weird_cc_val") || strings.Contains(ccWarn, "quic") {
		t.Fatalf("expected 2 neutral warnings (cc + udp_relay_mode), got %+v", gotBadCC.Warnings)
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundTUIC, Server: "example.com", Port: 443, Enabled: true,
		Config: OutboundConfig{
			UUID:     uuid,
			Password: "tpw",
			Security: SecuritySpec{Mode: SecurityTLS},
			Options:  map[string]any{"congestion_controller": "weird_cc_val"},
		},
	}); err == nil || strings.Contains(err.Error(), "weird_cc_val") {
		t.Fatalf("expected neutral validator rejection for invalid congestion_controller, got %v", err)
	}

	// Legacy JSON compatibility: records without options key deserialize & validate cleanly.
	oldHyCfg, err := DecodeOutboundConfig(`{"password":"pw","security":{"mode":"tls"}}`)
	if err != nil {
		t.Fatalf("DecodeOutboundConfig(hy2 legacy): %v", err)
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundHysteria2, Server: "example.com", Port: 443, Enabled: true, Config: oldHyCfg,
	}); err != nil {
		t.Fatalf("legacy hy2 validation failed: %v", err)
	}
	oldTuicCfg, err := DecodeOutboundConfig(`{"uuid":"` + uuid + `","password":"pw","security":{"mode":"tls"}}`)
	if err != nil {
		t.Fatalf("DecodeOutboundConfig(tuic legacy): %v", err)
	}
	if _, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name: "out-1", Type: OutboundTUIC, Server: "example.com", Port: 443, Enabled: true, Config: oldTuicCfg,
	}); err != nil {
		t.Fatalf("legacy tuic validation failed: %v", err)
	}
}
