package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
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
			warnCount: 4,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundHysteria2 || got.Config.Password != "hy2pass" || !got.Config.TLS.SkipCertVerify || got.Config.TLS.ServerName != "hy.example.com" {
					t.Fatalf("unexpected hy2: %+v", got)
				}
				if strings.Contains(strings.Join(got.Warnings, " "), "obfspw") {
					t.Fatalf("warning leaked obfs password: %+v", got.Warnings)
				}
			},
		},
		{
			name:      "tuic-with-cc-and-insecure-warnings",
			uri:       "tuic://" + uuid + ":tuicpw@example.com:443?congestion_control=bbr&alpn=h3&sni=tu.example.com&allow_insecure=1#tu-1",
			warnCount: 2,
			check: func(t *testing.T, got ParsedOutboundURI) {
				if got.Type != OutboundTUIC || got.Config.UUID != uuid || got.Config.Password != "tuicpw" || !got.Config.TLS.SkipCertVerify {
					t.Fatalf("unexpected tuic: %+v", got)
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
		{"batch2-tt", "tt://abc"},
		{"batch2-snell", "snell://example.com:44046?psk=" + secret},
		{"batch2-mierus", "mierus://u:" + secret + "@example.com?port=2999"},
		{"batch2-shadowquic", "shadowquic://u:" + secret + "@example.com:443"},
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
