package protocol

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestShareLinkSelfSignedVsImported(t *testing.T) {
	selfCert := &CertRef{
		ID:                1,
		Source:            "self_signed",
		CertPath:          "/tmp/c.crt",
		KeyPath:           "/tmp/c.key",
		FingerprintSHA256: "AA:BB:CC:DD",
		CommonName:        "example.com",
	}
	importedCert := &CertRef{
		ID:                2,
		Source:            "imported",
		CertPath:          "/tmp/c.crt",
		KeyPath:           "/tmp/c.key",
		FingerprintSHA256: "AA:BB:CC:DD",
		CommonName:        "example.com",
	}

	cases := []struct {
		name      string
		ir        ClientProxyIR
		wantSelf  []string
		forbidImp []string
	}{
		{
			name: "hysteria2",
			ir: ClientProxyIR{
				Protocol: TypeHysteria2,
				Name:     "hy2",
				Server:   "192.0.2.4",
				Port:     8443,
				Password: "pw",
				Security: SecuritySpec{Mode: SecurityTLS},
			},
			wantSelf:  []string{"pinSHA256=AA:BB:CC:DD", "insecure=1"},
			forbidImp: []string{"pinSHA256=", "insecure=", "allowInsecure=", "allow_insecure="},
		},
		{
			name: "tuic",
			ir: ClientProxyIR{
				Protocol: TypeTUIC,
				Name:     "tuic",
				Server:   "192.0.2.4",
				Port:     8444,
				UUID:     "11111111-1111-4111-8111-111111111111",
				Password: "pw",
				Security: SecuritySpec{Mode: SecurityTLS},
			},
			wantSelf:  []string{"allow_insecure=1"},
			forbidImp: []string{"allow_insecure=", "insecure=", "allowInsecure=", "pinSHA256="},
		},
		{
			name: "anytls",
			ir: ClientProxyIR{
				Protocol: TypeAnyTLS,
				Name:     "anytls",
				Server:   "192.0.2.4",
				Port:     8445,
				Password: "pw",
				Security: SecuritySpec{Mode: SecurityTLS},
			},
			wantSelf:  []string{"insecure=1"},
			forbidImp: []string{"insecure=", "allowInsecure=", "allow_insecure=", "pinSHA256="},
		},
		{
			name: "vless",
			ir: ClientProxyIR{
				Protocol: TypeVLESS,
				Name:     "vless",
				Server:   "192.0.2.4",
				Port:     443,
				UUID:     "11111111-1111-4111-8111-111111111111",
				Security: SecuritySpec{Mode: SecurityTLS},
			},
			wantSelf:  []string{"allowInsecure=1"},
			forbidImp: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="},
		},
		{
			name: "trojan",
			ir: ClientProxyIR{
				Protocol: TypeTrojan,
				Name:     "trojan",
				Server:   "192.0.2.4",
				Port:     8446,
				Password: "pw",
				Security: SecuritySpec{Mode: SecurityTLS},
			},
			wantSelf:  []string{"allowInsecure=1"},
			forbidImp: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="},
		},
		{
			name: "socks5",
			ir: ClientProxyIR{
				Protocol: TypeSocks5,
				Name:     "socks5",
				Server:   "192.0.2.4",
				Port:     1081,
				Username: "alice",
				Password: "pw",
				Security: SecuritySpec{Mode: SecurityTLS},
			},
			wantSelf:  []string{"tls=1", "allowInsecure=1"},
			forbidImp: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			selfIR := tc.ir
			selfIR.Security.Cert = selfCert
			selfLink, err := EncodeShareLink(selfIR)
			if err != nil {
				t.Fatalf("self_signed EncodeShareLink: %v", err)
			}
			for _, sub := range tc.wantSelf {
				if !strings.Contains(selfLink, sub) {
					t.Fatalf("self_signed %s link missing %q: %s", tc.name, sub, selfLink)
				}
			}

			impIR := tc.ir
			impIR.Security.Cert = importedCert
			impLink, err := EncodeShareLink(impIR)
			if err != nil {
				t.Fatalf("imported EncodeShareLink: %v", err)
			}
			for _, sub := range tc.forbidImp {
				if strings.Contains(impLink, sub) {
					t.Fatalf("imported %s link must not contain %q: %s", tc.name, sub, impLink)
				}
			}
			if strings.Contains(selfLink, "/?") || strings.Contains(impLink, "/?") {
				t.Fatalf("%s link must not contain redundant '/?': self=%s imp=%s", tc.name, selfLink, impLink)
			}
			if !strings.Contains(selfLink, "sni=example.com") {
				t.Fatalf("expected sni=example.com when sni != server for %s: %s", tc.name, selfLink)
			}

			sameHostCert := *selfCert
			sameHostCert.CommonName = strings.ToUpper(tc.ir.Server)
			sameIR := tc.ir
			sameIR.Security.Cert = &sameHostCert
			sameLink, err := EncodeShareLink(sameIR)
			if err != nil {
				t.Fatalf("same-host IP EncodeShareLink: %v", err)
			}
			if strings.Contains(sameLink, "sni=") {
				t.Fatalf("%s link must omit IP literal sni per RFC 6066: %s", tc.name, sameLink)
			}
			for _, sub := range tc.wantSelf {
				if !strings.Contains(sameLink, sub) {
					t.Fatalf("same-host self_signed %s link missing %q: %s", tc.name, sub, sameLink)
				}
			}
			if strings.Contains(sameLink, "/?") {
				t.Fatalf("same-host %s link must not contain redundant '/?': %s", tc.name, sameLink)
			}

			sameDomainIR := tc.ir
			sameDomainIR.Server = "example.com"
			sameDomainIR.Security.Cert = selfCert
			sameDomainLink, err := EncodeShareLink(sameDomainIR)
			if err != nil {
				t.Fatalf("same-domain EncodeShareLink: %v", err)
			}
			if !strings.Contains(sameDomainLink, "sni=example.com") {
				t.Fatalf("%s link must emit domain sni even when equal to server: %s", tc.name, sameDomainLink)
			}
		})
	}
}

func extractShareSNI(t *testing.T, proto, link string) (string, bool) {
	t.Helper()
	switch proto {
	case TypeVMess:
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			t.Fatalf("decode vmess base64: %v", err)
		}
		var payload map[string]string
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("decode vmess json: %v", err)
		}
		v, ok := payload["sni"]
		return v, ok
	case TypeTrustTunnel:
		dec, err := DecodeTrustTunnelURI(link)
		if err != nil {
			t.Fatalf("DecodeTrustTunnelURI: %v", err)
		}
		return dec.CustomSNI, dec.CustomSNI != ""
	default:
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", link, err)
		}
		q := u.Query()
		return q.Get("sni"), q.Has("sni")
	}
}

func TestShareLinkSNIAllProtocolsAndPriority(t *testing.T) {
	baseIRs := []ClientProxyIR{
		{Protocol: TypeVLESS, Name: "vless", Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeVMess, Name: "vmess", Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeTrojan, Name: "trojan", Server: "example.com", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeHysteria2, Name: "hy2", Server: "example.com", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeTUIC, Name: "tuic", Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeAnyTLS, Name: "anytls", Server: "example.com", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeTrustTunnel, Name: "tt", Server: "example.com", Port: 443, Username: "alice", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeSocks5, Name: "socks5", Server: "example.com", Port: 1081, Username: "alice", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeShadowQUIC, Name: "sq", Server: "example.com", Port: 443, Username: "alice", Password: "pw", Options: map[string]any{"sni": "example.com"}},
	}

	for _, base := range baseIRs {
		t.Run(base.Protocol, func(t *testing.T) {
			sameIR := base
			if base.Protocol != TypeShadowQUIC {
				sameIR.Security.Cert = &CertRef{Source: "self_signed", CommonName: "example.com"}
			}
			sameLink, err := EncodeShareLink(sameIR)
			if err != nil {
				t.Fatalf("same-domain EncodeShareLink: %v", err)
			}
			if got, ok := extractShareSNI(t, base.Protocol, sameLink); !ok || got != "example.com" {
				t.Fatalf("%s expected explicit sni=example.com when CN==server, got ok=%v val=%q link=%s", base.Protocol, ok, got, sameLink)
			}

			overrideIR := base
			overrideIR.Server = "node.example.com"
			overrideIR.ServerName = "alt.example.com"
			if base.Protocol != TypeShadowQUIC {
				overrideIR.Security.Cert = &CertRef{Source: "self_signed", CommonName: "cert.example.com"}
			}
			overrideLink, err := EncodeShareLink(overrideIR)
			if err != nil {
				t.Fatalf("override EncodeShareLink: %v", err)
			}
			if got, ok := extractShareSNI(t, base.Protocol, overrideLink); !ok || got != "alt.example.com" {
				t.Fatalf("%s expected ServerName priority alt.example.com, got ok=%v val=%q link=%s", base.Protocol, ok, got, overrideLink)
			}

			for _, ipCN := range []string{"203.0.113.10", "2001:db8::1", "[2001:db8::1]"} {
				ipIR := base
				ipIR.Server = "203.0.113.10"
				if base.Protocol == TypeShadowQUIC {
					ipIR.ServerName = ipCN
				} else {
					ipIR.Security.Cert = &CertRef{Source: "self_signed", CommonName: ipCN}
				}
				ipLink, err := EncodeShareLink(ipIR)
				if err != nil {
					t.Fatalf("ip=%s EncodeShareLink: %v", ipCN, err)
				}
				if got, ok := extractShareSNI(t, base.Protocol, ipLink); ok {
					t.Fatalf("%s must omit IP literal sni=%q (got %q) link=%s", base.Protocol, ipCN, got, ipLink)
				}
			}
		})
	}
}

func TestVMessAndSocks5SelfSignedVsCA(t *testing.T) {
	decodeVMess := func(t *testing.T, link string) map[string]string {
		t.Helper()
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			t.Fatalf("decode vmess: %v", err)
		}
		var out map[string]string
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal vmess: %v", err)
		}
		return out
	}

	vmessBase := ClientProxyIR{
		Protocol: TypeVMess,
		Name:     "vmess",
		Server:   "example.com",
		Port:     443,
		UUID:     "11111111-1111-4111-8111-111111111111",
		Security: SecuritySpec{Mode: SecurityTLS},
	}
	vmessSelf := vmessBase
	vmessSelf.Security.Cert = &CertRef{Source: "self_signed", CommonName: "example.com"}
	selfLink, err := EncodeShareLink(vmessSelf)
	if err != nil {
		t.Fatalf("vmess self_signed: %v", err)
	}
	selfPayload := decodeVMess(t, selfLink)
	if selfPayload["allowInsecure"] != "1" || selfPayload["sni"] != "example.com" {
		t.Fatalf("expected vmess self_signed allowInsecure=1 and sni=example.com, got %+v", selfPayload)
	}

	vmessCA := vmessBase
	vmessCA.Security.Cert = &CertRef{Source: "imported", CommonName: "example.com"}
	caLink, err := EncodeShareLink(vmessCA)
	if err != nil {
		t.Fatalf("vmess imported: %v", err)
	}
	caPayload := decodeVMess(t, caLink)
	if _, exists := caPayload["allowInsecure"]; exists || caPayload["sni"] != "example.com" {
		t.Fatalf("expected vmess CA cert without allowInsecure and with sni=example.com, got %+v", caPayload)
	}

	socksBase := ClientProxyIR{
		Protocol: TypeSocks5,
		Name:     "socks5",
		Server:   "example.com",
		Port:     1081,
		Username: "alice",
		Password: "pw",
		Security: SecuritySpec{Mode: SecurityTLS},
	}
	socksSelf := socksBase
	socksSelf.Security.Cert = &CertRef{Source: "self_signed", CommonName: "example.com"}
	sSelfLink, err := EncodeShareLink(socksSelf)
	if err != nil {
		t.Fatalf("socks5 self_signed: %v", err)
	}
	sSelfU, _ := url.Parse(sSelfLink)
	if sSelfU.Query().Get("allowInsecure") != "1" || sSelfU.Query().Get("sni") != "example.com" {
		t.Fatalf("expected socks5 self_signed allowInsecure=1 and sni=example.com, got %s", sSelfLink)
	}

	socksCA := socksBase
	socksCA.Security.Cert = &CertRef{Source: "imported", CommonName: "example.com"}
	sCALink, err := EncodeShareLink(socksCA)
	if err != nil {
		t.Fatalf("socks5 imported: %v", err)
	}
	sCAU, _ := url.Parse(sCALink)
	if sCAU.Query().Has("allowInsecure") || sCAU.Query().Get("sni") != "example.com" {
		t.Fatalf("expected socks5 CA cert without allowInsecure and with sni=example.com, got %s", sCALink)
	}
}

func TestShareLinkLocalhostSNISuppression(t *testing.T) {
	baseIRs := []ClientProxyIR{
		{Protocol: TypeVLESS, Name: "vless", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeVMess, Name: "vmess", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeTrojan, Name: "trojan", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeHysteria2, Name: "hy2", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeTUIC, Name: "tuic", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeAnyTLS, Name: "anytls", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeTrustTunnel, Name: "tt", Port: 443, Username: "alice", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeSocks5, Name: "socks5", Port: 1081, Username: "alice", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}},
		{Protocol: TypeShadowQUIC, Name: "sq", Port: 443, Username: "alice", Password: "pw"},
	}

	for _, base := range baseIRs {
		t.Run(base.Protocol, func(t *testing.T) {
			for _, server := range []string{"203.0.113.10", "node.example.com"} {
				for _, cn := range []string{"localhost", "LOCALHOST."} {
					ir := base
					ir.Server = server
					if base.Protocol == TypeShadowQUIC {
						ir.ServerName = cn
					} else {
						ir.Security.Cert = &CertRef{Source: "self_signed", CommonName: cn}
					}
					link, err := EncodeShareLink(ir)
					if err != nil {
						t.Fatalf("EncodeShareLink: %v", err)
					}
					if got, ok := extractShareSNI(t, base.Protocol, link); ok {
						t.Fatalf("%s must suppress sni=%q for remote server=%q, got %q in %s", base.Protocol, cn, server, got, link)
					}
				}
			}

			localIR := base
			localIR.Server = "localhost"
			if base.Protocol == TypeShadowQUIC {
				localIR.ServerName = "localhost"
			} else {
				localIR.Security.Cert = &CertRef{Source: "self_signed", CommonName: "localhost"}
			}
			localLink, err := EncodeShareLink(localIR)
			if err != nil {
				t.Fatalf("EncodeShareLink localhost: %v", err)
			}
			if got, ok := extractShareSNI(t, base.Protocol, localLink); !ok || got != "localhost" {
				t.Fatalf("%s expected sni=localhost when server=localhost, got ok=%v val=%q link=%s", base.Protocol, ok, got, localLink)
			}
		})
	}
}

func TestShareLinkImportedSelfSignedVsCA(t *testing.T) {
	importedSelf := &CertRef{ID: 1, Source: "imported", SelfSigned: true, FingerprintSHA256: "AA:BB:CC:DD", CommonName: "node.example.com"}
	importedCA := &CertRef{ID: 2, Source: "imported", SelfSigned: false, FingerprintSHA256: "AA:BB:CC:DD", CommonName: "node.example.com"}

	cases := []struct {
		ir        ClientProxyIR
		wantSelf  []string
		forbidCA  []string
		isVMess   bool
		isTT      bool
	}{
		{ir: ClientProxyIR{Protocol: TypeVLESS, Name: "v", Server: "node.example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: SecuritySpec{Mode: SecurityTLS}}, wantSelf: []string{"allowInsecure=1"}, forbidCA: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="}},
		{ir: ClientProxyIR{Protocol: TypeVMess, Name: "vm", Server: "node.example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: SecuritySpec{Mode: SecurityTLS}}, isVMess: true},
		{ir: ClientProxyIR{Protocol: TypeTrojan, Name: "t", Server: "node.example.com", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}, wantSelf: []string{"allowInsecure=1"}, forbidCA: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="}},
		{ir: ClientProxyIR{Protocol: TypeHysteria2, Name: "h", Server: "node.example.com", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}, wantSelf: []string{"pinSHA256=AA:BB:CC:DD", "insecure=1"}, forbidCA: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="}},
		{ir: ClientProxyIR{Protocol: TypeTUIC, Name: "u", Server: "node.example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}, wantSelf: []string{"allow_insecure=1"}, forbidCA: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="}},
		{ir: ClientProxyIR{Protocol: TypeAnyTLS, Name: "a", Server: "node.example.com", Port: 443, Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}, wantSelf: []string{"insecure=1"}, forbidCA: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="}},
		{ir: ClientProxyIR{Protocol: TypeTrustTunnel, Name: "tt", Server: "node.example.com", Port: 443, Username: "alice", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}, isTT: true},
		{ir: ClientProxyIR{Protocol: TypeSocks5, Name: "s", Server: "node.example.com", Port: 1081, Username: "alice", Password: "pw", Security: SecuritySpec{Mode: SecurityTLS}}, wantSelf: []string{"allowInsecure=1"}, forbidCA: []string{"allowInsecure=", "insecure=", "allow_insecure=", "pinSHA256="}},
	}

	for _, tc := range cases {
		t.Run(tc.ir.Protocol, func(t *testing.T) {
			selfIR := tc.ir
			selfIR.Security.Cert = importedSelf
			selfLink, err := EncodeShareLink(selfIR)
			if err != nil {
				t.Fatalf("self EncodeShareLink: %v", err)
			}
			caIR := tc.ir
			caIR.Security.Cert = importedCA
			caLink, err := EncodeShareLink(caIR)
			if err != nil {
				t.Fatalf("ca EncodeShareLink: %v", err)
			}

			if tc.isVMess {
				rawSelf, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(selfLink, "vmess://"))
				var ps map[string]string
				_ = json.Unmarshal(rawSelf, &ps)
				if ps["allowInsecure"] != "1" {
					t.Fatalf("expected vmess imported self-signed allowInsecure=1, got %+v", ps)
				}
				rawCA, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(caLink, "vmess://"))
				var pc map[string]string
				_ = json.Unmarshal(rawCA, &pc)
				if _, ok := pc["allowInsecure"]; ok {
					t.Fatalf("expected vmess CA cert without allowInsecure, got %+v", pc)
				}
				return
			}
			if tc.isTT {
				ds, err := DecodeTrustTunnelURI(selfLink)
				if err != nil || !ds.SkipVerification {
					t.Fatalf("expected trusttunnel imported self-signed SkipVerification=true, got %+v err=%v", ds, err)
				}
				dc, err := DecodeTrustTunnelURI(caLink)
				if err != nil || dc.SkipVerification {
					t.Fatalf("expected trusttunnel CA cert SkipVerification=false, got %+v err=%v", dc, err)
				}
				return
			}
			for _, w := range tc.wantSelf {
				if !strings.Contains(selfLink, w) {
					t.Fatalf("%s imported self-signed missing %q: %s", tc.ir.Protocol, w, selfLink)
				}
			}
			for _, f := range tc.forbidCA {
				if strings.Contains(caLink, f) {
					t.Fatalf("%s CA cert must not contain %q: %s", tc.ir.Protocol, f, caLink)
				}
			}
		})
	}
}
