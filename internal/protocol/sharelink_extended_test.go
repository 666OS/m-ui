package protocol

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestEncodeShareLinkExtendedProtocols(t *testing.T) {
	udpOn := true
	udpOff := false

	t.Run("snell v5 obfs and udp", func(t *testing.T) {
		link, err := EncodeShareLink(ClientProxyIR{
			Name:     "snell 1",
			Protocol: TypeSnell,
			Server:   "2001:db8::1",
			Port:     44046,
			Password: "0123456789abcdef0123456789abcdef",
			UDP:      &udpOn,
			Options: map[string]any{
				"version":   5,
				"obfs_mode": "http",
				"obfs_host": "cdn.example.com",
			},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink snell: %v", err)
		}
		if !strings.HasPrefix(link, "snell://[2001:db8::1]:44046?") {
			t.Fatalf("expected bracketed IPv6 snell URI, got %q", link)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		q := u.Query()
		if q.Get("psk") != "0123456789abcdef0123456789abcdef" || q.Get("version") != "5" || q.Get("obfs") != "http" || q.Get("obfs-host") != "cdn.example.com" || q.Get("udp") != "1" {
			t.Fatalf("unexpected snell query: %v", q)
		}
		if q.Has("mode") {
			t.Fatalf("v5 snell must omit mode: %v", q)
		}
		if u.Fragment != "snell+1" {
			t.Fatalf("unexpected fragment: %q", u.Fragment)
		}
	})

	t.Run("snell v6 mode omits obfs", func(t *testing.T) {
		link, err := EncodeShareLink(ClientProxyIR{
			Name:     "snell6",
			Protocol: TypeSnell,
			Server:   "192.0.2.10",
			Port:     44046,
			Password: "0123456789abcdef0123456789abcdef",
			UDP:      &udpOff,
			Options: map[string]any{
				"version":   6,
				"mode":      "unshaped",
				"obfs_mode": "http",
				"obfs_host": "cdn.example.com",
			},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink snell v6: %v", err)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		q := u.Query()
		if q.Get("version") != "6" || q.Get("mode") != "unshaped" || q.Has("obfs") || q.Has("obfs-host") || q.Has("udp") {
			t.Fatalf("unexpected snell v6 query: %v", q)
		}
	})

	t.Run("shadowquic emits domain sni even when equal to server", func(t *testing.T) {
		link, err := EncodeShareLink(ClientProxyIR{
			Name:       "sq-1",
			Protocol:   TypeShadowQUIC,
			Server:     "example.com",
			Port:       443,
			Username:   "alice",
			Password:   "pw:1",
			ServerName: "EXAMPLE.COM",
			Security:   SecuritySpec{ALPN: []string{"h3"}},
			Options: map[string]any{
				"zero_rtt":              true,
				"congestion_controller": "bbr",
			},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink shadowquic: %v", err)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		pw, ok := u.User.Password()
		if u.Scheme != "shadowquic" || u.User.Username() != "alice" || !ok || pw != "pw:1" {
			t.Fatalf("unexpected shadowquic userinfo: %q", link)
		}
		q := u.Query()
		if q.Get("sni") != "EXAMPLE.COM" || q.Get("alpn") != "h3" || q.Get("zero-rtt") != "1" || q.Get("congestion-controller") != "bbr" {
			t.Fatalf("unexpected shadowquic query: %v", q)
		}
	})

	t.Run("shadowquic infers sni from jls_upstream_addr when empty", func(t *testing.T) {
		p, err := Get(TypeShadowQUIC)
		if err != nil {
			t.Fatalf("Get(shadowquic): %v", err)
		}
		link, err := p.ShareLink(Node{
			Name:       "sq-infer",
			Protocol:   TypeShadowQUIC,
			Listen:     "0.0.0.0",
			Port:       443,
			Enabled:    true,
			ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.microsoft.com:443","alpn":"h3","congestion_controller":"cubic"}}`,
		}, UserBinding{
			Username:       "alice",
			CredentialJSON: `{"password":"secret"}`,
		}, "203.0.113.10")
		if err != nil {
			t.Fatalf("ShareLink shadowquic infer: %v", err)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		if got := u.Query().Get("sni"); got != "www.microsoft.com" {
			t.Fatalf("expected inferred sni=www.microsoft.com, got %q in %q", got, link)
		}

		explicitLink, err := p.ShareLink(Node{
			Name:       "sq-explicit",
			Protocol:   TypeShadowQUIC,
			Listen:     "0.0.0.0",
			Port:       443,
			Enabled:    true,
			ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"www.microsoft.com:443","jls_upstream_sni":"custom.example.com","alpn":"h3","congestion_controller":"cubic"}}`,
		}, UserBinding{
			Username:       "alice",
			CredentialJSON: `{"password":"secret"}`,
		}, "203.0.113.10")
		if err != nil {
			t.Fatalf("ShareLink shadowquic explicit: %v", err)
		}
		eu, err := url.Parse(explicitLink)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		if got := eu.Query().Get("sni"); got != "custom.example.com" {
			t.Fatalf("expected explicit sni=custom.example.com, got %q in %q", got, explicitLink)
		}
	})

	t.Run("mieru single port and traffic pattern", func(t *testing.T) {
		link, err := EncodeShareLink(ClientProxyIR{
			Name:     "mieru-1",
			Protocol: TypeMieru,
			Server:   "mieru.example.com",
			Port:     2999,
			Username: "demo-user",
			Password: "demo-password",
			Options: map[string]any{
				"transport":       "TCP",
				"traffic_pattern": "CJgB",
			},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink mieru: %v", err)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		if u.Scheme != "mierus" || u.Host != "mieru.example.com" {
			t.Fatalf("expected mierus:// with bare host, got %q", link)
		}
		q := u.Query()
		if q.Get("handshake-mode") != MieruHandshakeStandard ||
			q.Get("multiplexing") != MieruMultiplexingLow ||
			q.Get("port") != "2999" ||
			q.Get("profile") != "default" ||
			q.Get("protocol") != "TCP" ||
			q.Get("traffic-pattern") != "CJgB" ||
			q.Has("transport") ||
			q.Has("portRange") {
			t.Fatalf("unexpected mierus query: %v", q)
		}
	})

	t.Run("mieru port range and ipv6", func(t *testing.T) {
		link, err := EncodeShareLink(ClientProxyIR{
			Name:     "mieru-range",
			Protocol: TypeMieru,
			Server:   "2001:db8::1",
			Port:     2090,
			PortSpec: "2090-2099",
			Username: "alice",
			Password: "secret",
			Options: map[string]any{
				"transport":      "UDP",
				"multiplexing":   MieruMultiplexingHigh,
				"handshake_mode": MieruHandshakeNoWait,
			},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink mieru range: %v", err)
		}
		if !strings.HasPrefix(link, "mierus://alice:secret@[2001:db8::1]?") {
			t.Fatalf("expected bracketed IPv6 host without :port, got %q", link)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		q := u.Query()
		if q.Get("port") != "2090-2099" ||
			q.Get("protocol") != "UDP" ||
			q.Get("multiplexing") != MieruMultiplexingHigh ||
			q.Get("handshake-mode") != MieruHandshakeNoWait ||
			q.Has("traffic-pattern") ||
			q.Has("transport") ||
			q.Has("portRange") {
			t.Fatalf("unexpected mierus range query: %v", q)
		}
	})

	t.Run("trusttunnel self-signed", func(t *testing.T) {
		link, err := EncodeShareLink(ClientProxyIR{
			Name:       "tt-1",
			Protocol:   TypeTrustTunnel,
			Server:     "203.0.113.10",
			Port:       443,
			Username:   "alice",
			Password:   "secret",
			ServerName: "edge.example.com",
			Security: SecuritySpec{
				Mode: SecurityTLS,
				Cert: &CertRef{Source: "self_signed", CommonName: "edge.example.com"},
				ALPN: []string{"h3"},
			},
			Options: map[string]any{
				"quic":                  true,
				"congestion_controller": "bbr",
			},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink trusttunnel: %v", err)
		}
		if !strings.HasPrefix(link, "tt://?") || strings.Contains(link, "=") {
			t.Fatalf("expected unpadded tt://? link, got %q", link)
		}
		dec, err := DecodeTrustTunnelURI(link)
		if err != nil {
			t.Fatalf("DecodeTrustTunnelURI: %v", err)
		}
		if dec.Version != 1 ||
			dec.Hostname != "203.0.113.10" ||
			len(dec.Addresses) != 1 || dec.Addresses[0] != "203.0.113.10:443" ||
			dec.CustomSNI != "edge.example.com" ||
			dec.SNI != "edge.example.com" ||
			dec.Username != "alice" ||
			dec.Password != "secret" ||
			!dec.SkipVerification ||
			dec.UpstreamProtocol != TrustTunnelUpstreamHTTP3 ||
			dec.Name != "tt-1" {
			t.Fatalf("unexpected decoded tt:// link: %+v", dec)
		}

		h2Link, err := EncodeShareLink(ClientProxyIR{
			Name:     "tt-v6",
			Protocol: TypeTrustTunnel,
			Server:   "2001:db8::1",
			Port:     443,
			Username: "alice",
			Password: "secret",
			Options:  map[string]any{"quic": false},
		})
		if err != nil {
			t.Fatalf("EncodeShareLink trusttunnel ipv6: %v", err)
		}
		decH2, err := DecodeTrustTunnelURI(h2Link)
		if err != nil {
			t.Fatalf("DecodeTrustTunnelURI(ipv6): %v", err)
		}
		if len(decH2.Addresses) != 1 || decH2.Addresses[0] != "[2001:db8::1]:443" || decH2.UpstreamProtocol != TrustTunnelUpstreamHTTP2 || decH2.SkipVerification {
			t.Fatalf("unexpected decoded ipv6 h2 link: %+v", decH2)
		}
	})
}

func TestProtocolShareLinkAdaptersExtended(t *testing.T) {
	cases := []struct {
		name       string
		proto      string
		port       int
		configJSON string
		cert       *CertRef
		credJSON   string
		wantPrefix string
	}{
		{
			name:       "snell",
			proto:      TypeSnell,
			port:       44046,
			configJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"0123456789abcdef0123456789abcdef","version":5,"udp":true}}`,
			credJSON:   `{}`,
			wantPrefix: "snell://192.0.2.10:44046?",
		},
		{
			name:       "shadowquic",
			proto:      TypeShadowQUIC,
			port:       443,
			configJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"edge.example.com:443","alpn":"h3","congestion_controller":"bbr"}}`,
			credJSON:   `{"password":"secret"}`,
			wantPrefix: "shadowquic://alice:secret@192.0.2.10:443?",
		},
		{
			name:       "mieru",
			proto:      TypeMieru,
			port:       2999,
			configJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"TCP"}}`,
			credJSON:   `{"password":"secret"}`,
			wantPrefix: "mierus://alice:secret@192.0.2.10?",
		},
		{
			name:       "trusttunnel",
			proto:      TypeTrustTunnel,
			port:       443,
			configJSON: `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":"tcp+udp","congestion_controller":"bbr"}}`,
			cert:       &CertRef{Source: "self_signed", CommonName: "edge.example.com"},
			credJSON:   `{"password":"secret"}`,
			wantPrefix: "tt://?",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Get(tc.proto)
			if err != nil {
				t.Fatalf("Get(%s): %v", tc.proto, err)
			}
			link, err := p.ShareLink(Node{
				Name:       tc.name + "-1",
				Protocol:   tc.proto,
				Listen:     "0.0.0.0",
				Port:       tc.port,
				Enabled:    true,
				Cert:       tc.cert,
				ConfigJSON: tc.configJSON,
			}, UserBinding{
				Username:       "alice",
				CredentialJSON: tc.credJSON,
			}, "192.0.2.10")
			if err != nil {
				t.Fatalf("%s.ShareLink error: %v", tc.name, err)
			}
			if !strings.HasPrefix(link, tc.wantPrefix) {
				t.Fatalf("%s.ShareLink got %q, want prefix %q", tc.name, link, tc.wantPrefix)
			}
		})
	}
}

func TestAll13ProtocolsIPv6ShareURIs(t *testing.T) {
	priv, pub, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	cert := &CertRef{Source: "self_signed", CommonName: "edge.example.com", FingerprintSHA256: "AA:BB"}
	all := All()
	if len(all) != 13 {
		t.Fatalf("expected 13 protocols, got %d", len(all))
	}

	makeCase := func(pName string) (port int, cfgJSON string, ref *CertRef, credJSON string) {
		switch pName {
		case TypeVLESS:
			return 443, `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"` + priv + `","public_key":"` + pub + `","short_ids":["01020304"]}},"transport":{"type":"raw"},"options":{"flow":"xtls-rprx-vision"}}`, nil, `{"uuid":"11111111-1111-4111-8111-111111111111"}`
		case TypeVMess:
			return 443, `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"cipher":"auto","alter_id":0}}`, cert, `{"uuid":"11111111-1111-4111-8111-111111111111"}`
		case TypeTrojan:
			return 443, `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{}}`, cert, `{"password":"secret"}`
		case TypeHysteria2:
			return 443, `{"schema_version":2,"security":{"mode":"tls","alpn":["h3"]},"transport":{"type":"quic"},"options":{}}`, cert, `{"password":"secret"}`
		case TypeTUIC:
			return 443, `{"schema_version":2,"security":{"mode":"tls","alpn":["h3"]},"transport":{"type":"quic"},"options":{"congestion_controller":"bbr"}}`, cert, `{"uuid":"11111111-1111-4111-8111-111111111111","password":"secret"}`
		case TypeAnyTLS:
			return 443, `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{}}`, cert, `{"password":"secret"}`
		case TypeSS2022:
			return 8388, `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"cipher":"2022-blake3-aes-128-gcm","server_psk":"AAAAAAAAAAAAAAAAAAAAAA==","udp":true}}`, nil, `{"user_psk":"BBBBBBBBBBBBBBBBBBBBBB=="}`
		case TypeSocks5:
			return 1080, `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"udp":true}}`, nil, `{"password":"secret"}`
		case TypeHTTP:
			return 8080, `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{}}`, nil, `{"password":"secret"}`
		case TypeSnell:
			return 44046, `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"psk":"0123456789abcdef0123456789abcdef","version":5,"udp":true}}`, nil, `{}`
		case TypeShadowQUIC:
			return 443, `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"quic"},"options":{"jls_upstream_addr":"edge.example.com:443","alpn":"h3","congestion_controller":"bbr"}}`, nil, `{"password":"secret"}`
		case TypeMieru:
			return 2999, `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"transport":"TCP"}}`, nil, `{"password":"secret"}`
		case TypeTrustTunnel:
			return 443, `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":"tcp,udp","congestion_controller":"bbr"}}`, cert, `{"password":"secret"}`
		default:
			t.Fatalf("unhandled protocol %q", pName)
			return 0, "", nil, ""
		}
	}

	const bareV6 = "2001:db8::10"
	for _, p := range all {
		port, cfgJSON, ref, credJSON := makeCase(p.Name())
		for _, hostInput := range []string{bareV6, "[" + bareV6 + "]"} {
			t.Run(p.Name()+"/"+hostInput, func(t *testing.T) {
				link, err := p.ShareLink(Node{
					Name:       p.Name() + "-v6",
					Protocol:   p.Name(),
					Listen:     "::",
					Port:       port,
					Enabled:    true,
					Cert:       ref,
					ConfigJSON: cfgJSON,
				}, UserBinding{
					Username:       "alice",
					CredentialJSON: credJSON,
				}, hostInput)
				if err != nil {
					t.Fatalf("ShareLink(%s, %q): %v", p.Name(), hostInput, err)
				}
				if link == "" {
					t.Fatalf("ShareLink(%s, %q) returned empty link", p.Name(), hostInput)
				}

				switch p.Name() {
				case TypeVMess:
					raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
					if err != nil {
						t.Fatalf("decode vmess: %v", err)
					}
					var obj map[string]string
					if err := json.Unmarshal(raw, &obj); err != nil {
						t.Fatalf("unmarshal vmess: %v", err)
					}
					if obj["add"] != bareV6 {
						t.Fatalf("vmess add = %q, want bare %q", obj["add"], bareV6)
					}
				case TypeMieru:
					u, err := url.Parse(link)
					if err != nil {
						t.Fatalf("parse mierus URI %q: %v", link, err)
					}
					if u.Scheme != "mierus" || u.Host != "["+bareV6+"]" {
						t.Fatalf("mierus host = %q (scheme=%q), want [%s] without port", u.Host, u.Scheme, bareV6)
					}
					if gotPort := u.Query().Get("port"); gotPort != strconv.Itoa(port) {
						t.Fatalf("mierus query port = %q, want %d", gotPort, port)
					}
				case TypeTrustTunnel:
					dec, err := DecodeTrustTunnelURI(link)
					if err != nil {
						t.Fatalf("DecodeTrustTunnelURI(%q): %v", link, err)
					}
					wantAddr := "[" + bareV6 + "]:" + strconv.Itoa(port)
					if dec.Hostname != bareV6 || len(dec.Addresses) != 1 || dec.Addresses[0] != wantAddr {
						t.Fatalf("tt:// got hostname=%q addresses=%v, want %q / [%s]", dec.Hostname, dec.Addresses, bareV6, wantAddr)
					}
				default:
					u, err := url.Parse(link)
					if err != nil {
						t.Fatalf("parse %s URI %q: %v", p.Name(), link, err)
					}
					wantHost := "[" + bareV6 + "]:" + strconv.Itoa(port)
					if u.Host != wantHost {
						t.Fatalf("%s host = %q, want %q (link=%q)", p.Name(), u.Host, wantHost, link)
					}
				}
			})
		}
	}
}
