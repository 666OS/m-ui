package protocol

import (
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
				t.Fatalf("same-host EncodeShareLink: %v", err)
			}
			if strings.Contains(sameLink, "sni=") {
				t.Fatalf("%s link must omit redundant sni when equal to server: %s", tc.name, sameLink)
			}
			for _, sub := range tc.wantSelf {
				if !strings.Contains(sameLink, sub) {
					t.Fatalf("same-host self_signed %s link missing %q: %s", tc.name, sub, sameLink)
				}
			}
			if strings.Contains(sameLink, "/?") {
				t.Fatalf("same-host %s link must not contain redundant '/?': %s", tc.name, sameLink)
			}
		})
	}
}
