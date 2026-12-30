package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func makeCASignedCertPEM(t *testing.T, cn string) (leafPEM, keyPEM string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"TestCA"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"TestCA"}},
		DNSNames:              []string{cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestImportedSelfSignedVsCAInLinksAndSubscription(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	paths := config.DefaultPaths(filepath.Join(dir, "data"), filepath.Join(dir, "run"), "mihomo")
	ctrl := &fakeController{}
	pipeline := mihomo.NewPipeline(paths, &fakeValidator{}, ctrl)
	app := NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })
	if err := st.SetSetting(ctx, store.SettingPublicHost, "edge.example.com"); err != nil {
		t.Fatalf("SetSetting public_host: %v", err)
	}

	selfData, err := cert.GenerateSelfSigned("ext-self", "edge.example.com", 365, time.Now())
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	selfRec, err := app.ImportCert(ctx, "imported-self", selfData.CertPEM, selfData.KeyPEM)
	if err != nil {
		t.Fatalf("ImportCert self: %v", err)
	}
	if selfRec.Source != cert.SourceImported {
		t.Fatalf("expected source=imported, got %s", selfRec.Source)
	}

	caLeafPEM, caKeyPEM := makeCASignedCertPEM(t, "edge.example.com")
	caRec, err := app.ImportCert(ctx, "imported-ca", caLeafPEM, caKeyPEM)
	if err != nil {
		t.Fatalf("ImportCert CA: %v", err)
	}

	inSelf, err := app.CreateInbound(ctx, store.Inbound{
		Name: "hy2-self", Protocol: protocol.TypeHysteria2, Port: 24443, Enabled: true, CertID: &selfRec.ID,
	})
	if err != nil {
		t.Fatalf("create hy2-self: %v", err)
	}
	inCA, err := app.CreateInbound(ctx, store.Inbound{
		Name: "hy2-ca", Protocol: protocol.TypeHysteria2, Port: 24444, Enabled: true, CertID: &caRec.ID,
	})
	if err != nil {
		t.Fatalf("create hy2-ca: %v", err)
	}

	u, err := app.CreateUser(ctx, "alice", "", true)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, u.ID, []int64{inSelf.ID, inCA.ID}); err != nil {
		t.Fatalf("bind user: %v", err)
	}

	links, err := app.UserLinksForFamily(ctx, u.ID, "edge.example.com", "")
	if err != nil || len(links) != 2 {
		t.Fatalf("UserLinksForFamily: len=%d err=%v", len(links), err)
	}
	byName := map[string]string{}
	for _, l := range links {
		byName[l.InboundName] = l.ShareLink
	}
	if !strings.Contains(byName["hy2-self"], "pinSHA256=") || !strings.Contains(byName["hy2-self"], "insecure=1") {
		t.Fatalf("expected imported self-signed hy2 link to include pinSHA256 & insecure=1, got %s", byName["hy2-self"])
	}
	if strings.Contains(byName["hy2-ca"], "pinSHA256=") || strings.Contains(byName["hy2-ca"], "insecure=") {
		t.Fatalf("expected CA-signed hy2 link without insecure/pinSHA256, got %s", byName["hy2-ca"])
	}

	subResp, err := app.RenderSubscriptionCached(ctx, u.SubToken, "raw", "edge.example.com", "")
	if err != nil {
		t.Fatalf("RenderSubscriptionCached: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(subResp.Body), "\n") {
		if strings.Contains(line, "#hy2-self") && (!strings.Contains(line, "pinSHA256=") || !strings.Contains(line, "insecure=1")) {
			t.Fatalf("snapshot subscription hy2-self missing pinSHA256/insecure=1: %s", line)
		}
		if strings.Contains(line, "#hy2-ca") && (strings.Contains(line, "pinSHA256=") || strings.Contains(line, "insecure=")) {
			t.Fatalf("snapshot subscription hy2-ca must not contain insecure/pinSHA256: %s", line)
		}
	}
}

func TestAutoCertFallbackForIPPublicHost(t *testing.T) {
	cases := []struct {
		name       string
		publicHost string
		wantCN     string
		wantSNI    string
		forbidSNI  bool
	}{
		{name: "ipv4", publicHost: "203.0.113.10", wantCN: cert.DefaultCommonName, forbidSNI: true},
		{name: "ipv6_bracket", publicHost: "[2001:db8::1]", wantCN: cert.DefaultCommonName, forbidSNI: true},
		{name: "domain", publicHost: "node.example.com", wantCN: "node.example.com", wantSNI: "sni=node.example.com"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() { _ = st.Close() })

			paths := config.DefaultPaths(filepath.Join(dir, "data"), filepath.Join(dir, "run"), "mihomo")
			ctrl := &fakeController{}
			pipeline := mihomo.NewPipeline(paths, &fakeValidator{}, ctrl)
			app := NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })
			if err := st.SetSetting(ctx, store.SettingPublicHost, tc.publicHost); err != nil {
				t.Fatalf("SetSetting public_host: %v", err)
			}

			inb, err := app.CreateInbound(ctx, store.Inbound{
				Name: "hy2-auto", Protocol: protocol.TypeHysteria2, Port: 24445, Enabled: true,
			})
			if err != nil || inb.CertID == nil {
				t.Fatalf("CreateInbound auto-cert failed: inb=%+v err=%v", inb, err)
			}
			certRec, err := st.GetCertificate(ctx, *inb.CertID)
			if err != nil {
				t.Fatalf("GetCertificate: %v", err)
			}
			if certRec.CommonName != tc.wantCN {
				t.Fatalf("expected auto cert CN=%q for public_host=%q, got %q", tc.wantCN, tc.publicHost, certRec.CommonName)
			}
			block, _ := pem.Decode([]byte(certRec.CertPEM))
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if tc.forbidSNI && len(leaf.IPAddresses) != 0 {
				t.Fatalf("expected no IP SANs for IP public_host=%q, got %v", tc.publicHost, leaf.IPAddresses)
			}

			u, err := app.CreateUser(ctx, "alice", "", true)
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			if _, err := app.ReplaceUserInbounds(ctx, u.ID, []int64{inb.ID}); err != nil {
				t.Fatalf("ReplaceUserInbounds: %v", err)
			}
			links, err := app.UserLinksForFamily(ctx, u.ID, tc.publicHost, "")
			if err != nil || len(links) != 1 {
				t.Fatalf("UserLinksForFamily: len=%d err=%v", len(links), err)
			}
			link := links[0].ShareLink
			if tc.forbidSNI && strings.Contains(link, "sni=") {
				t.Fatalf("expected no sni= on remote link for IP public_host=%q, got %s", tc.publicHost, link)
			}
			if tc.wantSNI != "" && !strings.Contains(link, tc.wantSNI) {
				t.Fatalf("expected %q in link for domain public_host=%q, got %s", tc.wantSNI, tc.publicHost, link)
			}
		})
	}
}
