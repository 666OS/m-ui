package cert

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateSelfSignedAndMaterialize(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	c, err := GenerateSelfSigned("hy2-default", "example.com", 365, now)
	if err != nil {
		t.Fatalf("GenerateSelfSigned failed: %v", err)
	}
	if c.Source != SourceSelfSigned {
		t.Fatalf("expected source=%s, got %s", SourceSelfSigned, c.Source)
	}
	if c.CommonName != "example.com" {
		t.Fatalf("unexpected common_name: %s", c.CommonName)
	}
	if len(strings.Split(c.FingerprintSHA256, ":")) != 32 {
		t.Fatalf("expected 32 colon-separated SHA256 bytes, got %q", c.FingerprintSHA256)
	}
	if c.ExpiresAt <= now.Unix() {
		t.Fatalf("expected future expiry, got %d", c.ExpiresAt)
	}

	parsed, err := ValidateAndParsePEM(c.Name, c.CertPEM, c.KeyPEM)
	if err != nil {
		t.Fatalf("ValidateAndParsePEM failed on generated cert: %v", err)
	}
	if parsed.FingerprintSHA256 != c.FingerprintSHA256 {
		t.Fatalf("fingerprint mismatch: %s != %s", parsed.FingerprintSHA256, c.FingerprintSHA256)
	}

	dir := filepath.Join(t.TempDir(), "certs")
	certPath, keyPath, err := MaterializeFiles(dir, 7, c.CertPEM, c.KeyPEM)
	if err != nil {
		t.Fatalf("MaterializeFiles failed: %v", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected key file perm 0600, err=%v info=%v", err, keyInfo)
	}
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("cert file missing: %v", err)
	}
}

func TestValidateAndParsePEMRejectsMismatchedKey(t *testing.T) {
	now := time.Now()
	c1, err := GenerateSelfSigned("c1", "a.example.com", 30, now)
	if err != nil {
		t.Fatalf("generate c1: %v", err)
	}
	c2, err := GenerateSelfSigned("c2", "b.example.com", 30, now)
	if err != nil {
		t.Fatalf("generate c2: %v", err)
	}

	if _, err := ValidateAndParsePEM("bad", c1.CertPEM, c2.KeyPEM); err == nil {
		t.Fatal("expected error for mismatched cert and key")
	}
	if _, err := ValidateAndParsePEM("bad", "not-pem", "not-pem"); err == nil {
		t.Fatal("expected error for malformed PEM")
	}
}

func parseLeaf(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("failed to decode certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return leaf
}

func TestGenerateSelfSignedSANValidationAndKeyUsage(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	domCert, err := GenerateSelfSigned("dom", "node.example.com", 365, now)
	if err != nil {
		t.Fatalf("domain cert: %v", err)
	}
	domLeaf := parseLeaf(t, domCert.CertPEM)
	if len(domLeaf.DNSNames) != 1 || domLeaf.DNSNames[0] != "node.example.com" || len(domLeaf.IPAddresses) != 0 {
		t.Fatalf("unexpected domain SANs: dns=%v ips=%v", domLeaf.DNSNames, domLeaf.IPAddresses)
	}
	if domLeaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatalf("expected KeyUsageDigitalSignature set, got %v", domLeaf.KeyUsage)
	}
	if domLeaf.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
		t.Fatalf("expected KeyUsageKeyEncipherment unset for ECDSA, got %v", domLeaf.KeyUsage)
	}

	if _, err := GenerateSelfSigned("local", "localhost", 30, now); err != nil {
		t.Fatalf("expected localhost valid, got %v", err)
	}

	v4Cert, err := GenerateSelfSigned("v4", "203.0.113.10", 365, now)
	if err != nil {
		t.Fatalf("ipv4 cert: %v", err)
	}
	v4Leaf := parseLeaf(t, v4Cert.CertPEM)
	if len(v4Leaf.DNSNames) != 0 || len(v4Leaf.IPAddresses) != 1 || !v4Leaf.IPAddresses[0].Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("unexpected IPv4 SANs: dns=%v ips=%v", v4Leaf.DNSNames, v4Leaf.IPAddresses)
	}

	v6Cert, err := GenerateSelfSigned("v6", "2001:db8::1", 365, now)
	if err != nil {
		t.Fatalf("ipv6 cert: %v", err)
	}
	v6Leaf := parseLeaf(t, v6Cert.CertPEM)
	if len(v6Leaf.DNSNames) != 0 || len(v6Leaf.IPAddresses) != 1 || !v6Leaf.IPAddresses[0].Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("unexpected IPv6 SANs: dns=%v ips=%v", v6Leaf.DNSNames, v6Leaf.IPAddresses)
	}

	for _, badCN := range []string{"", "   ", "bad host", "https://example.com", "example.com/path", "-bad.example.com", "bad-.example.com", "a..b", "bad\nname"} {
		if _, err := GenerateSelfSigned("bad", badCN, 30, now); err == nil {
			t.Fatalf("expected GenerateSelfSigned to reject commonName %q", badCN)
		}
	}

	if _, err := GenerateSelfSigned("too-long", "node.example.com", 3651, now); err == nil {
		t.Fatal("expected GenerateSelfSigned to reject validDays > 3650")
	}
}
