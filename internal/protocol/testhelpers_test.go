package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func requireMihomo(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("mihomo")
	if err == nil {
		return bin
	}
	if os.Getenv("MUI_REQUIRE_MIHOMO") == "1" {
		t.Fatalf("mihomo binary required (MUI_REQUIRE_MIHOMO=1): %v", err)
	}
	t.Skipf("mihomo binary not installed locally: %v", err)
	return ""
}

func makeSemanticJSON(t *testing.T, sec SecuritySpec, tr TransportSpec, opts any) string {
	t.Helper()
	bOpts, err := json.Marshal(opts)
	if err != nil {
		t.Fatalf("marshal opts: %v", err)
	}
	b, err := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security:      sec,
		Transport:     tr,
		Options:       bOpts,
	})
	if err != nil {
		t.Fatalf("marshal semantic config: %v", err)
	}
	return string(b)
}

func writeTestSelfSignedCert(t *testing.T, dir, cn string) *CertRef {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return &CertRef{
		ID:         1,
		CertPath:   certPath,
		KeyPath:    keyPath,
		CommonName: cn,
	}
}
