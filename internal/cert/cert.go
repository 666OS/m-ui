package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	SourceSelfSigned = "self_signed"
	SourceImported   = "imported"

	DefaultValidDays  = 3650
	MaxValidDays      = 3650
	DefaultCommonName = "localhost"
)

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
		}
	}
	return true
}

type CertData struct {
	Name              string
	Source            string
	CertPEM           string
	KeyPEM            string
	FingerprintSHA256 string
	CommonName        string
	SelfSigned        bool
	ExpiresAt         int64
}

func GenerateSelfSigned(name, commonName string, validDays int, now time.Time) (CertData, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return CertData{}, errs.New(errs.CodeValidationError, "certificate name is required", "provide a unique name for the certificate", nil)
	}
	commonName = strings.TrimSpace(commonName)
	if commonName == "" {
		commonName = DefaultCommonName
	}
	ip := net.ParseIP(commonName)
	if ip == nil && !isValidHostname(commonName) {
		return CertData{}, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid common name %q", commonName), "enter a valid hostname or IPv4/IPv6 address", nil)
	}
	if validDays <= 0 {
		validDays = DefaultValidDays
	} else if validDays > MaxValidDays {
		return CertData{}, errs.New(errs.CodeValidationError, fmt.Sprintf("valid_days must be between 1 and %d", MaxValidDays), fmt.Sprintf("choose a validity period of %d days or less", MaxValidDays), nil)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertData{}, errs.New(errs.CodeInvalidCert, "failed to generate ECDSA P-256 key", "check system entropy source", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return CertData{}, errs.New(errs.CodeInvalidCert, "failed to generate certificate serial", "check system entropy source", err)
	}

	notBefore := now.UTC().Add(-5 * time.Minute)
	notAfter := now.UTC().Add(time.Duration(validDays) * 24 * time.Hour)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{commonName}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return CertData{}, errs.New(errs.CodeInvalidCert, "failed to create self-signed certificate", "verify certificate parameters", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return CertData{}, errs.New(errs.CodeInvalidCert, "failed to marshal EC private key", "retry certificate generation", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return CertData{
		Name:              name,
		Source:            SourceSelfSigned,
		CertPEM:           string(certPEM),
		KeyPEM:            string(keyPEM),
		FingerprintSHA256: FingerprintSHA256(der),
		CommonName:        commonName,
		SelfSigned:        true,
		ExpiresAt:         notAfter.Unix(),
	}, nil
}

// IsSelfSignedLeaf reports whether leaf is cryptographically self-signed
// without requiring KeyUsageCertSign (leaf certs often omit it).
func IsSelfSignedLeaf(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	if !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) {
		return false
	}
	return leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

func IsSelfSignedPEM(certPEM string) bool {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return IsSelfSignedLeaf(leaf)
}

func ValidateAndParsePEM(name, certPEM, keyPEM string) (CertData, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return CertData{}, errs.New(errs.CodeValidationError, "certificate name is required", "provide a unique name for the certificate", nil)
	}
	certPEM = strings.TrimSpace(certPEM) + "\n"
	keyPEM = strings.TrimSpace(keyPEM) + "\n"

	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return CertData{}, errs.New(
			errs.CodeInvalidCert,
			fmt.Sprintf("invalid PEM certificate or mismatched private key: %v", err),
			"provide a matching PEM-encoded certificate chain and unencrypted private key",
			err,
		)
	}
	if len(pair.Certificate) == 0 {
		return CertData{}, errs.New(errs.CodeInvalidCert, "PEM contains no certificate blocks", "include at least one CERTIFICATE PEM block", nil)
	}

	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return CertData{}, errs.New(errs.CodeInvalidCert, "failed to parse leaf X.509 certificate", "check PEM certificate integrity", err)
	}

	cn := leaf.Subject.CommonName
	if cn == "" && len(leaf.DNSNames) > 0 {
		cn = leaf.DNSNames[0]
	}

	return CertData{
		Name:              name,
		Source:            SourceImported,
		CertPEM:           certPEM,
		KeyPEM:            keyPEM,
		FingerprintSHA256: FingerprintSHA256(leaf.Raw),
		CommonName:        cn,
		SelfSigned:        IsSelfSignedLeaf(leaf),
		ExpiresAt:         leaf.NotAfter.Unix(),
	}, nil
}

func FingerprintSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	raw := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		parts = append(parts, raw[i:i+2])
	}
	return strings.Join(parts, ":")
}

func ShortFingerprint(fp string) string {
	clean := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
	if len(clean) >= 8 {
		return clean[:8]
	}
	return clean
}

func CertFilePaths(certsDir string, id int64, fingerprintSHA256 string) (certPath string, keyPath string) {
	fp8 := ShortFingerprint(fingerprintSHA256)
	if fp8 == "" {
		return "", ""
	}
	return filepath.Join(certsDir, fmt.Sprintf("cert-%d-%s.crt", id, fp8)),
		filepath.Join(certsDir, fmt.Sprintf("cert-%d-%s.key", id, fp8))
}

func RemoveCertFiles(certsDir string, id int64, fingerprintSHA256 string) {
	certPath, keyPath := CertFilePaths(certsDir, id, fingerprintSHA256)
	if certPath != "" {
		_ = os.Remove(certPath)
	}
	if keyPath != "" {
		_ = os.Remove(keyPath)
	}
}

func MaterializeFiles(certsDir string, id int64, certPEM, keyPEM string) (certPath string, keyPath string, err error) {
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return "", "", errs.New(errs.CodePermissionDenied, "failed to create certs directory", "check data directory permissions", err)
	}
	fp := ""
	if block, _ := pem.Decode([]byte(certPEM)); block != nil {
		fp = FingerprintSHA256(block.Bytes)
	}
	certPath, keyPath = CertFilePaths(certsDir, id, fp)

	certBytes := []byte(certPEM)
	keyBytes := []byte(keyPEM)
	certMatch := fileBytesEqual(certPath, certBytes)
	keyMatch := fileBytesEqual(keyPath, keyBytes)
	if certMatch && keyMatch {
		return certPath, keyPath, nil
	}

	if !certMatch {
		if err := os.WriteFile(certPath, certBytes, 0o644); err != nil {
			return "", "", errs.New(errs.CodePermissionDenied, "failed to write certificate file", "check certs directory permissions", err)
		}
	}
	if !keyMatch {
		if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
			if !certMatch {
				_ = os.Remove(certPath)
			}
			return "", "", errs.New(errs.CodePermissionDenied, "failed to write private key file", "check certs directory permissions", err)
		}
	}
	return certPath, keyPath, nil
}

func fileBytesEqual(path string, want []byte) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != int64(len(want)) {
		return false
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return bytes.Equal(got, want)
}
