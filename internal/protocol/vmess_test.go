package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func generateTestCertFiles(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestVMessProtocolRegistryAndValidation(t *testing.T) {
	p, err := Get(TypeVMess)
	if err != nil {
		t.Fatalf("Get(vmess): %v", err)
	}
	if p.Label() != "VMess" {
		t.Fatalf("unexpected label: %q", p.Label())
	}
	caps := p.Capabilities()
	if caps.DefaultSecurity != SecurityNone || caps.DefaultTransport != TransportRaw {
		t.Fatalf("unexpected defaults: %+v", caps)
	}

	_, credJSON, err := p.GenerateCredential("alice", `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"alter_id":0}}`)
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	var cred VMessCredential
	if err := json.Unmarshal([]byte(credJSON), &cred); err != nil || !IsValidUUID(cred.UUID) || cred.AlterID != 0 {
		t.Fatalf("unexpected credential: %s err=%v", credJSON, err)
	}

	validNode := Node{
		Name:       "vmess-1",
		Protocol:   TypeVMess,
		Listen:     "127.0.0.1",
		Port:       10086,
		Enabled:    true,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"alter_id":0}}`,
	}
	if err := p.ValidateNode(validNode, []UserBinding{{Username: "alice", CredentialJSON: credJSON}}); err != nil {
		t.Fatalf("ValidateNode valid: %v", err)
	}

	badAlter := validNode
	badAlter.ConfigJSON = `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"alter_id":-1}}`
	if err := p.ValidateNode(badAlter, nil); err == nil {
		t.Fatal("expected error for negative alter_id")
	}

	if err := p.ValidateNode(validNode, []UserBinding{{Username: "alice", CredentialJSON: `{"uuid":"not-a-uuid"}`}}); err == nil {
		t.Fatal("expected error for invalid UUID")
	}
}

func TestVMessShareLinkEncoding(t *testing.T) {
	p, _ := Get(TypeVMess)
	uuid := "22222222-2222-4222-8222-222222222222"
	user := UserBinding{Username: "alice", CredentialJSON: `{"uuid":"` + uuid + `","alter_id":0}`}

	t.Run("ws-tls", func(t *testing.T) {
		node := Node{
			Name:       "vmess-ws",
			Protocol:   TypeVMess,
			Listen:     "0.0.0.0",
			Port:       443,
			Enabled:    true,
			Cert:       &CertRef{ID: 1, CertPath: "/tmp/c.pem", KeyPath: "/tmp/k.pem", CommonName: "example.com"},
			ConfigJSON: `{"schema_version":2,"security":{"mode":"tls","alpn":["http/1.1"]},"transport":{"type":"ws","ws_path":"/vmess"},"options":{"alter_id":0}}`,
		}
		link, err := p.ShareLink(node, user, "edge.example.com")
		if err != nil {
			t.Fatalf("ShareLink: %v", err)
		}
		if !strings.HasPrefix(link, "vmess://") {
			t.Fatalf("expected vmess:// prefix, got %q", link)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			t.Fatalf("decode base64: %v", err)
		}
		var payload map[string]string
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if payload["v"] != "2" || payload["id"] != uuid || payload["aid"] != "0" || payload["scy"] != "auto" ||
			payload["net"] != "ws" || payload["path"] != "/vmess" || payload["tls"] != "tls" || payload["sni"] != "example.com" || payload["alpn"] != "http/1.1" {
			t.Fatalf("unexpected vmess share payload: %+v", payload)
		}
	})

	t.Run("grpc-reality", func(t *testing.T) {
		priv, pub, err := GenerateRealityKeypair()
		if err != nil {
			t.Fatalf("GenerateRealityKeypair: %v", err)
		}
		node := Node{
			Name:       "vmess-reality",
			Protocol:   TypeVMess,
			Listen:     "0.0.0.0",
			Port:       443,
			Enabled:    true,
			ConfigJSON: `{"schema_version":2,"security":{"mode":"reality","reality":{"dest":"www.microsoft.com:443","private_key":"` + priv + `","public_key":"` + pub + `","server_names":["www.microsoft.com"],"short_ids":["0123abcd"]}},"transport":{"type":"grpc","grpc_service_name":"GunService"},"options":{"alter_id":0}}`,
		}
		link, err := p.ShareLink(node, user, "node.example.com")
		if err != nil {
			t.Fatalf("ShareLink: %v", err)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			t.Fatalf("decode base64: %v", err)
		}
		var payload map[string]string
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if payload["net"] != "grpc" || payload["path"] != "GunService" || payload["tls"] != "reality" ||
			payload["pbk"] != pub || payload["sid"] != "0123abcd" || payload["sni"] != "www.microsoft.com" {
			t.Fatalf("unexpected reality vmess payload: %+v", payload)
		}
	})
}

func TestVMessOutboundValidationAndCompile(t *testing.T) {
	schema, ok := GetOutboundSchema(OutboundVMess)
	if !ok {
		t.Fatal("missing vmess outbound schema")
	}
	if !schema.SupportsUUID || !schema.SupportsAlterID || !schema.SupportsCipher || schema.SupportsPassword {
		t.Fatalf("unexpected vmess schema flags: %+v", schema)
	}
	if len(schema.Ciphers) != len(allowedVMessCiphers) {
		t.Fatalf("unexpected vmess ciphers: %+v", schema.Ciphers)
	}

	udpTrue := true
	spec := OutboundSpec{
		Name:    "vmess-out-ws",
		Type:    OutboundVMess,
		Server:  "example.com",
		Port:    443,
		Enabled: true,
		Config: OutboundConfig{
			UUID:    "22222222-2222-4222-8222-222222222222",
			AlterID: 0,
			Cipher:  "aes-128-gcm",
			UDP:     &udpTrue,
			Security: SecuritySpec{
				Mode: SecurityTLS,
				ALPN: []string{"http/1.1"},
			},
			Transport: TransportSpec{
				Type:   TransportWS,
				WSPath: "/vmess",
			},
			WSHeaders: map[string]string{"Host": "cdn.example.com"},
			TLS: &OutboundTLSOptions{
				ServerName:        "cdn.example.com",
				ClientFingerprint: "chrome",
			},
		},
	}
	m, err := CompileOutboundProxy(spec)
	if err != nil {
		t.Fatalf("CompileOutboundProxy: %v", err)
	}
	if m["type"] != "vmess" || m["cipher"] != "aes-128-gcm" || m["alterId"] != 0 || m["tls"] != true ||
		m["network"] != "ws" || m["udp"] != true || m["servername"] != "cdn.example.com" || m["client-fingerprint"] != "chrome" {
		t.Fatalf("unexpected compiled proxy: %+v", m)
	}

	badCipher := spec
	badCipher.Config.Cipher = "invalid-cipher"
	if _, err := NormalizeAndValidateOutbound(badCipher); err == nil {
		t.Fatal("expected error for invalid vmess cipher")
	}

	badAid := spec
	badAid.Config.AlterID = -2
	if _, err := NormalizeAndValidateOutbound(badAid); err == nil {
		t.Fatal("expected error for negative alter_id")
	}
}

func TestVMessMihomoConfigValidation(t *testing.T) {
	mihomoBin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary is required for VMess config validation: %v", err)
	}

	tmpDir := t.TempDir()
	certPath, keyPath := generateTestCertFiles(t, tmpDir)
	priv, pub, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	uuid := "22222222-2222-4222-8222-222222222222"
	user := UserBinding{Username: "alice", CredentialJSON: `{"uuid":"` + uuid + `","alter_id":0}`}

	inbounds := []ResolvedInboundIR{
		{
			Base:      BaseSpec{Name: "vmess-in-none", Protocol: TypeVMess, Listen: "127.0.0.1", Port: 21001, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityNone},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"alter_id":0}`),
		},
		{
			Base:      BaseSpec{Name: "vmess-in-tls", Protocol: TypeVMess, Listen: "127.0.0.1", Port: 21002, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityTLS, Cert: &CertRef{ID: 1, CertPath: certPath, KeyPath: keyPath, CommonName: "example.com"}},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"alter_id":0}`),
		},
		{
			Base:      BaseSpec{Name: "vmess-in-ws", Protocol: TypeVMess, Listen: "127.0.0.1", Port: 21003, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityTLS, Cert: &CertRef{ID: 1, CertPath: certPath, KeyPath: keyPath, CommonName: "example.com"}},
			Transport: TransportSpec{Type: TransportWS, WSPath: "/ws"},
			Options:   json.RawMessage(`{"alter_id":0}`),
		},
		{
			Base:      BaseSpec{Name: "vmess-in-grpc", Protocol: TypeVMess, Listen: "127.0.0.1", Port: 21004, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityTLS, Cert: &CertRef{ID: 1, CertPath: certPath, KeyPath: keyPath, CommonName: "example.com"}},
			Transport: TransportSpec{Type: TransportGRPC, GRPCServiceName: "GunService"},
			Options:   json.RawMessage(`{"alter_id":0}`),
		},
		{
			Base:     BaseSpec{Name: "vmess-in-reality", Protocol: TypeVMess, Listen: "127.0.0.1", Port: 21005, Enabled: true},
			Security: SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{Dest: "www.microsoft.com:443", PrivateKey: priv, PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"alter_id":0}`),
		},
	}

	listeners := make([]map[string]any, 0, len(inbounds))
	for _, ir := range inbounds {
		l, err := CompileListener(ir, []UserBinding{user})
		if err != nil {
			t.Fatalf("CompileListener(%s): %v", ir.Base.Name, err)
		}
		listeners = append(listeners, l)
	}

	udpTrue := true
	outbounds := []OutboundSpec{
		{
			Name: "vmess-out-none", Type: OutboundVMess, Server: "127.0.0.1", Port: 21001, Enabled: true,
			Config: OutboundConfig{UUID: uuid, AlterID: 0, Cipher: "auto", UDP: &udpTrue, Security: SecuritySpec{Mode: SecurityNone}, Transport: TransportSpec{Type: TransportRaw}},
		},
		{
			Name: "vmess-out-tls", Type: OutboundVMess, Server: "127.0.0.1", Port: 21002, Enabled: true,
			Config: OutboundConfig{UUID: uuid, AlterID: 0, Cipher: "aes-128-gcm", UDP: &udpTrue, Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportRaw}, TLS: &OutboundTLSOptions{ServerName: "example.com", SkipCertVerify: true}},
		},
		{
			Name: "vmess-out-ws", Type: OutboundVMess, Server: "127.0.0.1", Port: 21003, Enabled: true,
			Config: OutboundConfig{UUID: uuid, AlterID: 0, Cipher: "chacha20-poly1305", UDP: &udpTrue, Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportWS, WSPath: "/ws"}, WSHeaders: map[string]string{"Host": "example.com"}, TLS: &OutboundTLSOptions{ServerName: "example.com", ClientFingerprint: "chrome", SkipCertVerify: true}},
		},
		{
			Name: "vmess-out-grpc", Type: OutboundVMess, Server: "127.0.0.1", Port: 21004, Enabled: true,
			Config: OutboundConfig{UUID: uuid, AlterID: 0, Cipher: "auto", UDP: &udpTrue, Security: SecuritySpec{Mode: SecurityTLS}, Transport: TransportSpec{Type: TransportGRPC, GRPCServiceName: "GunService"}, TLS: &OutboundTLSOptions{ServerName: "example.com", SkipCertVerify: true}},
		},
		{
			Name: "vmess-out-reality", Type: OutboundVMess, Server: "127.0.0.1", Port: 21005, Enabled: true,
			Config: OutboundConfig{UUID: uuid, AlterID: 0, Cipher: "auto", UDP: &udpTrue, Security: SecuritySpec{Mode: SecurityReality, Reality: &RealitySpec{PublicKey: pub, ServerNames: []string{"www.microsoft.com"}, ShortIDs: []string{"0123abcd"}}}, Transport: TransportSpec{Type: TransportRaw}, TLS: &OutboundTLSOptions{ServerName: "www.microsoft.com", ClientFingerprint: "chrome"}},
		},
	}

	proxies := make([]map[string]any, 0, len(outbounds))
	for _, ob := range outbounds {
		cp, err := CompileOutboundClientProxy(ob)
		if err != nil {
			t.Fatalf("CompileOutboundClientProxy(%s): %v", ob.Name, err)
		}
		p, err := CompileMihomoProxy(cp)
		if err != nil {
			t.Fatalf("CompileMihomoProxy(%s): %v", ob.Name, err)
		}
		proxies = append(proxies, p)
	}

	cfg := map[string]any{
		"log-level": "warning",
		"listeners": listeners,
		"proxies":   proxies,
		"rules":     []string{"MATCH,DIRECT"},
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(mihomoBin, "-t", "-d", tmpDir, "-f", cfgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mihomo -t failed: %v\noutput:\n%s\nconfig:\n%s", err, string(out), string(b))
	}
}
