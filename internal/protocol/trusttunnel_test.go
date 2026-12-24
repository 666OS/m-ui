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
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"gopkg.in/yaml.v3"
)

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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return &CertRef{
		ID:         1,
		CertPath:   certPath,
		KeyPath:    keyPath,
		CommonName: cn,
	}
}

func TestTrustTunnelProtocolRegistryAndValidation(t *testing.T) {
	p, err := Get(TypeTrustTunnel)
	if err != nil {
		t.Fatalf("Get(trusttunnel): %v", err)
	}
	if p.Label() != "TrustTunnel" {
		t.Fatalf("unexpected label: %q", p.Label())
	}
	caps := p.Capabilities()
	if caps.DefaultSecurity != SecurityTLS || len(caps.SecurityModes) != 1 || caps.SecurityModes[0] != SecurityTLS || !caps.RequiresCertForTLS {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if len(p.Schema()) != 2 {
		t.Fatalf("expected 2 schema fields, got %d", len(p.Schema()))
	}
	defaults, err := p.Defaults()
	if err != nil {
		t.Fatalf("Defaults(): %v", err)
	}
	var defEnv SemanticConfigV2
	if err := json.Unmarshal([]byte(defaults), &defEnv); err != nil || defEnv.SchemaVersion != SemanticSchemaVersion {
		t.Fatalf("expected schema_version=2 defaults, got %q err=%v", defaults, err)
	}
	opts, err := decodeTrustTunnelOptions(string(defEnv.Options))
	if err != nil || !opts.hasUDP || opts.cc != TrustTunnelCCBBR {
		t.Fatalf("unexpected defaults %q -> %+v err=%v", defaults, opts, err)
	}

	key, credJSON, err := p.GenerateCredential("alice", defaults)
	if err != nil || key != "alice" {
		t.Fatalf("GenerateCredential failed: key=%q err=%v", key, err)
	}
	var cred UserPassCredential
	if err := json.Unmarshal([]byte(credJSON), &cred); err != nil || cred.Password == "" {
		t.Fatalf("invalid generated credential: %q err=%v", credJSON, err)
	}

	cert := writeTestSelfSignedCert(t, t.TempDir(), "tt.example.com")
	users := []UserBinding{{Username: "alice", InboundKey: key, CredentialJSON: credJSON}}
	validNode := Node{
		Name:       "tt-1",
		Protocol:   TypeTrustTunnel,
		Listen:     "0.0.0.0",
		Port:       10821,
		Enabled:    true,
		Cert:       cert,
		ConfigJSON: `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":"tcp,udp","congestion_controller":"bbr"}}`,
	}
	listener, err := p.BuildListener(validNode, users)
	if err != nil {
		t.Fatalf("BuildListener valid: %v", err)
	}
	userList, ok := listener["users"].([]map[string]string)
	if !ok || len(userList) != 1 || userList[0]["username"] != "alice" || userList[0]["password"] != cred.Password {
		t.Fatalf("expected users []map[string]string with alice, got %T %#v", listener["users"], listener["users"])
	}
	if listener["type"] != "trusttunnel" || !reflect.DeepEqual(listener["network"], []string{"tcp", "udp"}) || listener["congestion-controller"] != "bbr" {
		t.Fatalf("unexpected listener: %#v", listener)
	}
	if listener["certificate"] != cert.CertPath || listener["private-key"] != cert.KeyPath {
		t.Fatalf("missing cert fields: %#v", listener)
	}

	tcpOnlyNode := validNode
	tcpOnlyNode.ConfigJSON = `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":"tcp","congestion_controller":"bbr"}}`
	tcpListener, err := p.BuildListener(tcpOnlyNode, users)
	if err != nil {
		t.Fatalf("BuildListener tcp-only: %v", err)
	}
	if !reflect.DeepEqual(tcpListener["network"], []string{"tcp"}) {
		t.Fatalf("expected network [tcp], got %#v", tcpListener["network"])
	}
	if _, hasCC := tcpListener["congestion-controller"]; hasCC {
		t.Fatalf("expected congestion-controller omitted for tcp-only: %#v", tcpListener)
	}

	sliceNode := validNode
	sliceNode.ConfigJSON = `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":["tcp","udp"]}}`
	if _, err := p.BuildListener(sliceNode, users); err != nil {
		t.Fatalf("BuildListener slice network: %v", err)
	}

	link, err := p.ShareLink(validNode, users[0], "example.com")
	if err != nil || !strings.HasPrefix(link, "tt://?") || strings.Contains(link, "=") {
		t.Fatalf("expected unpadded tt://? ShareLink, got %q err=%v", link, err)
	}
	decoded, err := DecodeTrustTunnelURI(link)
	if err != nil {
		t.Fatalf("DecodeTrustTunnelURI: %v", err)
	}
	if decoded.Version != 1 || decoded.Hostname != "example.com" || decoded.CustomSNI != "tt.example.com" || decoded.SNI != "tt.example.com" || decoded.Username != "alice" || decoded.Password != cred.Password || decoded.UpstreamProtocol != TrustTunnelUpstreamHTTP3 || decoded.Name != "tt-1" {
		t.Fatalf("unexpected decoded tt:// link: %+v", decoded)
	}

	var unknownBuf []byte
	unknownBuf, _ = appendTTLV(unknownBuf, ttTagVersion, []byte{1})
	unknownBuf, _ = appendTTLV(unknownBuf, 0x3E, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	unknownBuf, _ = appendTTLVString(unknownBuf, ttTagHostname, "fwd.example.com")
	unknownBuf, _ = appendTTLVString(unknownBuf, ttTagAddresses, "fwd.example.com:443")
	unknownURI := "tt://?" + base64.RawURLEncoding.EncodeToString(unknownBuf) + "#frag-name"
	fwd, err := DecodeTrustTunnelURI(unknownURI)
	if err != nil {
		t.Fatalf("decode unknown tag failed: %v", err)
	}
	if fwd.Hostname != "fwd.example.com" || fwd.SNI != "fwd.example.com" || fwd.Name != "frag-name" || fwd.UpstreamProtocol != TrustTunnelUpstreamHTTP2 {
		t.Fatalf("unexpected decoded payload: %+v", fwd)
	}

	truncatedURI := "tt://?" + base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x10, 'a', 'b'})
	if _, err := DecodeTrustTunnelURI(truncatedURI); err == nil {
		t.Fatal("expected truncated tt:// payload to fail safely")
	}

	oversizedURI := "tt://?" + strings.Repeat("A", maxTrustTunnelURILen)
	var appErr *errs.AppError
	if _, err := DecodeTrustTunnelURI(oversizedURI); !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError for oversized tt:// URI, got %v", err)
	}

	noCert := validNode
	noCert.Cert = nil
	if err := p.ValidateNode(noCert, users); err == nil {
		t.Fatal("expected error for missing TLS certificate")
	}

	noTLS := validNode
	noTLS.ConfigJSON = `{"schema_version":2,"security":{"mode":"none"},"transport":{"type":"raw"},"options":{"network":"tcp"}}`
	if err := p.ValidateNode(noTLS, users); err == nil {
		t.Fatal("expected error for security=none on trusttunnel")
	}

	badNet := validNode
	badNet.ConfigJSON = `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":"udp"}}`
	if err := p.ValidateNode(badNet, users); err == nil {
		t.Fatal("expected error for udp-only trusttunnel network")
	}

	badCC := validNode
	badCC.ConfigJSON = `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"raw"},"options":{"network":"tcp,udp","congestion_controller":"reno2"}}`
	if err := p.ValidateNode(badCC, users); err == nil {
		t.Fatal("expected error for invalid congestion_controller")
	}

	dupUsers := []UserBinding{
		{Username: "alice", CredentialJSON: credJSON},
		{Username: "alice", CredentialJSON: credJSON},
	}
	if err := p.ValidateNode(validNode, dupUsers); err == nil {
		t.Fatal("expected error for duplicate trusttunnel usernames")
	}
}

func TestTrustTunnelOutboundValidationAndCompile(t *testing.T) {
	schema, ok := GetOutboundSchema(OutboundTrustTunnel)
	if !ok {
		t.Fatal("missing trusttunnel outbound schema")
	}
	if !schema.HasServer || !schema.SupportsAuth || !schema.RequiresAuth || !schema.SupportsALPN || !schema.SupportsClientFingerprint || len(schema.Fields) != 7 {
		t.Fatalf("unexpected trusttunnel outbound schema: %+v", schema)
	}

	udpTrue := true
	ob := OutboundSpec{
		Name:    "tt-out-1",
		Type:    OutboundTrustTunnel,
		Server:  "edge.example.com",
		Port:    443,
		Enabled: true,
		Config: OutboundConfig{
			Username: "alice",
			Password: "secret-password",
			UDP:      &udpTrue,
			Security: SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h2"}},
			TLS: &OutboundTLSOptions{
				ServerName:        "tt.example.com",
				SkipCertVerify:    true,
				ClientFingerprint: "chrome",
			},
			Options: map[string]any{
				"quic":                  true,
				"congestion_controller": "bbr",
			},
		},
	}
	cp, err := CompileOutboundClientProxy(ob)
	if err != nil {
		t.Fatalf("CompileOutboundClientProxy: %v", err)
	}
	m, err := CompileMihomoProxy(cp)
	if err != nil {
		t.Fatalf("CompileMihomoProxy: %v", err)
	}
	if m["type"] != "trusttunnel" || m["username"] != "alice" || m["password"] != "secret-password" || m["sni"] != "tt.example.com" || m["skip-cert-verify"] != true || m["client-fingerprint"] != "chrome" || m["quic"] != true || m["congestion-controller"] != "bbr" || m["udp"] != true {
		t.Fatalf("unexpected compiled trusttunnel proxy: %#v", m)
	}

	h2Ob := ob
	h2Ob.Config.Options = map[string]any{"quic": false, "congestion_controller": "bbr"}
	h2Proxy, err := CompileOutboundProxy(h2Ob)
	if err != nil {
		t.Fatalf("CompileOutboundProxy(h2): %v", err)
	}
	if _, hasQUIC := h2Proxy["quic"]; hasQUIC {
		t.Fatalf("expected quic omitted when false: %#v", h2Proxy)
	}
	if _, hasCC := h2Proxy["congestion-controller"]; hasCC {
		t.Fatalf("expected congestion-controller omitted when quic=false: %#v", h2Proxy)
	}

	missingUser := ob
	missingUser.Config.Username = ""
	if _, err := NormalizeAndValidateOutbound(missingUser); err == nil {
		t.Fatal("expected error for missing trusttunnel username")
	}

	missingPass := ob
	missingPass.Config.Password = ""
	if _, err := NormalizeAndValidateOutbound(missingPass); err == nil {
		t.Fatal("expected error for missing trusttunnel password")
	}

	noTLS := ob
	noTLS.Config.Security = SecuritySpec{Mode: SecurityNone}
	if _, err := NormalizeAndValidateOutbound(noTLS); err == nil {
		t.Fatal("expected error for security=none on trusttunnel outbound")
	}

	var appErr *errs.AppError
	badCC := ob
	badCC.Config.Options = map[string]any{"quic": true, "congestion_controller": "badcc"}
	if _, err := NormalizeAndValidateOutbound(badCC); err == nil {
		t.Fatal("expected error for invalid trusttunnel outbound congestion_controller")
	}

	badBBR := ob
	badBBR.Config.Options = map[string]any{"bbr_profile": "turbo"}
	if _, err := NormalizeAndValidateOutbound(badBBR); !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError for invalid bbr_profile, got %v", err)
	}

	conflictMaxStreamsConn := ob
	conflictMaxStreamsConn.Config.Options = map[string]any{"max_streams": 4, "max_connections": 2}
	if _, err := NormalizeAndValidateOutbound(conflictMaxStreamsConn); !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError for max_streams + max_connections, got %v", err)
	}

	conflictMaxStreamsMin := ob
	conflictMaxStreamsMin.Config.Options = map[string]any{"max_streams": 4, "min_streams": 1}
	if _, err := NormalizeAndValidateOutbound(conflictMaxStreamsMin); !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
		t.Fatalf("expected CodeValidationError for max_streams + min_streams, got %v", err)
	}

	streamsZeroOb := ob
	streamsZeroOb.Config.Options = map[string]any{
		"health_check":    true,
		"bbr_profile":     "aggressive",
		"max_streams":     0,
		"max_connections": 4,
		"min_streams":     2,
	}
	streamsZeroProxy, err := CompileOutboundProxy(streamsZeroOb)
	if err != nil {
		t.Fatalf("expected max_streams=0 to succeed with max_connections, got %v", err)
	}
	if streamsZeroProxy["health-check"] != true || streamsZeroProxy["bbr-profile"] != "aggressive" || streamsZeroProxy["max-connections"] != 4 || streamsZeroProxy["min-streams"] != 2 {
		t.Fatalf("unexpected proxy fields: %#v", streamsZeroProxy)
	}
	if _, hasMS := streamsZeroProxy["max-streams"]; hasMS {
		t.Fatalf("max-streams must be omitted when 0: %#v", streamsZeroProxy)
	}

	streamsOnlyOb := ob
	streamsOnlyOb.Config.Options = map[string]any{
		"health_check": true,
		"bbr_profile":  "conservative",
		"max_streams":  8,
	}
	streamsOnlyProxy, err := CompileOutboundProxy(streamsOnlyOb)
	if err != nil {
		t.Fatalf("CompileOutboundProxy(max_streams=8): %v", err)
	}
	if streamsOnlyProxy["max-streams"] != 8 || streamsOnlyProxy["health-check"] != true || streamsOnlyProxy["bbr-profile"] != "conservative" {
		t.Fatalf("unexpected max_streams proxy: %#v", streamsOnlyProxy)
	}
	if _, hasMC := streamsOnlyProxy["max-connections"]; hasMC {
		t.Fatalf("max-connections must be omitted with max-streams: %#v", streamsOnlyProxy)
	}
	if _, hasMin := streamsOnlyProxy["min-streams"]; hasMin {
		t.Fatalf("min-streams must be omitted with max-streams: %#v", streamsOnlyProxy)
	}

	cert := writeTestSelfSignedCert(t, t.TempDir(), "sym.example.com")
	ir := ResolvedInboundIR{
		Base:      BaseSpec{Name: "tt-sym", Protocol: TypeTrustTunnel, Listen: "127.0.0.1", Port: 23010, Enabled: true},
		Security:  SecuritySpec{Mode: SecurityTLS, Cert: cert},
		Transport: TransportSpec{Type: TransportRaw},
		Options:   json.RawMessage(`{"network":"tcp,udp","congestion_controller":"bbr"}`),
	}
	symCP, err := CompileClientProxy(ir, UserBinding{Username: "alice", CredentialJSON: `{"password":"pw1"}`}, "127.0.0.1")
	if err != nil {
		t.Fatalf("CompileClientProxy: %v", err)
	}
	symProxy, err := CompileMihomoProxy(symCP)
	if err != nil {
		t.Fatalf("CompileMihomoProxy(sym): %v", err)
	}
	if symProxy["type"] != "trusttunnel" || symProxy["username"] != "alice" || symProxy["password"] != "pw1" || symProxy["sni"] != "sym.example.com" || symProxy["quic"] != true || symProxy["congestion-controller"] != "bbr" {
		t.Fatalf("unexpected symmetric proxy: %#v", symProxy)
	}
}

func TestTrustTunnelMihomoConfigValidation(t *testing.T) {
	mihomoBin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Fatalf("mihomo binary is required for TrustTunnel config validation: %v", err)
	}

	tmpDir := t.TempDir()
	cert := writeTestSelfSignedCert(t, tmpDir, "tt.example.com")
	user := UserBinding{Username: "alice", CredentialJSON: `{"password":"trusttunnel-secret-password"}`}

	inbounds := []ResolvedInboundIR{
		{
			Base:      BaseSpec{Name: "tt-in-tcp", Protocol: TypeTrustTunnel, Listen: "127.0.0.1", Port: 23001, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityTLS, Cert: cert},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"network":"tcp"}`),
		},
		{
			Base:      BaseSpec{Name: "tt-in-tcp-udp", Protocol: TypeTrustTunnel, Listen: "127.0.0.1", Port: 23002, Enabled: true},
			Security:  SecuritySpec{Mode: SecurityTLS, Cert: cert},
			Transport: TransportSpec{Type: TransportRaw},
			Options:   json.RawMessage(`{"network":"tcp,udp","congestion_controller":"bbr"}`),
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
			Name: "tt-out-h2", Type: OutboundTrustTunnel, Server: "127.0.0.1", Port: 23001, Enabled: true,
			Config: OutboundConfig{
				Username: "alice",
				Password: "trusttunnel-secret-password",
				UDP:      &udpTrue,
				Security: SecuritySpec{Mode: SecurityTLS, ALPN: []string{"h2"}},
				TLS:      &OutboundTLSOptions{ServerName: "tt.example.com", SkipCertVerify: true, ClientFingerprint: "chrome"},
			},
		},
		{
			Name: "tt-out-quic", Type: OutboundTrustTunnel, Server: "127.0.0.1", Port: 23002, Enabled: true,
			Config: OutboundConfig{
				Username: "alice",
				Password: "trusttunnel-secret-password",
				UDP:      &udpTrue,
				Security: SecuritySpec{Mode: SecurityTLS},
				TLS:      &OutboundTLSOptions{ServerName: "tt.example.com", SkipCertVerify: true},
				Options:  map[string]any{"quic": true, "congestion_controller": "bbr"},
			},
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
