package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	TypeVLESS     = "vless"
	TypeVMess     = "vmess"
	TypeMieru       = "mieru"
	TypeTrustTunnel = "trusttunnel"
	TypeSnell       = "snell"
	TypeShadowQUIC  = "shadowquic"
	TypeHysteria2   = "hysteria2"
	TypeTUIC      = "tuic"
	TypeSS2022    = "shadowsocks"
	TypeAnyTLS    = "anytls"
	TypeTrojan    = "trojan"
	TypeSocks5    = "socks5"
	TypeHTTP      = "http"
)

type FieldSchema struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Label       string   `json:"label"`
	Required    bool     `json:"required"`
	Default     any      `json:"default,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Options     []string `json:"options,omitempty"`
	Description string   `json:"description,omitempty"`
}

type CertRef struct {
	ID                int64
	Source            string
	SelfSigned        bool
	CertPath          string
	KeyPath           string
	FingerprintSHA256 string
	CommonName        string
}

type Node struct {
	ID         int64
	Name       string
	Protocol   string
	Listen     string
	Port       int
	PortSpec   string
	Enabled    bool
	Cert       *CertRef
	ConfigJSON string
}

type UserBinding struct {
	UserID         int64
	Username       string
	InboundKey     string
	CredentialJSON string
}

type Protocol interface {
	Name() string
	Label() string
	Capabilities() Capabilities
	Schema() []FieldSchema
	Defaults() (string, error)
	ValidateNode(node Node, users []UserBinding) error
	GenerateCredential(username string, nodeConfigJSON string) (inboundKey string, credentialJSON string, err error)
	BuildListener(node Node, users []UserBinding) (map[string]any, error)
	ShareLink(node Node, user UserBinding, publicHost string) (string, error)
}

var (
	uuidRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	registry = map[string]Protocol{}
)

func init() {
	Register(VLESSReality{})
	Register(VMess{})
	Register(Mieru{})
	Register(TrustTunnel{})
	Register(Snell{})
	Register(ShadowQUIC{})
	Register(Hysteria2{})
	Register(TUICv5{})
	Register(SS2022{})
	Register(AnyTLS{})
	Register(Trojan{})
	Register(Socks5{})
	Register(HTTP{})
}

func Register(p Protocol) {
	registry[p.Name()] = p
}

func Get(name string) (Protocol, error) {
	p, ok := registry[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported protocol %q", name),
			"use one of: vless, vmess, mieru, trusttunnel, snell, shadowquic, hysteria2, tuic, shadowsocks, anytls, trojan, socks5, http",
			nil,
		)
	}
	return p, nil
}

func All() []Protocol {
	out := make([]Protocol, 0, len(registry))
	for _, name := range []string{TypeVLESS, TypeVMess, TypeMieru, TypeTrustTunnel, TypeSnell, TypeShadowQUIC, TypeHysteria2, TypeTUIC, TypeSS2022, TypeAnyTLS, TypeTrojan, TypeSocks5, TypeHTTP} {
		if p, ok := registry[name]; ok {
			out = append(out, p)
		}
	}
	return out
}

func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%12x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func RandomBase64Key(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func RandomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func IsValidUUID(s string) bool {
	return uuidRe.MatchString(strings.TrimSpace(s))
}

func validateBaseNode(node Node) error {
	if strings.TrimSpace(node.Name) == "" {
		return errs.New(errs.CodeValidationError, "inbound name is required", "provide a unique node name", nil)
	}
	if node.Port < 1 || node.Port > 65535 {
		return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid port %d", node.Port), "choose a port between 1 and 65535", nil)
	}
	if strings.TrimSpace(node.Listen) == "" {
		return errs.New(errs.CodeValidationError, "listen address is required", "use 0.0.0.0 or ::", nil)
	}
	return nil
}

func irToNode(ir ResolvedInboundIR) Node {
	env, _ := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security:      ir.Security,
		Transport:     ir.Transport,
		Options:       ir.Options,
	})
	return Node{
		ID:         ir.Base.ID,
		Name:       ir.Base.Name,
		Protocol:   ir.Base.Protocol,
		Listen:     ir.Base.Listen,
		Port:       ir.Base.Port,
		PortSpec:   ir.Base.PortSpec,
		Enabled:    ir.Base.Enabled,
		Cert:       ir.Security.Cert,
		ConfigJSON: string(env),
	}
}

func CompileListener(ir ResolvedInboundIR, users []UserBinding) (map[string]any, error) {
	p, err := Get(ir.Base.Protocol)
	if err != nil {
		return nil, err
	}
	return p.BuildListener(irToNode(ir), users)
}

func CompileClientProxy(ir ResolvedInboundIR, user UserBinding, publicHost string) (ClientProxyIR, error) {
	cp := ClientProxyIR{
		Name:      ir.Base.Name,
		Protocol:  ir.Base.Protocol,
		Server:    publicHost,
		Port:      ir.Base.Port,
		PortSpec:  ir.Base.PortSpec,
		Security:  ir.Security,
		Transport: ir.Transport,
	}
	switch ir.Base.Protocol {
	case TypeVLESS:
		var cred VLESSCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid VLESS user credential", "regenerate user credential", err)
		}
		cp.UUID = cred.UUID
		cp.Flow = effectiveVLESSFlow(ir)
	case TypeVMess:
		alterID, err := effectiveVMessAlterID(ir)
		if err != nil {
			return ClientProxyIR{}, err
		}
		var cred VMessCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid VMess user credential", "regenerate user credential", err)
		}
		cp.UUID = cred.UUID
		cp.AlterID = alterID
		cp.Cipher = VMessCipherAuto
	case TypeMieru:
		opts, err := effectiveMieruOptions(ir)
		if err != nil {
			return ClientProxyIR{}, err
		}
		var cred UserPassCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid Mieru user credential", "regenerate user password", err)
		}
		cp.Username = user.Username
		cp.Password = cred.Password
		cp.Options = map[string]any{
			"transport":      opts.Transport,
			"multiplexing":   MieruMultiplexingLow,
			"handshake_mode": MieruHandshakeStandard,
		}
		if opts.TrafficPattern != "" {
			cp.Options["traffic_pattern"] = opts.TrafficPattern
		}
	case TypeTrustTunnel:
		opts, err := effectiveTrustTunnelOptions(ir)
		if err != nil {
			return ClientProxyIR{}, err
		}
		var cred UserPassCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid TrustTunnel user credential", "regenerate user password", err)
		}
		cp.Username = user.Username
		cp.Password = cred.Password
		if ir.Security.Cert != nil && ir.Security.Cert.CommonName != "" {
			cp.ServerName = ir.Security.Cert.CommonName
		}
		cp.Options = map[string]any{
			"quic": opts.hasUDP,
		}
		if opts.hasUDP && opts.cc != "" {
			cp.Options["congestion_controller"] = opts.cc
		}
	case TypeSnell:
		opts, err := effectiveSnellOptions(ir)
		if err != nil {
			return ClientProxyIR{}, err
		}
		udp := opts.udp
		cp.Password = opts.psk
		cp.UDP = &udp
		cp.Options = map[string]any{
			"psk":     opts.psk,
			"version": opts.version,
		}
		if opts.version == SnellVersion6 && opts.mode != "" {
			cp.Options["mode"] = opts.mode
		}
		if opts.obfsMode != "" {
			cp.Options["obfs_mode"] = opts.obfsMode
			if opts.obfsHost != "" {
				cp.Options["obfs_host"] = opts.obfsHost
			}
		}
	case TypeShadowQUIC:
		opts, err := effectiveShadowQUICOptions(ir)
		if err != nil {
			return ClientProxyIR{}, err
		}
		var cred UserPassCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid ShadowQUIC user credential", "regenerate user password", err)
		}
		cp.Username = user.Username
		cp.Password = cred.Password
		cp.Options = map[string]any{
			"zero_rtt": opts.zeroRTT,
		}
		sni := opts.jlsUpstreamSNI
		if sni == "" && opts.jlsUpstreamAddr != "" {
			if host, _, splitErr := net.SplitHostPort(opts.jlsUpstreamAddr); splitErr == nil {
				sni = strings.TrimSpace(host)
			}
		}
		if sni != "" {
			cp.ServerName = sni
			cp.Options["sni"] = sni
		}
		if len(opts.alpn) > 0 {
			cp.Security.ALPN = slices.Clone(opts.alpn)
			cp.Options["alpn"] = slices.Clone(opts.alpn)
		}
		if opts.cc != "" {
			cp.Options["congestion_controller"] = opts.cc
		}
	case TypeHysteria2:
		var opts Hysteria2Config
		_ = json.Unmarshal(ir.Options, &opts)
		var cred Hysteria2Credential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid Hysteria2 user credential", "regenerate user credential", err)
		}
		cp.Password = cred.Password
		cp.Obfs = opts.Obfs
		cp.ObfsPass = opts.ObfsPassword
	case TypeTUIC:
		var opts TUICConfig
		_ = json.Unmarshal(ir.Options, &opts)
		var cred TUICCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid TUIC user credential", "regenerate user credential", err)
		}
		cp.UUID = cred.UUID
		cp.Password = cred.Password
		cp.Congestion = opts.CongestionController
	case TypeSS2022:
		var opts SS2022Config
		_ = json.Unmarshal(ir.Options, &opts)
		var cred SS2022Credential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid SS2022 user credential", "regenerate user PSK", err)
		}
		cp.Cipher = opts.Cipher
		cp.ServerPSK = opts.ServerPSK
		cp.UserPSK = cred.UserPSK
	case TypeAnyTLS:
		var cred AnyTLSCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid AnyTLS user credential", "regenerate user password", err)
		}
		cp.Password = cred.Password
	case TypeTrojan:
		var cred TrojanCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid Trojan user credential", "regenerate user password", err)
		}
		cp.Password = cred.Password
	case TypeSocks5:
		var cred UserPassCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid SOCKS5 user credential", "regenerate user password", err)
		}
		cp.Username = user.Username
		cp.Password = cred.Password
	case TypeHTTP:
		var cred UserPassCredential
		if err := json.Unmarshal([]byte(user.CredentialJSON), &cred); err != nil {
			return ClientProxyIR{}, errs.New(errs.CodeValidationError, "invalid HTTP user credential", "regenerate user password", err)
		}
		cp.Username = user.Username
		cp.Password = cred.Password
	default:
		return ClientProxyIR{}, errs.New(errs.CodeValidationError, fmt.Sprintf("unsupported protocol %q", ir.Base.Protocol), "use one of: vless, vmess, mieru, trusttunnel, snell, shadowquic, hysteria2, tuic, shadowsocks, anytls, trojan, socks5, http", nil)
	}
	return cp, nil
}
