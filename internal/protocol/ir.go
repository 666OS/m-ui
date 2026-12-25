package protocol

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	SemanticSchemaVersion = 2

	SecurityNone    = "none"
	SecurityTLS     = "tls"
	SecurityReality = "reality"

	TransportRaw  = "raw"
	TransportQUIC = "quic"
	TransportWS   = "ws"
	TransportGRPC = "grpc"
)

type Capabilities struct {
	Network             string   `json:"network"`
	SecurityModes       []string `json:"security_modes"`
	DefaultSecurity     string   `json:"default_security"`
	Transports          []string `json:"transports"`
	DefaultTransport    string   `json:"default_transport"`
	SupportsPortRange   bool     `json:"supports_port_range"`
	DefaultPortStrategy string   `json:"default_port_strategy"`
	RequiresCertForTLS  bool     `json:"requires_cert_for_tls"`
}

type BaseSpec struct {
	ID       int64  `json:"id,omitempty"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	Port     int    `json:"port"`
	PortSpec string `json:"port_spec,omitempty"`
	Enabled  bool   `json:"enabled"`
}

type RealitySpec struct {
	Dest        string   `json:"dest"`
	PrivateKey  string   `json:"private_key"`
	PublicKey   string   `json:"public_key,omitempty"`
	ServerNames []string `json:"server_names"`
	ShortIDs    []string `json:"short_ids"`
}

type SecuritySpec struct {
	Mode    string       `json:"mode"`
	CertID  *int64       `json:"cert_id,omitempty"`
	Cert    *CertRef     `json:"-"`
	ALPN    []string     `json:"alpn,omitempty"`
	Reality *RealitySpec `json:"reality,omitempty"`
}

type TransportSpec struct {
	Type            string `json:"type"`
	WSPath          string `json:"ws_path,omitempty"`
	GRPCServiceName string `json:"grpc_service_name,omitempty"`
}

type SemanticConfigV2 struct {
	SchemaVersion int             `json:"schema_version"`
	Security      SecuritySpec    `json:"security"`
	Transport     TransportSpec   `json:"transport"`
	Options       json.RawMessage `json:"options,omitempty"`
}

type ResolvedInboundIR struct {
	Base      BaseSpec
	Security  SecuritySpec
	Transport TransportSpec
	Options   json.RawMessage
}

type ClientProxyIR struct {
	Name              string
	Protocol          string
	Server            string
	Port              int
	PortSpec          string
	Security          SecuritySpec
	Transport         TransportSpec
	Username          string
	UUID              string
	AlterID           int
	Password          string
	Flow              string
	Cipher            string
	ServerPSK         string
	UserPSK           string
	Obfs              string
	ObfsPass          string
	Congestion        string
	Fingerprint       string
	ServerName        string
	SkipCertVerify    bool
	ClientFingerprint string
	WSHeaders         map[string]string
	UDP               *bool
	InterfaceName     string
	RoutingMark       int
	Options           map[string]any
}

func parseDigitsPort(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func FirstPortFromSpec(spec string) (int, error) {
	if err := ValidatePortSpec(spec); err != nil {
		return 0, err
	}
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, errs.New(errs.CodeValidationError, "port_spec is empty", "provide a port or port range", nil)
	}
	firstSeg := strings.Split(strings.ReplaceAll(spec, "/", ","), ",")[0]
	firstNum := strings.Split(strings.TrimSpace(firstSeg), "-")[0]
	p, ok := parseDigitsPort(strings.TrimSpace(firstNum))
	if !ok {
		return 0, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid leading port in port_spec %q", spec), "ports must be ASCII digits within 1..65535", nil)
	}
	return p, nil
}

func ValidatePortSpec(spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	normalized := strings.ReplaceAll(spec, "/", ",")
	segments := strings.Split(normalized, ",")
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("empty segment in port_spec %q", spec), "remove extra commas or slashes", nil)
		}
		if strings.Contains(seg, "-") {
			parts := strings.Split(seg, "-")
			if len(parts) != 2 {
				return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid port range %q in port_spec", seg), "use start-end format e.g. 2000-2010", nil)
			}
			start, ok1 := parseDigitsPort(strings.TrimSpace(parts[0]))
			end, ok2 := parseDigitsPort(strings.TrimSpace(parts[1]))
			if !ok1 || !ok2 || start > end {
				return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid port range %q", seg), "ports must be ASCII digits within 1..65535 with start <= end", nil)
			}
			continue
		}
		if _, ok := parseDigitsPort(seg); !ok {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid port %q in port_spec", seg), "ports must be ASCII digits within 1..65535", nil)
		}
	}
	return nil
}

func DeriveAndVerifyRealityPublicKey(privKey, pubKey string) (string, error) {
	privBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(privKey))
	if err != nil || len(privBytes) != 32 {
		return "", errs.New(errs.CodeValidationError, "invalid reality X25519 private_key", "generate a valid 32-byte raw base64url X25519 key", err)
	}
	privObj, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return "", errs.New(errs.CodeValidationError, "invalid reality X25519 private_key", "generate a valid 32-byte raw base64url X25519 key", err)
	}
	derived := base64.RawURLEncoding.EncodeToString(privObj.PublicKey().Bytes())
	if pub := strings.TrimSpace(pubKey); pub != "" && pub != derived {
		return "", errs.New(
			errs.CodeValidationError,
			"reality public_key does not match derived X25519 private_key",
			"regenerate the key pair or leave public_key empty to derive it automatically",
			nil,
		)
	}
	return derived, nil
}

func ValidateCapabilities(caps Capabilities, ir ResolvedInboundIR) error {
	if ir.Base.PortSpec != "" {
		if !caps.SupportsPortRange {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("protocol %q does not allow port_spec ranges yet", ir.Base.Protocol),
				"use a single integer port",
				nil,
			)
		}
		if err := ValidatePortSpec(ir.Base.PortSpec); err != nil {
			return err
		}
	}

	if !slices.Contains(caps.SecurityModes, ir.Security.Mode) {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("security mode %q is not supported for protocol %q", ir.Security.Mode, ir.Base.Protocol),
			fmt.Sprintf("allowed security modes: %s", strings.Join(caps.SecurityModes, ", ")),
			nil,
		)
	}

	if !slices.Contains(caps.Transports, ir.Transport.Type) {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("transport %q is not supported for protocol %q", ir.Transport.Type, ir.Base.Protocol),
			fmt.Sprintf("allowed transports: %s", strings.Join(caps.Transports, ", ")),
			nil,
		)
	}

	switch ir.Security.Mode {
	case SecurityTLS:
		if caps.RequiresCertForTLS && (ir.Security.Cert == nil || ir.Security.Cert.CertPath == "" || ir.Security.Cert.KeyPath == "") {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s requires a TLS certificate", ir.Base.Protocol),
				"generate a self-signed certificate or import an existing PEM certificate",
				nil,
			)
		}
	case SecurityReality:
		if ir.Security.Cert != nil || ir.Security.CertID != nil {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s Reality cannot coexist with TLS certificate/private-key", ir.Base.Protocol),
				"remove cert_id and certificate/private-key when using reality-config",
				nil,
			)
		}
		if ir.Security.Reality == nil {
			return errs.New(errs.CodeValidationError, "reality configuration is required", "provide dest, private_key, server_names, and short_ids", nil)
		}
		if _, err := DeriveAndVerifyRealityPublicKey(ir.Security.Reality.PrivateKey, ir.Security.Reality.PublicKey); err != nil {
			return err
		}
		dest := strings.TrimSpace(ir.Security.Reality.Dest)
		host, portStr, err := net.SplitHostPort(dest)
		if err != nil || strings.TrimSpace(host) == "" {
			return errs.New(errs.CodeValidationError, "reality dest must be host:port", "set dest e.g. example.com:443", err)
		}
		if _, ok := parseDigitsPort(strings.TrimSpace(portStr)); !ok {
			return errs.New(errs.CodeValidationError, "reality dest must have a valid port (1..65535)", "set dest e.g. example.com:443", nil)
		}
		if len(ir.Security.Reality.ServerNames) == 0 {
			return errs.New(errs.CodeValidationError, "reality server_names cannot be empty", "specify at least one SNI domain", nil)
		}
		if len(ir.Security.Reality.ShortIDs) == 0 {
			return errs.New(errs.CodeValidationError, "reality short_ids cannot be empty", "generate an even-length hex short-id (up to 16 chars)", nil)
		}
		for _, sid := range ir.Security.Reality.ShortIDs {
			if sid == "" {
				continue
			}
			if len(sid)%2 != 0 || len(sid) > 16 || !hexRe.MatchString(sid) {
				return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid reality short-id %q", sid), "short-id must be even-length hex with at most 16 characters", nil)
			}
		}
	case SecurityNone:
		if ir.Security.Cert != nil || ir.Security.CertID != nil {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("protocol %q with security=none cannot attach TLS certificates", ir.Base.Protocol), "remove cert_id or switch security mode to tls", nil)
		}
		if ir.Security.Reality != nil {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("protocol %q with security=none cannot include reality config", ir.Base.Protocol), "remove reality config or switch security mode to reality", nil)
		}
	}
	if ir.Transport.Type == TransportWS && strings.TrimSpace(ir.Transport.WSPath) == "" {
		return errs.New(errs.CodeValidationError, "ws_path is required when transport=ws", "set ws_path e.g. '/'", nil)
	}
	if ir.Transport.Type == TransportGRPC && strings.TrimSpace(ir.Transport.GRPCServiceName) == "" {
		return errs.New(errs.CodeValidationError, "grpc_service_name is required when transport=grpc", "set grpc_service_name e.g. 'GunService'", nil)
	}
	return nil
}

func marshalSemanticV2(sec SecuritySpec, tr TransportSpec, opts any) (string, error) {
	rawOpts, err := json.Marshal(opts)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(SemanticConfigV2{
		SchemaVersion: SemanticSchemaVersion,
		Security:      sec,
		Transport:     tr,
		Options:       rawOpts,
	})
	return string(b), err
}

func DecodeNodeSpec(node Node) (ResolvedInboundIR, error) {
	ir := ResolvedInboundIR{
		Base: BaseSpec{
			ID:       node.ID,
			Name:     node.Name,
			Protocol: node.Protocol,
			Listen:   node.Listen,
			Port:     node.Port,
			PortSpec: node.PortSpec,
			Enabled:  node.Enabled,
		},
	}

	raw := strings.TrimSpace(node.ConfigJSON)
	if raw == "" {
		return ResolvedInboundIR{}, errs.New(errs.CodeValidationError, "config JSON is required", "provide a schema_version=2 semantic config object", nil)
	}

	var probe struct {
		SchemaVersion int `json:"schema_version"`
	}
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return ResolvedInboundIR{}, errs.New(errs.CodeValidationError, "invalid config JSON", "check node configuration JSON syntax", err)
	}

	if probe.SchemaVersion != SemanticSchemaVersion {
		return ResolvedInboundIR{}, errs.New(errs.CodeValidationError, fmt.Sprintf("unsupported config schema_version %d", probe.SchemaVersion), "use schema_version=2 semantic config format", nil)
	}

	var env SemanticConfigV2
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		return ResolvedInboundIR{}, errs.New(errs.CodeValidationError, "invalid semantic config JSON", "check schema_version=2 fields", err)
	}
	ir.Security = env.Security
	ir.Security.Cert = node.Cert
	if node.Cert != nil {
		id := node.Cert.ID
		ir.Security.CertID = &id
	}
	ir.Transport = env.Transport
	ir.Options = env.Options
	return ir, nil
}

func applyBaseLayers(out map[string]any, listenerType string, ir ResolvedInboundIR) {
	out["name"] = ir.Base.Name
	out["type"] = listenerType
	out["listen"] = ir.Base.Listen
	if ir.Base.PortSpec != "" {
		out["port"] = ir.Base.PortSpec
	} else {
		out["port"] = ir.Base.Port
	}

	switch ir.Security.Mode {
	case SecurityTLS:
		if ir.Security.Cert != nil {
			out["certificate"] = ir.Security.Cert.CertPath
			out["private-key"] = ir.Security.Cert.KeyPath
		}
		if len(ir.Security.ALPN) > 0 {
			out["alpn"] = ir.Security.ALPN
		}
	case SecurityReality:
		if ir.Security.Reality != nil {
			out["reality-config"] = map[string]any{
				"dest":         ir.Security.Reality.Dest,
				"private-key":  ir.Security.Reality.PrivateKey,
				"short-id":     ir.Security.Reality.ShortIDs,
				"server-names": ir.Security.Reality.ServerNames,
			}
		}
	case SecurityNone:
		if listenerType == "vless" || listenerType == "trojan" || listenerType == "anytls" {
			out["allow-insecure"] = true
		}
	}

	switch ir.Transport.Type {
	case TransportWS:
		if ir.Transport.WSPath != "" {
			out["ws-path"] = ir.Transport.WSPath
		}
	case TransportGRPC:
		if ir.Transport.GRPCServiceName != "" {
			out["grpc-service-name"] = ir.Transport.GRPCServiceName
		}
	}
}

func resolveShareSNI(cp ClientProxyIR) string {
	if s := strings.TrimSpace(cp.ServerName); s != "" {
		return s
	}
	if cp.Security.Cert != nil {
		return strings.TrimSpace(cp.Security.Cert.CommonName)
	}
	return ""
}

func isSelfSignedCert(ref *CertRef) bool {
	return ref != nil && (ref.SelfSigned || ref.Source == "self_signed")
}

func isLocalhostName(host string) bool {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return norm == "localhost"
}

func shouldEmitSNI(sni, server string) bool {
	s := strings.TrimSpace(sni)
	if s == "" {
		return false
	}
	// RFC 6066 forbids IP literals in TLS SNI.
	if _, err := netip.ParseAddr(normalizeShareHost(s)); err == nil {
		return false
	}
	// Suppress fallback CN=localhost on remote endpoints; keep when connecting to localhost itself.
	if isLocalhostName(s) && !isLocalhostName(server) {
		return false
	}
	return true
}

func normalizeShareHost(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			return addr.String()
		}
	}
	return s
}

func EncodeShareLink(cp ClientProxyIR) (string, error) {
	cp.Server = normalizeShareHost(cp.Server)
	addr := net.JoinHostPort(cp.Server, strconv.Itoa(cp.Port))
	switch cp.Protocol {
	case TypeVLESS:
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("type", "tcp")
		if cp.Transport.Type == TransportWS {
			q.Set("type", "ws")
			if cp.Transport.WSPath != "" {
				q.Set("path", cp.Transport.WSPath)
			}
		} else if cp.Transport.Type == TransportGRPC {
			q.Set("type", "grpc")
			if cp.Transport.GRPCServiceName != "" {
				q.Set("serviceName", cp.Transport.GRPCServiceName)
			}
		}
		if cp.Security.Mode == SecurityReality && cp.Security.Reality != nil {
			pbk, err := DeriveAndVerifyRealityPublicKey(cp.Security.Reality.PrivateKey, cp.Security.Reality.PublicKey)
			if err != nil {
				return "", err
			}
			q.Set("security", "reality")
			q.Set("fp", "chrome")
			q.Set("pbk", pbk)
			if len(cp.Security.Reality.ServerNames) > 0 {
				q.Set("sni", cp.Security.Reality.ServerNames[0])
			}
			if len(cp.Security.Reality.ShortIDs) > 0 {
				q.Set("sid", cp.Security.Reality.ShortIDs[0])
			}
		} else if cp.Security.Mode == SecurityTLS {
			q.Set("security", "tls")
			if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
				q.Set("sni", sni)
			}
			if isSelfSignedCert(cp.Security.Cert) {
				q.Set("allowInsecure", "1")
			}
			if len(cp.Security.ALPN) > 0 {
				q.Set("alpn", strings.Join(cp.Security.ALPN, ","))
			}
		} else if cp.Security.Mode == SecurityNone {
			q.Set("security", "none")
		}
		if cp.Flow != "" {
			q.Set("flow", cp.Flow)
		}
		return fmt.Sprintf("vless://%s@%s?%s#%s",
			url.PathEscape(cp.UUID), addr, q.Encode(), url.QueryEscape(cp.Name)), nil

	case TypeVMess:
		cipher := cp.Cipher
		if cipher == "" {
			cipher = VMessCipherAuto
		}
		netType := "tcp"
		path := ""
		host := ""
		switch cp.Transport.Type {
		case TransportWS:
			netType = "ws"
			path = cp.Transport.WSPath
			for k, v := range cp.WSHeaders {
				if strings.EqualFold(k, "Host") {
					host = v
					break
				}
			}
		case TransportGRPC:
			netType = "grpc"
			path = cp.Transport.GRPCServiceName
		}
		payload := map[string]string{
			"v":    "2",
			"ps":   cp.Name,
			"add":  cp.Server,
			"port": strconv.Itoa(cp.Port),
			"id":   cp.UUID,
			"aid":  strconv.Itoa(cp.AlterID),
			"scy":  cipher,
			"net":  netType,
			"type": "none",
			"host": host,
			"path": path,
			"tls":  "",
		}
		switch cp.Security.Mode {
		case SecurityReality:
			if cp.Security.Reality != nil {
				pbk, err := DeriveAndVerifyRealityPublicKey(cp.Security.Reality.PrivateKey, cp.Security.Reality.PublicKey)
				if err != nil {
					return "", err
				}
				payload["tls"] = "reality"
				payload["pbk"] = pbk
				fp := cp.ClientFingerprint
				if fp == "" {
					fp = "chrome"
				}
				payload["fp"] = fp
				if cp.ServerName != "" {
					payload["sni"] = cp.ServerName
				} else if len(cp.Security.Reality.ServerNames) > 0 {
					payload["sni"] = cp.Security.Reality.ServerNames[0]
				}
				if len(cp.Security.Reality.ShortIDs) > 0 {
					payload["sid"] = cp.Security.Reality.ShortIDs[0]
				}
			}
		case SecurityTLS:
			payload["tls"] = "tls"
			if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
				payload["sni"] = sni
			}
			if isSelfSignedCert(cp.Security.Cert) {
				payload["allowInsecure"] = "1"
			}
			if len(cp.Security.ALPN) > 0 {
				payload["alpn"] = strings.Join(cp.Security.ALPN, ",")
			}
			if cp.ClientFingerprint != "" {
				payload["fp"] = cp.ClientFingerprint
			}
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(b), nil

	case TypeMieru:
		if cp.Password == "" {
			return "", nil
		}
		host := strings.TrimSpace(cp.Server)
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		portVal := strconv.Itoa(cp.Port)
		if ps := strings.TrimSpace(cp.PortSpec); ps != "" && strings.ContainsAny(ps, "-,/") {
			portVal = strings.ReplaceAll(ps, "/", ",")
		}
		protoVal := MieruTransportTCP
		mux := MieruMultiplexingLow
		handshake := MieruHandshakeStandard
		var pattern string
		if cp.Options != nil {
			if v, ok := cp.Options["transport"].(string); ok && strings.TrimSpace(v) != "" {
				protoVal = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := cp.Options["multiplexing"].(string); ok && strings.TrimSpace(v) != "" {
				mux = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := cp.Options["handshake_mode"].(string); ok && strings.TrimSpace(v) != "" {
				handshake = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := cp.Options["traffic_pattern"].(string); ok {
				pattern = strings.TrimSpace(v)
			}
		}
		q := url.Values{}
		q.Set("port", portVal)
		q.Set("protocol", protoVal)
		q.Set("profile", "default")
		q.Set("multiplexing", mux)
		q.Set("handshake-mode", handshake)
		if pattern != "" {
			q.Set("traffic-pattern", pattern)
		}
		userInfo := url.PathEscape(cp.Username) + ":" + url.PathEscape(cp.Password) + "@"
		return fmt.Sprintf("mierus://%s%s?%s#%s", userInfo, host, q.Encode(), url.QueryEscape(cp.Name)), nil

	case TypeTrustTunnel:
		if cp.Password == "" {
			return "", nil
		}
		return EncodeTrustTunnelURI(cp)

	case TypeSnell:
		psk := cp.Password
		if psk == "" {
			if v, ok := cp.Options["psk"].(string); ok {
				psk = v
			}
		}
		if psk == "" {
			return "", nil
		}
		q := url.Values{}
		q.Set("psk", psk)
		version := 4
		if v, ok := cp.Options["version"].(int); ok && v > 0 {
			version = v
		} else if v, ok := cp.Options["version"].(float64); ok && v > 0 {
			version = int(v)
		}
		q.Set("version", strconv.Itoa(version))
		if version == SnellVersion6 {
			if mode, ok := cp.Options["mode"].(string); ok && strings.TrimSpace(mode) != "" {
				q.Set("mode", strings.TrimSpace(mode))
			}
		} else {
			if obfs, ok := cp.Options["obfs_mode"].(string); ok && strings.TrimSpace(obfs) != "" && obfs != SnellObfsNone {
				q.Set("obfs", strings.TrimSpace(obfs))
				if host, ok := cp.Options["obfs_host"].(string); ok && strings.TrimSpace(host) != "" {
					q.Set("obfs-host", strings.TrimSpace(host))
				}
			}
		}
		if cp.UDP != nil && *cp.UDP {
			q.Set("udp", "1")
		}
		return fmt.Sprintf("snell://%s?%s#%s", addr, q.Encode(), url.QueryEscape(cp.Name)), nil

	case TypeShadowQUIC:
		if cp.Password == "" {
			return "", nil
		}
		q := url.Values{}
		sni := resolveShareSNI(cp)
		if sni == "" {
			if v, ok := cp.Options["sni"].(string); ok {
				sni = strings.TrimSpace(v)
			}
		}
		if shouldEmitSNI(sni, cp.Server) {
			q.Set("sni", sni)
		}
		if len(cp.Security.ALPN) > 0 {
			q.Set("alpn", strings.Join(cp.Security.ALPN, ","))
		} else if alpn, ok := cp.Options["alpn"].([]string); ok && len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		if b, ok := cp.Options["zero_rtt"].(bool); ok && b {
			q.Set("zero-rtt", "1")
		}
		if cc, ok := cp.Options["congestion_controller"].(string); ok && strings.TrimSpace(cc) != "" {
			q.Set("congestion-controller", strings.TrimSpace(cc))
		}
		userInfo := url.PathEscape(cp.Username) + ":" + url.PathEscape(cp.Password) + "@"
		if encoded := q.Encode(); encoded != "" {
			return fmt.Sprintf("shadowquic://%s%s?%s#%s", userInfo, addr, encoded, url.QueryEscape(cp.Name)), nil
		}
		return fmt.Sprintf("shadowquic://%s%s#%s", userInfo, addr, url.QueryEscape(cp.Name)), nil

	case TypeHysteria2:
		q := url.Values{}
		if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
			q.Set("sni", sni)
		}
		if isSelfSignedCert(cp.Security.Cert) {
			if cp.Security.Cert.FingerprintSHA256 != "" {
				q.Set("pinSHA256", cp.Security.Cert.FingerprintSHA256)
			}
			q.Set("insecure", "1")
		}
		if cp.Obfs == "salamander" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", cp.ObfsPass)
		}
		if len(cp.Security.ALPN) > 0 && !(len(cp.Security.ALPN) == 1 && cp.Security.ALPN[0] == "h3") {
			q.Set("alpn", strings.Join(cp.Security.ALPN, ","))
		}
		if ps := strings.TrimSpace(cp.PortSpec); ps != "" && strings.ContainsAny(ps, "-,/") {
			q.Set("mport", strings.ReplaceAll(ps, "/", ","))
		}
		query := strings.ReplaceAll(strings.ReplaceAll(q.Encode(), "%3A", ":"), "%2C", ",")
		if query != "" {
			return fmt.Sprintf("hysteria2://%s@%s?%s#%s",
				url.QueryEscape(cp.Password), addr, query, url.QueryEscape(cp.Name)), nil
		}
		return fmt.Sprintf("hysteria2://%s@%s#%s",
			url.QueryEscape(cp.Password), addr, url.QueryEscape(cp.Name)), nil

	case TypeTUIC:
		cc := cp.Congestion
		if cc == "" {
			cc = "bbr"
		}
		alpn := "h3"
		if len(cp.Security.ALPN) > 0 {
			alpn = strings.Join(cp.Security.ALPN, ",")
		}
		q := url.Values{}
		q.Set("congestion_control", cc)
		q.Set("alpn", alpn)
		if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
			q.Set("sni", sni)
		}
		if isSelfSignedCert(cp.Security.Cert) {
			q.Set("allow_insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s?%s#%s",
			url.PathEscape(cp.UUID), url.PathEscape(cp.Password), addr, q.Encode(), url.QueryEscape(cp.Name)), nil

	case TypeSS2022:
		userInfo := fmt.Sprintf("%s:%s:%s", cp.Cipher, cp.ServerPSK, cp.UserPSK)
		encoded := base64.RawURLEncoding.EncodeToString([]byte(userInfo))
		return fmt.Sprintf("ss://%s@%s#%s", encoded, addr, url.QueryEscape(cp.Name)), nil

	case TypeAnyTLS:
		q := url.Values{}
		if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
			q.Set("sni", sni)
		}
		if isSelfSignedCert(cp.Security.Cert) {
			q.Set("insecure", "1")
		}
		if len(cp.Security.ALPN) > 0 {
			q.Set("alpn", strings.Join(cp.Security.ALPN, ","))
		}
		query := q.Encode()
		if query != "" {
			return fmt.Sprintf("anytls://%s@%s?%s#%s",
				url.QueryEscape(cp.Password), addr, query, url.QueryEscape(cp.Name)), nil
		}
		return fmt.Sprintf("anytls://%s@%s#%s",
			url.QueryEscape(cp.Password), addr, url.QueryEscape(cp.Name)), nil

	case TypeTrojan:
		q := url.Values{}
		if cp.Transport.Type == TransportWS {
			q.Set("type", "ws")
			if cp.Transport.WSPath != "" {
				q.Set("path", cp.Transport.WSPath)
			}
		} else if cp.Transport.Type == TransportGRPC {
			q.Set("type", "grpc")
			if cp.Transport.GRPCServiceName != "" {
				q.Set("serviceName", cp.Transport.GRPCServiceName)
			}
		} else {
			q.Set("type", "tcp")
		}
		if cp.Security.Mode == SecurityReality && cp.Security.Reality != nil {
			pbk, err := DeriveAndVerifyRealityPublicKey(cp.Security.Reality.PrivateKey, cp.Security.Reality.PublicKey)
			if err != nil {
				return "", err
			}
			q.Set("security", "reality")
			q.Set("fp", "chrome")
			q.Set("pbk", pbk)
			if len(cp.Security.Reality.ServerNames) > 0 {
				q.Set("sni", cp.Security.Reality.ServerNames[0])
			}
			if len(cp.Security.Reality.ShortIDs) > 0 {
				q.Set("sid", cp.Security.Reality.ShortIDs[0])
			}
		} else if cp.Security.Mode == SecurityTLS {
			q.Set("security", "tls")
			if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
				q.Set("sni", sni)
			}
			if isSelfSignedCert(cp.Security.Cert) {
				q.Set("allowInsecure", "1")
			}
			if len(cp.Security.ALPN) > 0 {
				q.Set("alpn", strings.Join(cp.Security.ALPN, ","))
			}
		} else if cp.Security.Mode == SecurityNone {
			q.Set("security", "none")
		}
		return fmt.Sprintf("trojan://%s@%s?%s#%s",
			url.QueryEscape(cp.Password), addr, q.Encode(), url.QueryEscape(cp.Name)), nil

	case TypeSocks5:
		userInfo := ""
		if cp.Username != "" {
			userInfo = url.PathEscape(cp.Username) + ":" + url.PathEscape(cp.Password) + "@"
		}
		q := url.Values{}
		if cp.Security.Mode == SecurityTLS {
			q.Set("tls", "1")
			if sni := resolveShareSNI(cp); shouldEmitSNI(sni, cp.Server) {
				q.Set("sni", sni)
			}
			if isSelfSignedCert(cp.Security.Cert) {
				q.Set("allowInsecure", "1")
			}
		}
		if encoded := q.Encode(); encoded != "" {
			return fmt.Sprintf("socks5://%s%s?%s#%s",
				userInfo, addr, encoded, url.QueryEscape(cp.Name)), nil
		}
		return fmt.Sprintf("socks5://%s%s#%s",
			userInfo, addr, url.QueryEscape(cp.Name)), nil

	case TypeHTTP:
		scheme := "http"
		if cp.Security.Mode == SecurityTLS {
			scheme = "https"
		}
		userInfo := ""
		if cp.Username != "" {
			userInfo = url.PathEscape(cp.Username) + ":" + url.PathEscape(cp.Password) + "@"
		}
		return fmt.Sprintf("%s://%s%s#%s",
			scheme, userInfo, addr, url.QueryEscape(cp.Name)), nil

	default:
		return "", errs.New(errs.CodeValidationError, fmt.Sprintf("unsupported protocol %q", cp.Protocol), "use one of: vless, vmess, mieru, trusttunnel, snell, hysteria2, tuic, shadowsocks, anytls, trojan, socks5, http", nil)
	}
}
