package protocol

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

type OutboundTLSOptions struct {
	ServerName        string `json:"server_name,omitempty"`
	SkipCertVerify    bool   `json:"skip_cert_verify,omitempty"`
	ClientFingerprint string `json:"client_fingerprint,omitempty"`
}

type OutboundConfig struct {
	Username      string              `json:"username,omitempty"`
	Password      string              `json:"password,omitempty"`
	UUID          string              `json:"uuid,omitempty"`
	AlterID       int                 `json:"alter_id,omitempty"`
	Flow          string              `json:"flow,omitempty"`
	Cipher        string              `json:"cipher,omitempty"`
	Security      SecuritySpec        `json:"security,omitempty"`
	Transport     TransportSpec       `json:"transport,omitempty"`
	TLS           *OutboundTLSOptions `json:"tls,omitempty"`
	WSHeaders     map[string]string   `json:"ws_headers,omitempty"`
	UDP           *bool               `json:"udp,omitempty"`
	InterfaceName string              `json:"interface_name,omitempty"`
	RoutingMark   int                 `json:"routing_mark,omitempty"`
	Options       map[string]any      `json:"options,omitempty"`
}

type OutboundSpec struct {
	ID      int64
	Name    string
	Type    string
	Server  string
	Port    int
	Enabled bool
	Note    string
	Config  OutboundConfig
}

func DecodeOutboundConfig(raw string) (OutboundConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return OutboundConfig{}, nil
	}
	var cfg OutboundConfig
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return OutboundConfig{}, errs.New(
			errs.CodeValidationError,
			"Invalid outbound settings.",
			"Check the form fields and try saving again.",
			err,
		)
	}
	return cfg, nil
}

func validateRealityPublicKey(pubKey string) (string, error) {
	trimmed := strings.TrimSpace(pubKey)
	if trimmed == "" {
		return "", errs.New(
			errs.CodeValidationError,
			"Reality public key is required.",
			"Paste the server's 32-byte X25519 public key.",
			nil,
		)
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil || len(raw) != 32 {
		return "", errs.New(
			errs.CodeValidationError,
			"Reality public key is invalid.",
			"Provide a valid base64url-encoded 32-byte X25519 public key.",
			err,
		)
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return "", errs.New(
			errs.CodeValidationError,
			"Reality public key is invalid.",
			"Provide a valid base64url-encoded 32-byte X25519 public key.",
			err,
		)
	}
	return trimmed, nil
}

func normalizeClientFingerprint(fp string) (string, error) {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" {
		return "", nil
	}
	canonical, ok := allowedClientFingerprints[strings.ToLower(trimmed)]
	if !ok {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Unsupported client fingerprint %q.", trimmed),
			"Choose one of: chrome, firefox, safari, iOS, android, edge, 360, qq, or random.",
			nil,
		)
	}
	return canonical, nil
}

func validateOutboundSSPassword(cipher, password string) error {
	trimmed := strings.TrimSpace(password)
	if trimmed == "" {
		return errs.New(
			errs.CodeValidationError,
			"Shadowsocks password is required.",
			"Enter the server password or base64 key.",
			nil,
		)
	}
	var keyLen int
	switch cipher {
	case SS2022AES128:
		keyLen = 16
	case SS2022AES256, SS2022Chacha20:
		keyLen = 32
	default:
		return nil
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) > 2 {
		return errs.New(
			errs.CodeValidationError,
			"Shadowsocks 2022 key format is invalid.",
			fmt.Sprintf("Enter a %d-byte base64 key, or server and user keys separated by a colon.", keyLen),
			nil,
		)
	}
	for _, part := range parts {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(part))
		if err != nil || len(raw) != keyLen {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("Shadowsocks 2022 key must decode to %d bytes.", keyLen),
				fmt.Sprintf("Provide a standard base64-encoded %d-byte key for %s.", keyLen, cipher),
				err,
			)
		}
	}
	return nil
}

func normalizeWSHeaders(headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" {
			return nil, errs.New(
				errs.CodeValidationError,
				"WebSocket header name cannot be empty.",
				"Remove empty header rows or enter a header name such as Host.",
				nil,
			)
		}
		if hasControlChar(key) || hasControlChar(val) {
			return nil, errs.New(
				errs.CodeValidationError,
				"WebSocket headers cannot contain control characters or line breaks.",
				"Use single-line header names and values without control characters.",
				nil,
			)
		}
		out[key] = val
	}
	return out, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func NormalizeAndValidateOutbound(spec OutboundSpec) (OutboundSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if err := ValidateRouteName("Outbound", spec.Name); err != nil {
		return OutboundSpec{}, err
	}

	spec.Type = strings.ToLower(strings.TrimSpace(spec.Type))
	schema, ok := outboundSchemaByType[spec.Type]
	if !ok {
		return OutboundSpec{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Unsupported outbound type %q.", spec.Type),
			"Choose one of: "+strings.Join(supportedOutboundTypes, ", ")+".",
			nil,
		)
	}

	spec.Note = strings.TrimSpace(spec.Note)
	spec.Config.InterfaceName = strings.TrimSpace(spec.Config.InterfaceName)
	if spec.Config.RoutingMark < 0 {
		return OutboundSpec{}, errs.New(
			errs.CodeValidationError,
			"Routing mark must be zero or a positive integer.",
			"Enter 0 to leave unset, or a non-negative integer mark.",
			nil,
		)
	}

	if !schema.HasServer {
		spec.Server = ""
		spec.Port = 0
		spec.Config.Username = ""
		spec.Config.Password = ""
		spec.Config.UUID = ""
		spec.Config.Flow = ""
		spec.Config.Cipher = ""
		spec.Config.Security = SecuritySpec{}
		spec.Config.Transport = TransportSpec{}
		spec.Config.TLS = nil
		spec.Config.WSHeaders = nil
		return spec, nil
	}

	spec.Server = strings.TrimSpace(spec.Server)
	if spec.Server == "" || hasControlChar(spec.Server) || strings.ContainsAny(spec.Server, " \t/\\?#@") {
		return OutboundSpec{}, errs.New(
			errs.CodeValidationError,
			"A valid server hostname or IP address is required.",
			"Enter only the host or IP address, without http:// or https:// or spaces.",
			nil,
		)
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return OutboundSpec{}, errs.New(
			errs.CodeValidationError,
			"Port must be between 1 and 65535.",
			"Enter the remote server port number from 1 to 65535.",
			nil,
		)
	}

	var tlsOpts OutboundTLSOptions
	if spec.Config.TLS != nil {
		tlsOpts = *spec.Config.TLS
	}
	tlsOpts.ServerName = strings.TrimSpace(tlsOpts.ServerName)
	fp, err := normalizeClientFingerprint(tlsOpts.ClientFingerprint)
	if err != nil {
		return OutboundSpec{}, err
	}
	tlsOpts.ClientFingerprint = fp

	secMode := strings.ToLower(strings.TrimSpace(spec.Config.Security.Mode))
	trType := strings.ToLower(strings.TrimSpace(spec.Config.Transport.Type))
	if trType == "" {
		trType = TransportRaw
	}

	switch spec.Type {
	case OutboundSocks5, OutboundHTTP:
		if secMode == "" {
			secMode = schema.DefaultSecurity
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s outbound supports only None or TLS security.", schema.Label),
				"Choose None or TLS.",
				nil,
			)
		}
		spec.Config.Security = SecuritySpec{Mode: secMode}
		spec.Config.Transport = TransportSpec{Type: TransportRaw}
		spec.Config.UUID = ""
		spec.Config.Flow = ""
		spec.Config.Cipher = ""
		spec.Config.WSHeaders = nil
		if secMode == SecurityTLS {
			spec.Config.TLS = &tlsOpts
		} else {
			spec.Config.TLS = nil
		}

	case OutboundVLESS:
		spec.Config.UUID = strings.TrimSpace(spec.Config.UUID)
		if !IsValidUUID(spec.Config.UUID) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"A valid UUID is required for VLESS.",
				"Enter a standard UUIDv4 or click Generate.",
				nil,
			)
		}
		if secMode == "" {
			secMode = SecurityNone
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Unsupported security mode for VLESS.",
				"Choose Reality, TLS, or None.",
				nil,
			)
		}
		if !slices.Contains(schema.Transports, trType) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Unsupported transport for VLESS.",
				"Choose TCP (Raw), WebSocket, or gRPC.",
				nil,
			)
		}
		tr, wsHeaders, err := validateOutboundTransport(trType, spec.Config.Transport, spec.Config.WSHeaders)
		if err != nil {
			return OutboundSpec{}, err
		}
		sec, nextTLS, err := validateOutboundSecurity(secMode, spec.Config.Security, tlsOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		flow := strings.TrimSpace(spec.Config.Flow)
		if flow != "" && !slices.Contains(schema.Flows, flow) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("Unsupported VLESS flow %q.", flow),
				"Leave flow empty or select "+strings.Join(schema.Flows, ", ")+".",
				nil,
			)
		}
		if flow == VLESSVisionFlow && (tr.Type != TransportRaw || sec.Mode == SecurityNone) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Vision flow requires raw TCP transport with TLS or Reality.",
				"Clear the flow option when using WebSocket, gRPC, or no encryption.",
				nil,
			)
		}
		spec.Config.Security = sec
		spec.Config.Transport = tr
		spec.Config.TLS = nextTLS
		spec.Config.WSHeaders = wsHeaders
		spec.Config.Flow = flow
		spec.Config.Username = ""
		spec.Config.Password = ""
		spec.Config.Cipher = ""

	case OutboundVMess:
		spec.Config.UUID = strings.TrimSpace(spec.Config.UUID)
		if !IsValidUUID(spec.Config.UUID) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"A valid UUID is required for VMess.",
				"Enter a standard UUIDv4 or click Generate.",
				nil,
			)
		}
		if spec.Config.AlterID < 0 {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Alter ID must be zero or a positive integer.",
				"Use 0 for AEAD VMess or a positive integer for legacy mode.",
				nil,
			)
		}
		cipher := strings.ToLower(strings.TrimSpace(spec.Config.Cipher))
		if cipher == "" {
			cipher = VMessCipherAuto
		}
		if !slices.Contains(allowedVMessCiphers, cipher) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("Unsupported VMess cipher %q.", cipher),
				"Choose one of: "+strings.Join(allowedVMessCiphers, ", ")+".",
				nil,
			)
		}
		if secMode == "" {
			secMode = schema.DefaultSecurity
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Unsupported security mode for VMess.",
				"Choose None, TLS, or Reality.",
				nil,
			)
		}
		if !slices.Contains(schema.Transports, trType) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Unsupported transport for VMess.",
				"Choose TCP (Raw), WebSocket, or gRPC.",
				nil,
			)
		}
		tr, wsHeaders, err := validateOutboundTransport(trType, spec.Config.Transport, spec.Config.WSHeaders)
		if err != nil {
			return OutboundSpec{}, err
		}
		sec, nextTLS, err := validateOutboundSecurity(secMode, spec.Config.Security, tlsOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		spec.Config.Cipher = cipher
		spec.Config.Security = sec
		spec.Config.Transport = tr
		spec.Config.TLS = nextTLS
		spec.Config.WSHeaders = wsHeaders
		spec.Config.Username = ""
		spec.Config.Password = ""
		spec.Config.Flow = ""

	case OutboundMieru:
		spec.Config.Username = strings.TrimSpace(spec.Config.Username)
		if spec.Config.Username == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Mieru username is required.",
				"Enter the username configured on the Mieru server.",
				nil,
			)
		}
		if strings.TrimSpace(spec.Config.Password) == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Mieru password is required.",
				"Enter the password configured on the Mieru server.",
				nil,
			)
		}
		var rawTr, rawPattern, rawMux, rawHandshake string
		if spec.Config.Options != nil {
			if v, ok := spec.Config.Options["transport"].(string); ok {
				rawTr = v
			}
			if v, ok := spec.Config.Options["traffic_pattern"].(string); ok {
				rawPattern = v
			}
			if v, ok := spec.Config.Options["multiplexing"].(string); ok {
				rawMux = v
			}
			if v, ok := spec.Config.Options["handshake_mode"].(string); ok {
				rawHandshake = v
			}
		}
		tr, err := normalizeMieruTransport(rawTr)
		if err != nil {
			return OutboundSpec{}, err
		}
		pattern, err := validateMieruTrafficPattern(rawPattern)
		if err != nil {
			return OutboundSpec{}, err
		}
		mux, err := normalizeMieruMultiplexing(rawMux)
		if err != nil {
			return OutboundSpec{}, err
		}
		handshake, err := normalizeMieruHandshakeMode(rawHandshake)
		if err != nil {
			return OutboundSpec{}, err
		}
		opts := map[string]any{
			"transport":      tr,
			"multiplexing":   mux,
			"handshake_mode": handshake,
		}
		if pattern != "" {
			opts["traffic_pattern"] = pattern
		}
		spec.Config.Options = opts
		spec.Config.Security = SecuritySpec{Mode: SecurityNone}
		spec.Config.Transport = TransportSpec{Type: TransportRaw}
		spec.Config.TLS = nil
		spec.Config.WSHeaders = nil
		spec.Config.UDP = nil
		spec.Config.UUID = ""
		spec.Config.AlterID = 0
		spec.Config.Flow = ""
		spec.Config.Cipher = ""

	case OutboundTrustTunnel:
		spec.Config.Username = strings.TrimSpace(spec.Config.Username)
		if spec.Config.Username == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"TrustTunnel username is required.",
				"Enter the username configured on the TrustTunnel server.",
				nil,
			)
		}
		if strings.TrimSpace(spec.Config.Password) == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"TrustTunnel password is required.",
				"Enter the password configured on the TrustTunnel server.",
				nil,
			)
		}
		if secMode == "" {
			secMode = schema.DefaultSecurity
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"TrustTunnel outbound requires TLS security.",
				"Choose TLS.",
				nil,
			)
		}
		sec, nextTLS, err := validateOutboundSecurity(secMode, spec.Config.Security, tlsOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		var quic, healthCheck, hasHealthCheck bool
		var rawCC, rawBBR string
		var maxConns, minStreams, maxStreams int
		if spec.Config.Options != nil {
			if v, ok := spec.Config.Options["quic"].(bool); ok {
				quic = v
			}
			if v, ok := spec.Config.Options["congestion_controller"].(string); ok {
				rawCC = v
			}
			if rawHC, exists := spec.Config.Options["health_check"]; exists {
				if v, ok := rawHC.(bool); ok {
					healthCheck = v
					hasHealthCheck = true
				} else {
					return OutboundSpec{}, errs.New(errs.CodeValidationError, "invalid TrustTunnel health_check value", "use true or false", nil)
				}
			}
			if v, ok := spec.Config.Options["bbr_profile"].(string); ok {
				rawBBR = v
			}
			maxConns, err = parseOptionalNonNegInt(spec.Config.Options["max_connections"], "max_connections")
			if err != nil {
				return OutboundSpec{}, err
			}
			minStreams, err = parseOptionalNonNegInt(spec.Config.Options["min_streams"], "min_streams")
			if err != nil {
				return OutboundSpec{}, err
			}
			maxStreams, err = parseOptionalNonNegInt(spec.Config.Options["max_streams"], "max_streams")
			if err != nil {
				return OutboundSpec{}, err
			}
		}
		cc, err := normalizeTrustTunnelCC(rawCC)
		if err != nil {
			return OutboundSpec{}, err
		}
		bbrProfile, err := normalizeTrustTunnelBBRProfile(rawBBR)
		if err != nil {
			return OutboundSpec{}, err
		}
		if maxStreams > 0 && (maxConns > 0 || minStreams > 0) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"TrustTunnel max_streams cannot be combined with max_connections or min_streams",
				"set max_streams alone, or leave max_streams as 0 and use max_connections/min_streams",
				nil,
			)
		}
		opts := map[string]any{}
		if quic {
			opts["quic"] = true
			if cc != "" {
				opts["congestion_controller"] = cc
			}
		}
		if hasHealthCheck {
			opts["health_check"] = healthCheck
		}
		if bbrProfile != "" {
			opts["bbr_profile"] = bbrProfile
		}
		if maxStreams > 0 {
			opts["max_streams"] = maxStreams
		} else {
			if maxConns > 0 {
				opts["max_connections"] = maxConns
			}
			if minStreams > 0 {
				opts["min_streams"] = minStreams
			}
		}
		if len(opts) > 0 {
			spec.Config.Options = opts
		} else {
			spec.Config.Options = nil
		}
		spec.Config.Security = sec
		spec.Config.Transport = TransportSpec{Type: TransportRaw}
		spec.Config.TLS = nextTLS
		spec.Config.WSHeaders = nil
		spec.Config.UUID = ""
		spec.Config.AlterID = 0
		spec.Config.Flow = ""
		spec.Config.Cipher = ""

	case OutboundSnell:
		var snellOpts SnellOptions
		if spec.Config.Options != nil {
			if v, ok := spec.Config.Options["psk"].(string); ok {
				snellOpts.PSK = v
			}
			snellOpts.Version = spec.Config.Options["version"]
			if v, ok := spec.Config.Options["mode"].(string); ok {
				snellOpts.Mode = v
			}
			if v, ok := spec.Config.Options["obfs_mode"].(string); ok {
				snellOpts.ObfsMode = v
			}
			if v, ok := spec.Config.Options["obfs_host"].(string); ok {
				snellOpts.ObfsHost = v
			}
			if rawObfs, ok := spec.Config.Options["obfs-opts"].(map[string]any); ok {
				ob := &SnellObfsOpts{}
				if v, ok := rawObfs["mode"].(string); ok {
					ob.Mode = v
				}
				if v, ok := rawObfs["host"].(string); ok {
					ob.Host = v
				}
				snellOpts.ObfsOpts = ob
			}
		}
		if snellOpts.PSK == "" {
			snellOpts.PSK = spec.Config.Password
		}
		snellOpts.UDP = spec.Config.UDP
		resolved, err := resolveSnellOptions(snellOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		opts := map[string]any{
			"psk":     resolved.psk,
			"version": resolved.version,
		}
		if resolved.version == SnellVersion6 && resolved.mode != "" {
			opts["mode"] = resolved.mode
		}
		if resolved.obfsMode != "" {
			opts["obfs_mode"] = resolved.obfsMode
			if resolved.obfsHost != "" {
				opts["obfs_host"] = resolved.obfsHost
			}
		}
		spec.Config.Options = opts
		spec.Config.Password = resolved.psk
		spec.Config.Security = SecuritySpec{Mode: SecurityNone}
		spec.Config.Transport = TransportSpec{Type: TransportRaw}
		spec.Config.TLS = nil
		spec.Config.WSHeaders = nil
		spec.Config.Username = ""
		spec.Config.UUID = ""
		spec.Config.AlterID = 0
		spec.Config.Flow = ""
		spec.Config.Cipher = ""

	case OutboundShadowQUIC:
		spec.Config.Username = strings.TrimSpace(spec.Config.Username)
		spec.Config.Password = strings.TrimSpace(spec.Config.Password)
		if spec.Config.Username == "" || spec.Config.Password == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"ShadowQUIC username and password are required.",
				"Enter both username and password.",
				nil,
			)
		}
		var sqOpts ShadowQUICOptions
		if spec.Config.Options != nil {
			if v, ok := spec.Config.Options["sni"].(string); ok {
				sqOpts.SNI = v
			}
			if v, exists := spec.Config.Options["alpn"]; exists {
				sqOpts.ALPN = v
			}
			if v, exists := spec.Config.Options["zero_rtt"]; exists {
				sqOpts.ZeroRTT = v
			} else if v, exists := spec.Config.Options["zero-rtt"]; exists {
				sqOpts.ZeroRTT = v
			}
			if v, ok := spec.Config.Options["congestion_controller"].(string); ok {
				sqOpts.CongestionController = v
			} else if v, ok := spec.Config.Options["congestion-controller"].(string); ok {
				sqOpts.CongestionController = v
			}
		}
		resolved, err := resolveShadowQUICOptions(sqOpts, false)
		if err != nil {
			return OutboundSpec{}, err
		}
		opts := map[string]any{
			"zero_rtt": resolved.zeroRTT,
		}
		if resolved.sni != "" {
			opts["sni"] = resolved.sni
		}
		if len(resolved.alpn) > 0 {
			opts["alpn"] = slices.Clone(resolved.alpn)
		}
		if resolved.cc != "" {
			opts["congestion_controller"] = resolved.cc
		}
		spec.Config.Options = opts
		spec.Config.Security = SecuritySpec{Mode: SecurityNone, ALPN: slices.Clone(resolved.alpn)}
		spec.Config.Transport = TransportSpec{Type: TransportQUIC}
		if resolved.sni != "" {
			spec.Config.TLS = &OutboundTLSOptions{ServerName: resolved.sni}
		} else {
			spec.Config.TLS = nil
		}
		spec.Config.WSHeaders = nil
		spec.Config.UUID = ""
		spec.Config.AlterID = 0
		spec.Config.Flow = ""
		spec.Config.Cipher = ""

	case OutboundTrojan:
		if strings.TrimSpace(spec.Config.Password) == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Trojan password is required.",
				"Enter the server password.",
				nil,
			)
		}
		if secMode == "" {
			secMode = schema.DefaultSecurity
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Trojan outbound requires TLS or Reality security.",
				"Choose TLS or Reality.",
				nil,
			)
		}
		if !slices.Contains(schema.Transports, trType) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"Unsupported transport for Trojan.",
				"Choose TCP (Raw), WebSocket, or gRPC.",
				nil,
			)
		}
		tr, wsHeaders, err := validateOutboundTransport(trType, spec.Config.Transport, spec.Config.WSHeaders)
		if err != nil {
			return OutboundSpec{}, err
		}
		sec, nextTLS, err := validateOutboundSecurity(secMode, spec.Config.Security, tlsOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		spec.Config.Security = sec
		spec.Config.Transport = tr
		spec.Config.TLS = nextTLS
		spec.Config.WSHeaders = wsHeaders
		spec.Config.Username = ""
		spec.Config.UUID = ""
		spec.Config.Flow = ""
		spec.Config.Cipher = ""

	case OutboundShadowsocks:
		cipher := strings.ToLower(strings.TrimSpace(spec.Config.Cipher))
		if !slices.Contains(allowedOutboundSSCiphers, cipher) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("Unsupported Shadowsocks cipher %q.", cipher),
				"Choose a supported AEAD or Shadowsocks 2022 cipher.",
				nil,
			)
		}
		if err := validateOutboundSSPassword(cipher, spec.Config.Password); err != nil {
			return OutboundSpec{}, err
		}
		spec.Config.Cipher = cipher
		spec.Config.Security = SecuritySpec{Mode: SecurityNone}
		spec.Config.Transport = TransportSpec{Type: TransportRaw}
		spec.Config.TLS = nil
		spec.Config.WSHeaders = nil
		spec.Config.Username = ""
		spec.Config.UUID = ""
		spec.Config.Flow = ""

	case OutboundHysteria2, OutboundAnyTLS:
		spec.Config.Password = strings.TrimSpace(spec.Config.Password)
		if spec.Config.Password == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s password is required.", schema.Label),
				"Enter the server password.",
				nil,
			)
		}
		if secMode == "" {
			secMode = schema.DefaultSecurity
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s outbound requires TLS security.", schema.Label),
				"Choose TLS.",
				nil,
			)
		}
		if !schema.SupportsClientFingerprint {
			tlsOpts.ClientFingerprint = ""
		}
		sec, nextTLS, err := validateOutboundSecurity(secMode, spec.Config.Security, tlsOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		if spec.Type == OutboundHysteria2 {
			var obfs, obfsPass string
			if spec.Config.Options != nil {
				if raw, exists := spec.Config.Options["obfs"]; exists && raw != nil {
					s, ok := raw.(string)
					if !ok {
						return OutboundSpec{}, errs.New(errs.CodeValidationError, "Invalid Hysteria2 obfs value.", "Use salamander or leave empty.", nil)
					}
					obfs = strings.ToLower(strings.TrimSpace(s))
				}
				if raw, exists := spec.Config.Options["obfs_password"]; exists && raw != nil {
					s, ok := raw.(string)
					if !ok {
						return OutboundSpec{}, errs.New(errs.CodeValidationError, "Invalid Hysteria2 obfs_password value.", "Enter a single-line obfuscation password.", nil)
					}
					if hasControlChar(s) {
						return OutboundSpec{}, errs.New(errs.CodeValidationError, "Hysteria2 obfs_password cannot contain control characters or line breaks.", "Use a single-line obfuscation password.", nil)
					}
					obfsPass = strings.TrimSpace(s)
				}
			}
			switch obfs {
			case "":
				spec.Config.Options = nil
			case "salamander":
				if obfsPass == "" {
					return OutboundSpec{}, errs.New(errs.CodeValidationError, "Hysteria2 obfs_password is required when obfs is salamander.", "Enter the obfuscation password or clear obfs.", nil)
				}
				spec.Config.Options = map[string]any{
					"obfs":          "salamander",
					"obfs_password": obfsPass,
				}
			default:
				return OutboundSpec{}, errs.New(errs.CodeValidationError, "Unsupported Hysteria2 obfs mode.", "Use salamander or leave empty.", nil)
			}
		}
		spec.Config.Security = sec
		spec.Config.Transport = TransportSpec{Type: schema.DefaultTransport}
		spec.Config.TLS = nextTLS
		spec.Config.WSHeaders = nil
		spec.Config.Username = ""
		spec.Config.UUID = ""
		spec.Config.Flow = ""
		spec.Config.Cipher = ""

	case OutboundTUIC:
		spec.Config.UUID = strings.TrimSpace(spec.Config.UUID)
		if !IsValidUUID(spec.Config.UUID) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"A valid UUID is required for TUIC v5.",
				"Enter a standard UUIDv4 or click Generate.",
				nil,
			)
		}
		spec.Config.Password = strings.TrimSpace(spec.Config.Password)
		if spec.Config.Password == "" {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"TUIC v5 password is required.",
				"Enter the server password.",
				nil,
			)
		}
		if secMode == "" {
			secMode = schema.DefaultSecurity
		}
		if !slices.Contains(schema.SecurityModes, secMode) {
			return OutboundSpec{}, errs.New(
				errs.CodeValidationError,
				"TUIC v5 outbound requires TLS security.",
				"Choose TLS.",
				nil,
			)
		}
		tlsOpts.ClientFingerprint = ""
		sec, nextTLS, err := validateOutboundSecurity(secMode, spec.Config.Security, tlsOpts)
		if err != nil {
			return OutboundSpec{}, err
		}
		var cc string
		if spec.Config.Options != nil {
			if raw, exists := spec.Config.Options["congestion_controller"]; exists && raw != nil {
				s, ok := raw.(string)
				if !ok {
					return OutboundSpec{}, errs.New(errs.CodeValidationError, "Invalid TUIC v5 congestion_controller value.", "Use one of: cubic, new_reno, bbr.", nil)
				}
				cc = strings.ToLower(strings.TrimSpace(s))
			}
		}
		switch cc {
		case "":
			spec.Config.Options = nil
		case "cubic", "new_reno", "bbr":
			spec.Config.Options = map[string]any{"congestion_controller": cc}
		default:
			return OutboundSpec{}, errs.New(errs.CodeValidationError, "Unsupported TUIC v5 congestion_controller.", "Use one of: cubic, new_reno, bbr, or leave empty.", nil)
		}
		spec.Config.Security = sec
		spec.Config.Transport = TransportSpec{Type: schema.DefaultTransport}
		spec.Config.TLS = nextTLS
		spec.Config.WSHeaders = nil
		spec.Config.Username = ""
		spec.Config.Flow = ""
		spec.Config.Cipher = ""
	}

	return spec, nil
}

func validateOutboundTransport(trType string, in TransportSpec, headers map[string]string) (TransportSpec, map[string]string, error) {
	switch trType {
	case TransportRaw:
		return TransportSpec{Type: TransportRaw}, nil, nil
	case TransportWS:
		path := strings.TrimSpace(in.WSPath)
		if path == "" {
			return TransportSpec{}, nil, errs.New(
				errs.CodeValidationError,
				"WebSocket path is required.",
				"Enter a path starting with a slash, such as /ws.",
				nil,
			)
		}
		if hasControlChar(path) {
			return TransportSpec{}, nil, errs.New(
				errs.CodeValidationError,
				"WebSocket path cannot contain control characters or line breaks.",
				"Enter a single-line path starting with /, such as /ws.",
				nil,
			)
		}
		if !strings.HasPrefix(path, "/") {
			return TransportSpec{}, nil, errs.New(
				errs.CodeValidationError,
				"WebSocket path must start with /.",
				"Enter a path starting with a slash, such as /ws.",
				nil,
			)
		}
		wsHeaders, err := normalizeWSHeaders(headers)
		if err != nil {
			return TransportSpec{}, nil, err
		}
		return TransportSpec{Type: TransportWS, WSPath: path}, wsHeaders, nil
	case TransportGRPC:
		svcName := strings.TrimSpace(in.GRPCServiceName)
		if svcName == "" {
			return TransportSpec{}, nil, errs.New(
				errs.CodeValidationError,
				"gRPC service name is required.",
				"Enter the service name configured on the remote server.",
				nil,
			)
		}
		return TransportSpec{Type: TransportGRPC, GRPCServiceName: svcName}, nil, nil
	default:
		return TransportSpec{}, nil, errs.New(
			errs.CodeValidationError,
			"Unsupported transport type.",
			"Choose TCP (Raw), WebSocket, or gRPC.",
			nil,
		)
	}
}

func normalizeALPN(alpn []string) ([]string, error) {
	if len(alpn) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(alpn))
	for _, raw := range alpn {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if hasControlChar(item) {
			return nil, errs.New(
				errs.CodeValidationError,
				"ALPN protocol cannot contain control characters or line breaks.",
				"Use comma-separated protocol names such as h3 or h2, http/1.1.",
				nil,
			)
		}
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func validateOutboundSecurity(secMode string, in SecuritySpec, tlsOpts OutboundTLSOptions) (SecuritySpec, *OutboundTLSOptions, error) {
	switch secMode {
	case SecurityNone:
		return SecuritySpec{Mode: SecurityNone}, nil, nil
	case SecurityTLS:
		alpn, err := normalizeALPN(in.ALPN)
		if err != nil {
			return SecuritySpec{}, nil, err
		}
		var nextTLS *OutboundTLSOptions
		if tlsOpts.ServerName != "" || tlsOpts.SkipCertVerify || tlsOpts.ClientFingerprint != "" {
			cp := tlsOpts
			nextTLS = &cp
		}
		return SecuritySpec{Mode: SecurityTLS, ALPN: alpn}, nextTLS, nil
	case SecurityReality:
		if in.Reality == nil {
			return SecuritySpec{}, nil, errs.New(
				errs.CodeValidationError,
				"Reality settings are required.",
				"Provide a valid Reality public key.",
				nil,
			)
		}
		pubKey, err := validateRealityPublicKey(in.Reality.PublicKey)
		if err != nil {
			return SecuritySpec{}, nil, err
		}
		shortID := ""
		for _, sid := range in.Reality.ShortIDs {
			s := strings.TrimSpace(sid)
			if s == "" {
				continue
			}
			if len(s)%2 != 0 || len(s) > 16 || !hexRe.MatchString(s) {
				return SecuritySpec{}, nil, errs.New(
					errs.CodeValidationError,
					fmt.Sprintf("Reality short ID %q is invalid.", s),
					"Leave empty or enter an even-length hex string up to 16 characters.",
					nil,
				)
			}
			shortID = strings.ToLower(s)
			break
		}
		serverName := tlsOpts.ServerName
		var serverNames []string
		if serverName == "" && len(in.Reality.ServerNames) > 0 {
			serverName = strings.TrimSpace(in.Reality.ServerNames[0])
		}
		if serverName != "" {
			serverNames = []string{serverName}
		}
		var shortIDs []string
		if shortID != "" {
			shortIDs = []string{shortID}
		}
		reality := &RealitySpec{
			PublicKey:   pubKey,
			ServerNames: serverNames,
			ShortIDs:    shortIDs,
		}
		nextTLS := &OutboundTLSOptions{
			ServerName:        serverName,
			ClientFingerprint: tlsOpts.ClientFingerprint,
		}
		return SecuritySpec{Mode: SecurityReality, Reality: reality}, nextTLS, nil
	default:
		return SecuritySpec{}, nil, errs.New(
			errs.CodeValidationError,
			"Unsupported security mode.",
			"Choose Reality, TLS, or None.",
			nil,
		)
	}
}

