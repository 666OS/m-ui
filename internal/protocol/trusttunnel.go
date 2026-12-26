package protocol

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	TrustTunnelNetTCP    = "tcp"
	TrustTunnelNetTCPUDP = "tcp,udp"
	TrustTunnelCCBBR     = "bbr"
)

var (
	allowedTrustTunnelNetworks = []string{
		TrustTunnelNetTCPUDP,
		TrustTunnelNetTCP,
	}
	allowedTrustTunnelCCs = []string{
		"bbr",
		"cubic",
		"new_reno",
	}
	allowedTrustTunnelBBRProfiles = []string{
		"standard",
		"conservative",
		"aggressive",
	}
)

type TrustTunnelOptions struct {
	Network              any    `json:"network,omitempty"`
	CongestionController string `json:"congestion_controller,omitempty"`
}

type TrustTunnel struct{}

func (TrustTunnel) Name() string  { return TypeTrustTunnel }
func (TrustTunnel) Label() string { return "TrustTunnel" }

func (TrustTunnel) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP+UDP",
		SecurityModes:       []string{SecurityTLS},
		DefaultSecurity:     SecurityTLS,
		Transports:          []string{TransportRaw},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (TrustTunnel) Schema() []FieldSchema {
	return []FieldSchema{
		{
			Name:        "network",
			Type:        "select",
			Label:       "Network Mode",
			Required:    false,
			Default:     TrustTunnelNetTCPUDP,
			Options:     allowedTrustTunnelNetworks,
			Description: "tcp = HTTP/2 only; tcp,udp = HTTP/2 + HTTP/3.",
		},
		{
			Name:        "congestion_controller",
			Type:        "select",
			Label:       "Congestion Controller",
			Required:    false,
			Default:     TrustTunnelCCBBR,
			Options:     allowedTrustTunnelCCs,
			Description: "QUIC congestion control algorithm (applied when HTTP/3 / UDP is enabled).",
		},
	}
}

func (TrustTunnel) Defaults() (string, error) {
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityTLS},
		TransportSpec{Type: TransportRaw},
		TrustTunnelOptions{
			Network:              TrustTunnelNetTCPUDP,
			CongestionController: TrustTunnelCCBBR,
		},
	)
}

func normalizeTrustTunnelNetwork(raw any) (string, []string, error) {
	switch v := raw.(type) {
	case nil:
		return TrustTunnelNetTCPUDP, []string{"tcp", "udp"}, nil
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		s = strings.ReplaceAll(s, " ", "")
		s = strings.ReplaceAll(s, "+", ",")
		switch s {
		case "", "tcp,udp", "udp,tcp":
			return TrustTunnelNetTCPUDP, []string{"tcp", "udp"}, nil
		case "tcp":
			return TrustTunnelNetTCP, []string{"tcp"}, nil
		default:
			return "", nil, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("unsupported TrustTunnel network %q", v),
				"choose tcp or tcp,udp",
				nil,
			)
		}
	case []string:
		return normalizeTrustTunnelNetworkSlice(v)
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			str, ok := item.(string)
			if !ok {
				return "", nil, errs.New(
					errs.CodeValidationError,
					"invalid TrustTunnel network entry",
					"network entries must be strings: tcp or udp",
					nil,
				)
			}
			parts = append(parts, str)
		}
		return normalizeTrustTunnelNetworkSlice(parts)
	default:
		return "", nil, errs.New(
			errs.CodeValidationError,
			"invalid TrustTunnel network field",
			"use tcp or tcp,udp",
			nil,
		)
	}
}

func normalizeTrustTunnelNetworkSlice(parts []string) (string, []string, error) {
	if len(parts) == 0 {
		return TrustTunnelNetTCPUDP, []string{"tcp", "udp"}, nil
	}
	hasTCP := false
	hasUDP := false
	for _, p := range parts {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "tcp":
			hasTCP = true
		case "udp":
			hasUDP = true
		default:
			return "", nil, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("unsupported TrustTunnel network entry %q", p),
				"allowed entries: tcp, udp",
				nil,
			)
		}
	}
	if !hasTCP {
		return "", nil, errs.New(
			errs.CodeValidationError,
			"TrustTunnel network must include tcp",
			"use [\"tcp\"] for HTTP/2 or [\"tcp\",\"udp\"] for HTTP/2 + HTTP/3",
			nil,
		)
	}
	if hasUDP {
		return TrustTunnelNetTCPUDP, []string{"tcp", "udp"}, nil
	}
	return TrustTunnelNetTCP, []string{"tcp"}, nil
}

func normalizeTrustTunnelCC(s string) (string, error) {
	cc := strings.ToLower(strings.TrimSpace(s))
	if cc == "" {
		return "", nil
	}
	if !slices.Contains(allowedTrustTunnelCCs, cc) {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported TrustTunnel congestion_controller %q", s),
			"use one of: bbr, cubic, new_reno",
			nil,
		)
	}
	return cc, nil
}

func normalizeTrustTunnelBBRProfile(s string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(s))
	if p == "" {
		return "", nil
	}
	if !slices.Contains(allowedTrustTunnelBBRProfiles, p) {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported TrustTunnel bbr_profile %q", s),
			"use one of: standard, conservative, aggressive",
			nil,
		)
	}
	return p, nil
}

func parseOptionalNonNegInt(raw any, fieldName string) (int, error) {
	switch v := raw.(type) {
	case nil:
		return 0, nil
	case int:
		if v < 0 {
			return 0, errs.New(errs.CodeValidationError, fmt.Sprintf("TrustTunnel %s must be >= 0", fieldName), "use 0 to leave unset or a positive integer", nil)
		}
		return v, nil
	case int64:
		if v < 0 {
			return 0, errs.New(errs.CodeValidationError, fmt.Sprintf("TrustTunnel %s must be >= 0", fieldName), "use 0 to leave unset or a positive integer", nil)
		}
		return int(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < 0 {
			return 0, errs.New(errs.CodeValidationError, fmt.Sprintf("TrustTunnel %s must be a non-negative integer", fieldName), "use 0 to leave unset or a positive integer", nil)
		}
		return int(v), nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return 0, errs.New(errs.CodeValidationError, fmt.Sprintf("TrustTunnel %s must be a non-negative integer", fieldName), "use 0 to leave unset or a positive integer", err)
		}
		return n, nil
	default:
		return 0, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid TrustTunnel %s value", fieldName), "use 0 to leave unset or a positive integer", nil)
	}
}

type resolvedTrustTunnelOptions struct {
	networkKey string
	network    []string
	hasUDP     bool
	cc         string
}

func decodeTrustTunnelOptions(raw string) (resolvedTrustTunnelOptions, error) {
	if strings.TrimSpace(raw) == "" {
		return resolvedTrustTunnelOptions{
			networkKey: TrustTunnelNetTCPUDP,
			network:    []string{"tcp", "udp"},
			hasUDP:     true,
		}, nil
	}
	var opts TrustTunnelOptions
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return resolvedTrustTunnelOptions{}, errs.New(errs.CodeValidationError, "invalid trusttunnel options JSON", "check network and congestion_controller fields", err)
	}
	netKey, netSlice, err := normalizeTrustTunnelNetwork(opts.Network)
	if err != nil {
		return resolvedTrustTunnelOptions{}, err
	}
	cc, err := normalizeTrustTunnelCC(opts.CongestionController)
	if err != nil {
		return resolvedTrustTunnelOptions{}, err
	}
	return resolvedTrustTunnelOptions{
		networkKey: netKey,
		network:    netSlice,
		hasUDP:     slices.Contains(netSlice, "udp"),
		cc:         cc,
	}, nil
}

func effectiveTrustTunnelOptions(ir ResolvedInboundIR) (resolvedTrustTunnelOptions, error) {
	if len(ir.Options) == 0 {
		return decodeTrustTunnelOptions("")
	}
	return decodeTrustTunnelOptions(string(ir.Options))
}

func (tt TrustTunnel) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(tt.Capabilities(), ir); err != nil {
		return err
	}
	if _, err := effectiveTrustTunnelOptions(ir); err != nil {
		return err
	}
	return validateUserPassBindings("TrustTunnel", users)
}

func (TrustTunnel) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(UserPassCredential{Password: pw})
	return username, string(b), err
}

func (tt TrustTunnel) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := tt.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	opts, _ := effectiveTrustTunnelOptions(ir)

	listenerUsers := make([]map[string]string, 0, len(users))
	for _, u := range users {
		var cred UserPassCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers = append(listenerUsers, map[string]string{
			"username": strings.TrimSpace(u.Username),
			"password": cred.Password,
		})
	}

	out := map[string]any{
		"users":   listenerUsers,
		"network": slices.Clone(opts.network),
	}
	if opts.hasUDP && opts.cc != "" {
		out["congestion-controller"] = opts.cc
	}
	applyBaseLayers(out, "trusttunnel", ir)
	return out, nil
}

func (TrustTunnel) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return "", err
	}
	cp, err := CompileClientProxy(ir, user, publicHost)
	if err != nil {
		return "", err
	}
	return EncodeShareLink(cp)
}

const (
	ttTagVersion          uint64 = 0x00
	ttTagHostname         uint64 = 0x01
	ttTagAddresses        uint64 = 0x02
	ttTagCustomSNI        uint64 = 0x03
	ttTagUsername         uint64 = 0x05
	ttTagPassword         uint64 = 0x06
	ttTagSkipVerification uint64 = 0x07
	ttTagUpstreamProtocol uint64 = 0x09
	ttTagName             uint64 = 0x0C

	TrustTunnelUpstreamHTTP2 uint8 = 0x01
	TrustTunnelUpstreamHTTP3 uint8 = 0x02

	maxQUICVarInt        uint64 = (1 << 62) - 1
	maxTrustTunnelURILen int    = 16 * 1024
)

type TrustTunnelURI struct {
	Version          uint64
	Hostname         string
	Addresses        []string
	CustomSNI        string
	SNI              string
	Username         string
	Password         string
	SkipVerification bool
	UpstreamProtocol uint8
	Name             string
}

func appendQUICVarInt(dst []byte, v uint64) ([]byte, error) {
	if v > maxQUICVarInt {
		return nil, errs.New(errs.CodeValidationError, "TrustTunnel varint exceeds RFC 9000 maximum", "reduce encoded field size", nil)
	}
	switch {
	case v < 0x40:
		return append(dst, byte(v)), nil
	case v < 0x4000:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v)|0x4000)
		return append(dst, b[:]...), nil
	case v < 0x40000000:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v)|0x80000000)
		return append(dst, b[:]...), nil
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v|0xC000000000000000)
		return append(dst, b[:]...), nil
	}
}

func readQUICVarInt(buf []byte, off int) (uint64, int, error) {
	if off >= len(buf) {
		return 0, off, errs.New(errs.CodeValidationError, "truncated TrustTunnel varint", "provide a valid tt:// URI", nil)
	}
	prefix := buf[off] >> 6
	n := 1 << prefix
	if len(buf)-off < n {
		return 0, off, errs.New(errs.CodeValidationError, "truncated TrustTunnel varint", "provide a valid tt:// URI", nil)
	}
	var v uint64
	switch n {
	case 1:
		v = uint64(buf[off] & 0x3F)
	case 2:
		v = uint64(binary.BigEndian.Uint16(buf[off:off+2]) & 0x3FFF)
	case 4:
		v = uint64(binary.BigEndian.Uint32(buf[off:off+4]) & 0x3FFFFFFF)
	case 8:
		v = binary.BigEndian.Uint64(buf[off:off+8]) & 0x3FFFFFFFFFFFFFFF
	}
	return v, off + n, nil
}

func appendTTLV(dst []byte, tag uint64, val []byte) ([]byte, error) {
	var err error
	dst, err = appendQUICVarInt(dst, tag)
	if err != nil {
		return nil, err
	}
	dst, err = appendQUICVarInt(dst, uint64(len(val)))
	if err != nil {
		return nil, err
	}
	return append(dst, val...), nil
}

func appendTTLVString(dst []byte, tag uint64, s string) ([]byte, error) {
	return appendTTLV(dst, tag, []byte(s))
}

func EncodeTrustTunnelURI(cp ClientProxyIR) (string, error) {
	var buf []byte
	var err error

	verBytes, err := appendQUICVarInt(nil, 1)
	if err != nil {
		return "", err
	}
	if buf, err = appendTTLV(buf, ttTagVersion, verBytes); err != nil {
		return "", err
	}

	host := normalizeShareHost(cp.Server)
	if buf, err = appendTTLVString(buf, ttTagHostname, host); err != nil {
		return "", err
	}

	addr := net.JoinHostPort(host, strconv.Itoa(cp.Port))
	if buf, err = appendTTLVString(buf, ttTagAddresses, addr); err != nil {
		return "", err
	}

	if sni := resolveShareSNI(cp); shouldEmitSNI(sni, host) {
		if buf, err = appendTTLVString(buf, ttTagCustomSNI, sni); err != nil {
			return "", err
		}
	}

	if buf, err = appendTTLVString(buf, ttTagUsername, cp.Username); err != nil {
		return "", err
	}
	if buf, err = appendTTLVString(buf, ttTagPassword, cp.Password); err != nil {
		return "", err
	}

	skip := byte(0x00)
	if cp.SkipCertVerify || isSelfSignedCert(cp.Security.Cert) {
		skip = 0x01
	}
	if buf, err = appendTTLV(buf, ttTagSkipVerification, []byte{skip}); err != nil {
		return "", err
	}

	protoByte := TrustTunnelUpstreamHTTP2
	if b, ok := cp.Options["quic"].(bool); ok && b {
		protoByte = TrustTunnelUpstreamHTTP3
	}
	if buf, err = appendTTLV(buf, ttTagUpstreamProtocol, []byte{protoByte}); err != nil {
		return "", err
	}

	if name := strings.TrimSpace(cp.Name); name != "" {
		if buf, err = appendTTLVString(buf, ttTagName, name); err != nil {
			return "", err
		}
	}

	return "tt://?" + base64.RawURLEncoding.EncodeToString(buf), nil
}

func DecodeTrustTunnelURI(rawURI string) (TrustTunnelURI, error) {
	out, _, err := decodeTrustTunnelURI(rawURI)
	return out, err
}

func decodeTrustTunnelURI(rawURI string) (TrustTunnelURI, string, error) {
	if len(rawURI) > maxTrustTunnelURILen {
		return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "TrustTunnel URI exceeds maximum length", "keep tt:// URI within 16 KB", nil)
	}
	if len(rawURI) < 6 || !strings.EqualFold(rawURI[:6], "tt://?") {
		return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel URI prefix", "expected tt://?...", nil)
	}
	rest := rawURI[6:]
	var fragment string
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rawFrag := rest[idx+1:]
		rest = rest[:idx]
		if unescaped, err := url.QueryUnescape(rawFrag); err == nil {
			fragment = strings.TrimSpace(unescaped)
		} else {
			fragment = strings.TrimSpace(rawFrag)
		}
	}
	if rest == "" || strings.Contains(rest, "=") {
		return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel base64url payload", "use unpadded base64url encoding", nil)
	}
	buf, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "failed to decode TrustTunnel URI payload", "check base64url encoding", err)
	}

	out := TrustTunnelURI{
		UpstreamProtocol: TrustTunnelUpstreamHTTP2,
	}
	var tlvName string
	off := 0
	for off < len(buf) {
		var tag, length uint64
		tag, off, err = readQUICVarInt(buf, off)
		if err != nil {
			return TrustTunnelURI{}, "", err
		}
		length, off, err = readQUICVarInt(buf, off)
		if err != nil {
			return TrustTunnelURI{}, "", err
		}
		if length > uint64(len(buf)-off) {
			return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "truncated TrustTunnel TLV value", "provide a valid tt:// URI", nil)
		}
		val := buf[off : off+int(length)]
		off += int(length)

		switch tag {
		case ttTagVersion:
			ver, nextOff, vErr := readQUICVarInt(val, 0)
			if vErr != nil || nextOff != len(val) {
				return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel version TLV", "expected RFC 9000 varint version", vErr)
			}
			out.Version = ver
		case ttTagHostname:
			out.Hostname = string(val)
		case ttTagAddresses:
			addr := string(val)
			host, portStr, splitErr := net.SplitHostPort(addr)
			if splitErr != nil || strings.TrimSpace(host) == "" {
				return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel address", "expected host:port", splitErr)
			}
			if _, ok := parseDigitsPort(strings.TrimSpace(portStr)); !ok {
				return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel address port", "port must be between 1 and 65535", nil)
			}
			out.Addresses = append(out.Addresses, addr)
		case ttTagCustomSNI:
			out.CustomSNI = string(val)
		case ttTagUsername:
			out.Username = string(val)
		case ttTagPassword:
			out.Password = string(val)
		case ttTagSkipVerification:
			if len(val) != 1 || (val[0] != 0x00 && val[0] != 0x01) {
				return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel skip_verification TLV", "expected 1-byte boolean 0x00 or 0x01", nil)
			}
			out.SkipVerification = val[0] == 0x01
		case ttTagUpstreamProtocol:
			if len(val) != 1 || (val[0] != TrustTunnelUpstreamHTTP2 && val[0] != TrustTunnelUpstreamHTTP3) {
				return TrustTunnelURI{}, "", errs.New(errs.CodeValidationError, "invalid TrustTunnel upstream_protocol TLV", "expected 0x01 (http2) or 0x02 (http3)", nil)
			}
			out.UpstreamProtocol = val[0]
		case ttTagName:
			tlvName = strings.TrimSpace(string(val))
		}
	}

	if out.CustomSNI != "" {
		out.SNI = out.CustomSNI
	} else {
		out.SNI = out.Hostname
	}
	explicitName := fragment
	if explicitName == "" {
		explicitName = tlvName
	}
	switch {
	case explicitName != "":
		out.Name = explicitName
	case len(out.Addresses) > 0:
		out.Name = out.Addresses[0]
	default:
		out.Name = out.Hostname
	}
	return out, explicitName, nil
}
