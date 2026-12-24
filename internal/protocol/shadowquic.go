package protocol

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	ShadowQUICDefaultALPN            = "h3"
	ShadowQUICDefaultJLSUpstreamAddr = "www.microsoft.com:443"
	ShadowQUICCCCubic                = "cubic"
	ShadowQUICCCBBR                  = "bbr"
)

var allowedShadowQUICCCs = []string{
	"cubic",
	"new_reno",
	"bbr",
}

type ShadowQUICJLSUpstream struct {
	Addr string `json:"addr,omitempty"`
	SNI  string `json:"sni,omitempty"`
}

type ShadowQUICOptions struct {
	JLSUpstreamAddr      string                 `json:"jls_upstream_addr,omitempty"`
	JLSUpstreamSNI       string                 `json:"jls_upstream_sni,omitempty"`
	JLSUpstream          *ShadowQUICJLSUpstream `json:"jls-upstream,omitempty"`
	SNI                  string                 `json:"sni,omitempty"`
	ALPN                 any                    `json:"alpn,omitempty"`
	ZeroRTT              any                    `json:"zero_rtt,omitempty"`
	ZeroRTTHyphen        any                    `json:"zero-rtt,omitempty"`
	CongestionController string                 `json:"congestion_controller,omitempty"`
	CCHyphen             string                 `json:"congestion-controller,omitempty"`
}

type resolvedShadowQUICOptions struct {
	jlsUpstreamAddr string
	jlsUpstreamSNI  string
	sni             string
	alpn            []string
	zeroRTT         bool
	cc              string
}

func shadowQUICCommonFields() []FieldSchema {
	return []FieldSchema{
		{
			Name:        "alpn",
			Type:        "string",
			Label:       "ALPN",
			Required:    false,
			Default:     ShadowQUICDefaultALPN,
			Description: "Comma-separated ALPN list (e.g. h3).",
		},
		{
			Name:        "zero_rtt",
			Type:        "bool",
			Label:       "0-RTT",
			Required:    false,
			Default:     false,
			Description: "Enable QUIC 0-RTT handshake (keep disabled if incompatible with peer).",
		},
		{
			Name:        "congestion_controller",
			Type:        "select",
			Label:       "Congestion Controller",
			Required:    false,
			Default:     ShadowQUICCCCubic,
			Options:     slices.Clone(allowedShadowQUICCCs),
			Description: "QUIC congestion control algorithm.",
		},
	}
}

func shadowQUICOutboundFields() []FieldSchema {
	fields := []FieldSchema{
		{
			Name:        "sni",
			Type:        "string",
			Label:       "SNI",
			Required:    false,
			Default:     "",
			Description: "Optional SNI used by the ShadowQUIC TLS handshake.",
		},
	}
	return append(fields, shadowQUICCommonFields()...)
}

type ShadowQUIC struct{}

func (ShadowQUIC) Name() string  { return TypeShadowQUIC }
func (ShadowQUIC) Label() string { return "ShadowQUIC" }

func (ShadowQUIC) Capabilities() Capabilities {
	return Capabilities{
		Network:             "UDP",
		SecurityModes:       []string{SecurityNone},
		DefaultSecurity:     SecurityNone,
		Transports:          []string{TransportQUIC},
		DefaultTransport:    TransportQUIC,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  false,
	}
}

func (ShadowQUIC) Schema() []FieldSchema {
	fields := []FieldSchema{
		{
			Name:        "jls_upstream_addr",
			Type:        "string",
			Label:       "JLS Upstream Addr",
			Required:    true,
			Default:     ShadowQUICDefaultJLSUpstreamAddr,
			Description: "Camouflage upstream address in host:port format (e.g. www.microsoft.com:443).",
		},
		{
			Name:        "jls_upstream_sni",
			Type:        "string",
			Label:       "JLS Upstream SNI",
			Required:    false,
			Default:     "",
			Description: "Optional JLS camouflage SNI; inferred from addr if empty.",
		},
	}
	return append(fields, shadowQUICCommonFields()...)
}

func (ShadowQUIC) Defaults() (string, error) {
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityNone},
		TransportSpec{Type: TransportQUIC},
		ShadowQUICOptions{
			JLSUpstreamAddr:      ShadowQUICDefaultJLSUpstreamAddr,
			ALPN:                 ShadowQUICDefaultALPN,
			ZeroRTT:              false,
			CongestionController: ShadowQUICCCCubic,
		},
	)
}

func normalizeShadowQUICCC(raw string) (string, error) {
	cc := strings.ToLower(strings.TrimSpace(raw))
	if cc == "" {
		return "", nil
	}
	if !slices.Contains(allowedShadowQUICCCs, cc) {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported ShadowQUIC congestion_controller %q", raw),
			"use one of: cubic, new_reno, bbr",
			nil,
		)
	}
	return cc, nil
}

func normalizeShadowQUICALPN(raw any) ([]string, error) {
	switch v := raw.(type) {
	case nil:
		return nil, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil, nil
		}
		parts := strings.Split(trimmed, ",")
		return normalizeALPN(parts)
	case []string:
		return normalizeALPN(v)
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			str, ok := item.(string)
			if !ok {
				return nil, errs.New(
					errs.CodeValidationError,
					"invalid ShadowQUIC ALPN entry",
					"use comma-separated protocol names such as h3",
					nil,
				)
			}
			parts = append(parts, str)
		}
		return normalizeALPN(parts)
	default:
		return nil, errs.New(
			errs.CodeValidationError,
			"invalid ShadowQUIC ALPN field",
			"use comma-separated protocol names such as h3",
			nil,
		)
	}
}

func normalizeShadowQUICBool(raw any, fieldName string) (bool, error) {
	switch v := raw.(type) {
	case nil:
		return false, nil
	case bool:
		return v, nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return false, nil
		}
		b, err := strconv.ParseBool(s)
		if err != nil {
			return false, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("invalid ShadowQUIC %s value %q", fieldName, v),
				"use true or false",
				err,
			)
		}
		return b, nil
	default:
		return false, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid ShadowQUIC %s field", fieldName),
			"use true or false",
			nil,
		)
	}
}

func validateShadowQUICJLSAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", errs.New(
			errs.CodeValidationError,
			"ShadowQUIC JLS upstream address is required",
			"set jls_upstream_addr e.g. www.example.com:443",
			nil,
		)
	}
	if hasControlChar(trimmed) {
		return "", errs.New(
			errs.CodeValidationError,
			"ShadowQUIC JLS upstream address cannot contain control characters",
			"enter a valid host:port address",
			nil,
		)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", errs.New(
			errs.CodeValidationError,
			"ShadowQUIC JLS upstream address must be host:port",
			"set jls_upstream_addr e.g. www.example.com:443",
			err,
		)
	}
	if _, ok := parseDigitsPort(strings.TrimSpace(portStr)); !ok {
		return "", errs.New(
			errs.CodeValidationError,
			"ShadowQUIC JLS upstream port must be between 1 and 65535",
			"set jls_upstream_addr e.g. www.example.com:443",
			nil,
		)
	}
	return trimmed, nil
}

func resolveShadowQUICOptions(opts ShadowQUICOptions, requireJLSAddr bool) (resolvedShadowQUICOptions, error) {
	addr := strings.TrimSpace(opts.JLSUpstreamAddr)
	sni := strings.TrimSpace(opts.JLSUpstreamSNI)
	if opts.JLSUpstream != nil {
		if addr == "" {
			addr = strings.TrimSpace(opts.JLSUpstream.Addr)
		}
		if sni == "" {
			sni = strings.TrimSpace(opts.JLSUpstream.SNI)
		}
	}
	if requireJLSAddr {
		var err error
		addr, err = validateShadowQUICJLSAddr(addr)
		if err != nil {
			return resolvedShadowQUICOptions{}, err
		}
	}
	if hasControlChar(sni) {
		return resolvedShadowQUICOptions{}, errs.New(
			errs.CodeValidationError,
			"ShadowQUIC JLS upstream SNI cannot contain control characters",
			"enter a valid hostname such as example.com",
			nil,
		)
	}
	clientSNI := strings.TrimSpace(opts.SNI)
	if hasControlChar(clientSNI) {
		return resolvedShadowQUICOptions{}, errs.New(
			errs.CodeValidationError,
			"ShadowQUIC SNI cannot contain control characters",
			"enter a valid hostname such as example.com",
			nil,
		)
	}
	alpn, err := normalizeShadowQUICALPN(opts.ALPN)
	if err != nil {
		return resolvedShadowQUICOptions{}, err
	}
	rawZeroRTT := opts.ZeroRTT
	if rawZeroRTT == nil {
		rawZeroRTT = opts.ZeroRTTHyphen
	}
	zeroRTT, err := normalizeShadowQUICBool(rawZeroRTT, "zero_rtt")
	if err != nil {
		return resolvedShadowQUICOptions{}, err
	}
	rawCC := opts.CongestionController
	if strings.TrimSpace(rawCC) == "" {
		rawCC = opts.CCHyphen
	}
	cc, err := normalizeShadowQUICCC(rawCC)
	if err != nil {
		return resolvedShadowQUICOptions{}, err
	}
	return resolvedShadowQUICOptions{
		jlsUpstreamAddr: addr,
		jlsUpstreamSNI:  sni,
		sni:             clientSNI,
		alpn:            alpn,
		zeroRTT:         zeroRTT,
		cc:              cc,
	}, nil
}

func decodeShadowQUICOptions(raw string) (resolvedShadowQUICOptions, error) {
	if strings.TrimSpace(raw) == "" {
		return resolvedShadowQUICOptions{}, errs.New(
			errs.CodeValidationError,
			"ShadowQUIC JLS upstream address is required",
			"set jls_upstream_addr e.g. www.example.com:443",
			nil,
		)
	}
	var opts ShadowQUICOptions
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return resolvedShadowQUICOptions{}, errs.New(
			errs.CodeValidationError,
			"invalid shadowquic options JSON",
			"check jls_upstream_addr, alpn, zero_rtt, and congestion_controller fields",
			err,
		)
	}
	return resolveShadowQUICOptions(opts, true)
}

func effectiveShadowQUICOptions(ir ResolvedInboundIR) (resolvedShadowQUICOptions, error) {
	if len(ir.Options) == 0 {
		return decodeShadowQUICOptions("")
	}
	return decodeShadowQUICOptions(string(ir.Options))
}

func (sq ShadowQUIC) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(sq.Capabilities(), ir); err != nil {
		return err
	}
	if _, err := effectiveShadowQUICOptions(ir); err != nil {
		return err
	}
	return validateUserPassBindings("ShadowQUIC", users)
}

func (ShadowQUIC) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(UserPassCredential{Password: pw})
	return username, string(b), err
}

func (sq ShadowQUIC) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := sq.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	opts, _ := effectiveShadowQUICOptions(ir)

	listenerUsers := make([]map[string]string, 0, len(users))
	for _, u := range users {
		var cred UserPassCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers = append(listenerUsers, map[string]string{
			"username": strings.TrimSpace(u.Username),
			"password": cred.Password,
		})
	}

	upstream := map[string]any{
		"addr": opts.jlsUpstreamAddr,
	}
	if opts.jlsUpstreamSNI != "" {
		upstream["sni"] = opts.jlsUpstreamSNI
	}

	out := map[string]any{
		"users":        listenerUsers,
		"jls-upstream": upstream,
		"zero-rtt":     opts.zeroRTT,
	}
	if len(opts.alpn) > 0 {
		out["alpn"] = slices.Clone(opts.alpn)
	}
	if opts.cc != "" {
		out["congestion-controller"] = opts.cc
	}
	applyBaseLayers(out, "shadowquic", ir)
	return out, nil
}

func (ShadowQUIC) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
