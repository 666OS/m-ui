package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	MieruTransportTCP     = "TCP"
	MieruTransportUDP     = "UDP"
	MieruMinTCPIdleTimeout = 60

	MieruMultiplexingOff    = "MULTIPLEXING_OFF"
	MieruMultiplexingLow    = "MULTIPLEXING_LOW"
	MieruMultiplexingMiddle = "MULTIPLEXING_MIDDLE"
	MieruMultiplexingHigh   = "MULTIPLEXING_HIGH"

	MieruHandshakeStandard = "HANDSHAKE_STANDARD"
	MieruHandshakeNoWait   = "HANDSHAKE_NO_WAIT"
)

var (
	allowedMieruTransports = []string{
		MieruTransportTCP,
		MieruTransportUDP,
	}
	allowedMieruMultiplexing = []string{
		MieruMultiplexingOff,
		MieruMultiplexingLow,
		MieruMultiplexingMiddle,
		MieruMultiplexingHigh,
	}
	allowedMieruHandshakeModes = []string{
		MieruHandshakeStandard,
		MieruHandshakeNoWait,
	}
)

type MieruOptions struct {
	Transport           string `json:"transport,omitempty"`
	TrafficPattern      string `json:"traffic_pattern,omitempty"`
	TCPIdleTimeout      int    `json:"tcp_idle_timeout,omitempty"`
	UserHintIsMandatory bool   `json:"user_hint_is_mandatory,omitempty"`
}

type Mieru struct{}

func (Mieru) Name() string  { return TypeMieru }
func (Mieru) Label() string { return "Mieru" }

func (Mieru) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP+UDP",
		SecurityModes:       []string{SecurityNone},
		DefaultSecurity:     SecurityNone,
		Transports:          []string{TransportRaw},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  false,
	}
}

func (Mieru) Schema() []FieldSchema {
	return []FieldSchema{
		{
			Name:        "transport",
			Type:        "select",
			Label:       "Transport",
			Required:    false,
			Default:     MieruTransportTCP,
			Options:     allowedMieruTransports,
			Description: "Underlying transport protocol (TCP or UDP).",
		},
		{
			Name:        "traffic_pattern",
			Type:        "string",
			Label:       "Traffic Pattern",
			Required:    false,
			Default:     "",
			Description: "Optional base64 string to fine-tune network behavior.",
		},
		{
			Name:        "tcp_idle_timeout",
			Type:        "int",
			Label:       "TCP Idle Timeout (s)",
			Required:    false,
			Placeholder: "1800",
			Description: "Leave empty for default (1800s); when set, minimum is 60 seconds.",
		},
		{
			Name:        "user_hint_is_mandatory",
			Type:        "bool",
			Label:       "User Hint Mandatory",
			Required:    false,
			Default:     false,
			Description: "Require clients to include user hint for lookup.",
		},
	}
}

func (Mieru) Defaults() (string, error) {
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityNone},
		TransportSpec{Type: TransportRaw},
		MieruOptions{Transport: MieruTransportTCP},
	)
}

func normalizeMieruTransport(s string) (string, error) {
	tr := strings.ToUpper(strings.TrimSpace(s))
	if tr == "" {
		return MieruTransportTCP, nil
	}
	if tr != MieruTransportTCP && tr != MieruTransportUDP {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported Mieru transport %q", s),
			"choose TCP or UDP",
			nil,
		)
	}
	return tr, nil
}

func normalizeMieruMultiplexing(s string) (string, error) {
	v := strings.ToUpper(strings.TrimSpace(s))
	if v == "" {
		return MieruMultiplexingLow, nil
	}
	for _, allowed := range allowedMieruMultiplexing {
		if v == allowed {
			return v, nil
		}
	}
	return "", errs.New(
		errs.CodeValidationError,
		fmt.Sprintf("unsupported Mieru multiplexing %q", s),
		"choose one of: MULTIPLEXING_OFF, MULTIPLEXING_LOW, MULTIPLEXING_MIDDLE, MULTIPLEXING_HIGH",
		nil,
	)
}

func normalizeMieruHandshakeMode(s string) (string, error) {
	v := strings.ToUpper(strings.TrimSpace(s))
	if v == "" {
		return MieruHandshakeStandard, nil
	}
	for _, allowed := range allowedMieruHandshakeModes {
		if v == allowed {
			return v, nil
		}
	}
	return "", errs.New(
		errs.CodeValidationError,
		fmt.Sprintf("unsupported Mieru handshake_mode %q", s),
		"choose HANDSHAKE_STANDARD or HANDSHAKE_NO_WAIT",
		nil,
	)
}

func validateMieruTrafficPattern(s string) (string, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", nil
	}
	if _, err := base64.StdEncoding.DecodeString(trimmed); err != nil {
		return "", errs.New(
			errs.CodeValidationError,
			"invalid Mieru traffic_pattern base64 value",
			"provide a valid standard base64 string or leave empty",
			err,
		)
	}
	return trimmed, nil
}

func validateMieruTCPIdleTimeout(v int) error {
	if v < 0 || (v > 0 && v < MieruMinTCPIdleTimeout) {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid Mieru tcp_idle_timeout %d", v),
			"leave empty for default or use an integer >= 60 seconds",
			nil,
		)
	}
	return nil
}

func decodeMieruOptions(raw string) (MieruOptions, error) {
	var opts MieruOptions
	if strings.TrimSpace(raw) == "" {
		opts.Transport = MieruTransportTCP
		return opts, nil
	}
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, errs.New(errs.CodeValidationError, "invalid mieru options JSON", "check transport, traffic_pattern, and tcp_idle_timeout fields", err)
	}
	tr, err := normalizeMieruTransport(opts.Transport)
	if err != nil {
		return opts, err
	}
	pattern, err := validateMieruTrafficPattern(opts.TrafficPattern)
	if err != nil {
		return opts, err
	}
	if err := validateMieruTCPIdleTimeout(opts.TCPIdleTimeout); err != nil {
		return opts, err
	}
	opts.Transport = tr
	opts.TrafficPattern = pattern
	return opts, nil
}

func effectiveMieruOptions(ir ResolvedInboundIR) (MieruOptions, error) {
	if len(ir.Options) == 0 {
		return MieruOptions{Transport: MieruTransportTCP}, nil
	}
	return decodeMieruOptions(string(ir.Options))
}

func (m Mieru) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(m.Capabilities(), ir); err != nil {
		return err
	}
	if _, err := effectiveMieruOptions(ir); err != nil {
		return err
	}
	return validateUserPassBindings("Mieru", users)
}

func (Mieru) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(UserPassCredential{Password: pw})
	return username, string(b), err
}

func (m Mieru) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := m.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	opts, _ := effectiveMieruOptions(ir)

	listenerUsers := make(map[string]string, len(users))
	for _, u := range users {
		var cred UserPassCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers[strings.TrimSpace(u.Username)] = cred.Password
	}

	out := map[string]any{
		"transport": opts.Transport,
		"users":     listenerUsers,
	}
	if opts.TrafficPattern != "" {
		out["traffic-pattern"] = opts.TrafficPattern
	}
	if opts.TCPIdleTimeout > 0 {
		out["tcp-idle-timeout"] = opts.TCPIdleTimeout
	}
	if opts.UserHintIsMandatory {
		out["user-hint-is-mandatory"] = true
	}
	applyBaseLayers(out, "mieru", ir)
	return out, nil
}

func (Mieru) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
