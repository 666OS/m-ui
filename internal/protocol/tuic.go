package protocol

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

type TUICConfig struct {
	CongestionController  string   `json:"congestion_controller,omitempty"`
	MaxIdleTime           int      `json:"max_idle_time,omitempty"`
	AuthenticationTimeout int      `json:"authentication_timeout,omitempty"`
	MaxUDPRelayPacketSize int      `json:"max_udp_relay_packet_size,omitempty"`
	ALPN                  []string `json:"alpn,omitempty"`
}

type TUICCredential struct {
	UUID     string `json:"uuid"`
	Password string `json:"password"`
}

type TUICv5 struct{}

func (TUICv5) Name() string  { return TypeTUIC }
func (TUICv5) Label() string { return "TUIC v5" }

func (TUICv5) Capabilities() Capabilities {
	return Capabilities{
		Network:             "UDP",
		SecurityModes:       []string{SecurityTLS},
		DefaultSecurity:     SecurityTLS,
		Transports:          []string{TransportQUIC},
		DefaultTransport:    TransportQUIC,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (TUICv5) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "cert_id", Type: "int", Label: "TLS Certificate", Required: true},
		{Name: "congestion_controller", Type: "select", Label: "Congestion Controller", Required: false, Default: "bbr", Options: []string{"bbr", "cubic", "new_reno"}},
		{Name: "max_idle_time", Type: "int", Label: "Max Idle Time (ms)", Required: false, Default: 15000},
		{Name: "authentication_timeout", Type: "int", Label: "Auth Timeout (ms)", Required: false, Default: 1000},
		{Name: "max_udp_relay_packet_size", Type: "int", Label: "Max UDP Relay Packet Size", Required: false, Default: 1500},
		{Name: "alpn", Type: "string_list", Label: "ALPN", Required: false, Default: []string{"h3"}},
	}
}

func (TUICv5) Defaults() (string, error) {
	alpn := []string{"h3"}
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityTLS, ALPN: alpn},
		TransportSpec{Type: TransportQUIC},
		TUICConfig{
			CongestionController:  "bbr",
			MaxIdleTime:           15000,
			AuthenticationTimeout: 1000,
			MaxUDPRelayPacketSize: 1500,
			ALPN:                  alpn,
		},
	)
}

func decodeTUICConfig(raw string) (TUICConfig, error) {
	var cfg TUICConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid tuic config JSON", "check tuic configuration fields", err)
	}
	return cfg, nil
}

func (t TUICv5) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(t.Capabilities(), ir); err != nil {
		return err
	}
	var cfg TUICConfig
	if len(ir.Options) > 0 {
		if err := json.Unmarshal(ir.Options, &cfg); err != nil {
			return errs.New(errs.CodeValidationError, "invalid tuic options JSON", "check tuic configuration fields", err)
		}
	}
	switch cfg.CongestionController {
	case "", "bbr", "cubic", "new_reno":
	default:
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported TUIC v5 congestion_controller %q", cfg.CongestionController),
			"use one of: bbr, cubic, new_reno",
			nil,
		)
	}
	if cfg.MaxIdleTime < 0 || cfg.AuthenticationTimeout < 0 || cfg.MaxUDPRelayPacketSize < 0 {
		return errs.New(
			errs.CodeValidationError,
			"TUIC v5 timeout and packet size values must be >= 0",
			"use 0 for defaults or positive integers",
			nil,
		)
	}
	seenUUIDs := make(map[string]struct{}, len(users))
	for _, u := range users {
		var cred TUICCredential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid TUIC credential for user %q", u.Username), "regenerate user credential", err)
		}
		if !IsValidUUID(cred.UUID) {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("TUIC v5 user key %q must be a valid UUID", cred.UUID),
				"use a UUIDv4 as the TUIC v5 listener user key",
				nil,
			)
		}
		if u.InboundKey != "" && u.InboundKey != cred.UUID {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("TUIC v5 inbound_key %q must match credential uuid %q", u.InboundKey, cred.UUID),
				"set inbound_key to credential.uuid for TUIC v5 bindings",
				nil,
			)
		}
		if strings.TrimSpace(cred.Password) == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("empty TUIC v5 password for user %q", u.Username), "provide a non-empty password", nil)
		}
		if _, dup := seenUUIDs[cred.UUID]; dup {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("duplicate TUIC v5 UUID %q", cred.UUID), "each user on a TUIC v5 node must have a unique UUID", nil)
		}
		seenUUIDs[cred.UUID] = struct{}{}
	}
	return nil
}

func (TUICv5) GenerateCredential(_ string, _ string) (string, string, error) {
	u, err := NewUUID()
	if err != nil {
		return "", "", err
	}
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(TUICCredential{UUID: u, Password: pw})
	return u, string(b), err
}

func (t TUICv5) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := t.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	var cfg TUICConfig
	_ = json.Unmarshal(ir.Options, &cfg)

	userMap := make(map[string]string, len(users))
	for _, u := range users {
		var cred TUICCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		userMap[cred.UUID] = cred.Password
	}
	cc := cfg.CongestionController
	if cc == "" {
		cc = "bbr"
	}
	maxIdle := cfg.MaxIdleTime
	if maxIdle <= 0 {
		maxIdle = 15000
	}
	authTimeout := cfg.AuthenticationTimeout
	if authTimeout <= 0 {
		authTimeout = 1000
	}
	maxUDP := cfg.MaxUDPRelayPacketSize
	if maxUDP <= 0 {
		maxUDP = 1500
	}
	if len(ir.Security.ALPN) == 0 {
		ir.Security.ALPN = []string{"h3"}
	}

	out := map[string]any{
		"users":                     userMap,
		"congestion-controller":     cc,
		"max-idle-time":             maxIdle,
		"authentication-timeout":    authTimeout,
		"max-udp-relay-packet-size": maxUDP,
	}
	applyBaseLayers(out, "tuic", ir)
	return out, nil
}

func (TUICv5) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
