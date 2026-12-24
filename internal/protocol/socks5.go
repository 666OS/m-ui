package protocol

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

type Socks5Config struct {
	UDP *bool `json:"udp,omitempty"`
}

type UserPassCredential struct {
	Password string `json:"password"`
}

type Socks5 struct{}

func (Socks5) Name() string  { return TypeSocks5 }
func (Socks5) Label() string { return "SOCKS5" }

func (Socks5) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP+UDP",
		SecurityModes:       []string{SecurityNone, SecurityTLS},
		DefaultSecurity:     SecurityNone,
		Transports:          []string{TransportRaw},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (Socks5) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "udp", Type: "bool", Label: "Enable UDP", Required: false, Default: true},
		{Name: "cert_id", Type: "int", Label: "TLS Certificate", Required: false},
	}
}

func (Socks5) Defaults() (string, error) {
	udp := true
	return marshalSemanticV2(SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportRaw}, Socks5Config{UDP: &udp})
}

func decodeSocks5Config(raw string) (Socks5Config, error) {
	var cfg Socks5Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid socks5 config JSON", "check socks5 fields", err)
	}
	return cfg, nil
}

func validateUserPassBindings(protoLabel string, users []UserBinding) error {
	seen := make(map[string]struct{}, len(users))
	for _, u := range users {
		username := strings.TrimSpace(u.Username)
		if username == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("empty username for %s binding", protoLabel), "provide a non-empty username", nil)
		}
		if _, dup := seen[username]; dup {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("duplicate %s username %q", protoLabel, username),
				fmt.Sprintf("%s requires every username on the same node to be unique", protoLabel),
				nil,
			)
		}
		seen[username] = struct{}{}

		var cred UserPassCredential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil || strings.TrimSpace(cred.Password) == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid %s password for user %q", protoLabel, u.Username), "provide a non-empty password", err)
		}
	}
	return nil
}

func (s Socks5) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(s.Capabilities(), ir); err != nil {
		return err
	}
	if len(ir.Options) > 0 {
		if _, err := decodeSocks5Config(string(ir.Options)); err != nil {
			return err
		}
	}
	return validateUserPassBindings("SOCKS5", users)
}

func (Socks5) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(UserPassCredential{Password: pw})
	return username, string(b), err
}

func (s Socks5) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := s.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	udp := true
	if len(ir.Options) > 0 {
		var cfg Socks5Config
		_ = json.Unmarshal(ir.Options, &cfg)
		if cfg.UDP != nil {
			udp = *cfg.UDP
		}
	}

	listenerUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		var cred UserPassCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers = append(listenerUsers, map[string]any{
			"username": u.Username,
			"password": cred.Password,
		})
	}

	out := map[string]any{
		"udp":   udp,
		"users": listenerUsers,
	}
	applyBaseLayers(out, "socks", ir)
	return out, nil
}

func (Socks5) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
