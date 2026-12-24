package protocol

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

type TrojanConfig struct {
	ALPN []string `json:"alpn,omitempty"`
}

type TrojanCredential struct {
	Password string `json:"password"`
}

type Trojan struct{}

func (Trojan) Name() string  { return TypeTrojan }
func (Trojan) Label() string { return "Trojan" }

func (Trojan) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP",
		SecurityModes:       []string{SecurityTLS, SecurityReality, SecurityNone},
		DefaultSecurity:     SecurityTLS,
		Transports:          []string{TransportRaw, TransportWS, TransportGRPC},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (Trojan) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "cert_id", Type: "int", Label: "TLS Certificate", Required: true},
		{Name: "alpn", Type: "string_list", Label: "ALPN", Required: false},
	}
}

func (Trojan) Defaults() (string, error) {
	return marshalSemanticV2(SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, TrojanConfig{})
}

func decodeTrojanConfig(raw string) (TrojanConfig, error) {
	var cfg TrojanConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid trojan config JSON", "check trojan fields", err)
	}
	return cfg, nil
}

func (t Trojan) ValidateNode(node Node, users []UserBinding) error {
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
	if len(ir.Options) > 0 {
		if _, err := decodeTrojanConfig(string(ir.Options)); err != nil {
			return err
		}
	}
	seen := make(map[string]string, len(users))
	for _, u := range users {
		var cred TrojanCredential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil || strings.TrimSpace(cred.Password) == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid Trojan password for user %q", u.Username), "provide a non-empty unique password", err)
		}
		if prevUser, dup := seen[cred.Password]; dup {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("duplicate Trojan password shared by users %q and %q", prevUser, u.Username),
				"Trojan requires every user password on the same node to be unique",
				nil,
			)
		}
		seen[cred.Password] = u.Username
	}
	return nil
}

func (Trojan) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(TrojanCredential{Password: pw})
	return username, string(b), err
}

func (t Trojan) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := t.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)

	listenerUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		var cred TrojanCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers = append(listenerUsers, map[string]any{
			"username": u.Username,
			"password": cred.Password,
		})
	}

	out := map[string]any{
		"users": listenerUsers,
	}
	applyBaseLayers(out, "trojan", ir)
	return out, nil
}

func (Trojan) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
