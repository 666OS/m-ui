package protocol

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

type AnyTLSConfig struct {
	PaddingScheme string   `json:"padding_scheme,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
}

type AnyTLSCredential struct {
	Password string `json:"password"`
}

type AnyTLS struct{}

func (AnyTLS) Name() string  { return TypeAnyTLS }
func (AnyTLS) Label() string { return "AnyTLS" }

func (AnyTLS) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP",
		SecurityModes:       []string{SecurityTLS},
		DefaultSecurity:     SecurityTLS,
		Transports:          []string{TransportRaw},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (AnyTLS) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "cert_id", Type: "int", Label: "TLS Certificate", Required: true},
		{Name: "padding_scheme", Type: "string", Label: "Padding Scheme", Required: false, Description: "Optional AnyTLS cmdUpdatePaddingScheme string"},
		{Name: "alpn", Type: "string_list", Label: "ALPN", Required: false},
	}
}

func (AnyTLS) Defaults() (string, error) {
	return marshalSemanticV2(SecuritySpec{Mode: SecurityTLS}, TransportSpec{Type: TransportRaw}, AnyTLSConfig{})
}

func decodeAnyTLSConfig(raw string) (AnyTLSConfig, error) {
	var cfg AnyTLSConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid anytls config JSON", "check anytls fields", err)
	}
	return cfg, nil
}

func (a AnyTLS) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(a.Capabilities(), ir); err != nil {
		return err
	}
	if len(ir.Options) > 0 {
		if _, err := decodeAnyTLSConfig(string(ir.Options)); err != nil {
			return err
		}
	}
	seen := make(map[string]string, len(users))
	for _, u := range users {
		var cred AnyTLSCredential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil || strings.TrimSpace(cred.Password) == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid AnyTLS password for user %q", u.Username), "provide a non-empty unique password", err)
		}
		if prevUser, dup := seen[cred.Password]; dup {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("duplicate AnyTLS password shared by users %q and %q", prevUser, u.Username),
				"AnyTLS requires every user password on the same node to be unique",
				nil,
			)
		}
		seen[cred.Password] = u.Username
	}
	return nil
}

func (AnyTLS) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(AnyTLSCredential{Password: pw})
	return username, string(b), err
}

func (a AnyTLS) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := a.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	var cfg AnyTLSConfig
	if len(ir.Options) > 0 {
		_ = json.Unmarshal(ir.Options, &cfg)
	}

	listenerUsers := make(map[string]string, len(users))
	for _, u := range users {
		var cred AnyTLSCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers[u.Username] = cred.Password
	}

	out := map[string]any{
		"users": listenerUsers,
	}
	if ps := strings.TrimSpace(cfg.PaddingScheme); ps != "" {
		out["padding-scheme"] = ps
	}
	applyBaseLayers(out, "anytls", ir)
	return out, nil
}

func (AnyTLS) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
