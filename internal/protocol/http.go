package protocol

import (
	"encoding/json"

	"github.com/666OS/m-ui/internal/errs"
)

type HTTPConfig struct{}

type HTTP struct{}

func (HTTP) Name() string  { return TypeHTTP }
func (HTTP) Label() string { return "HTTP" }

func (HTTP) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP",
		SecurityModes:       []string{SecurityNone, SecurityTLS},
		DefaultSecurity:     SecurityNone,
		Transports:          []string{TransportRaw},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (HTTP) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "cert_id", Type: "int", Label: "TLS Certificate", Required: false},
	}
}

func (HTTP) Defaults() (string, error) {
	return marshalSemanticV2(SecuritySpec{Mode: SecurityNone}, TransportSpec{Type: TransportRaw}, HTTPConfig{})
}

func decodeHTTPConfig(raw string) (HTTPConfig, error) {
	var cfg HTTPConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid http config JSON", "check http fields", err)
	}
	return cfg, nil
}

func (h HTTP) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(h.Capabilities(), ir); err != nil {
		return err
	}
	if len(ir.Options) > 0 {
		if _, err := decodeHTTPConfig(string(ir.Options)); err != nil {
			return err
		}
	}
	return validateUserPassBindings("HTTP", users)
}

func (HTTP) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(UserPassCredential{Password: pw})
	return username, string(b), err
}

func (h HTTP) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := h.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)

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
		"users": listenerUsers,
	}
	applyBaseLayers(out, "http", ir)
	return out, nil
}

func (HTTP) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
