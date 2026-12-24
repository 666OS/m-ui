package protocol

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/666OS/m-ui/internal/errs"
)

type VLESSConfig struct {
	Dest        string   `json:"dest"`
	PrivateKey  string   `json:"private_key"`
	PublicKey   string   `json:"public_key"`
	ShortIDs    []string `json:"short_ids"`
	ServerNames []string `json:"server_names"`
	Flow        string   `json:"flow,omitempty"`
	Certificate string   `json:"certificate,omitempty"`
	KeyPath     string   `json:"private_key_path,omitempty"`
}

type VLESSOptions struct {
	Flow string `json:"flow,omitempty"`
}

type VLESSCredential struct {
	UUID string `json:"uuid"`
	Flow string `json:"flow,omitempty"`
}

type VLESSReality struct{}

func (VLESSReality) Name() string  { return TypeVLESS }
func (VLESSReality) Label() string { return "VLESS" }

func (VLESSReality) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP",
		SecurityModes:       []string{SecurityReality, SecurityTLS, SecurityNone},
		DefaultSecurity:     SecurityReality,
		Transports:          []string{TransportRaw, TransportWS, TransportGRPC},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (VLESSReality) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "dest", Type: "string", Label: "Reality Dest", Required: true, Default: "www.microsoft.com:443", Description: "TLS target host:port"},
		{Name: "server_names", Type: "string_list", Label: "Server Names (SNI)", Required: true, Default: []string{"www.microsoft.com"}},
		{Name: "private_key", Type: "string", Label: "X25519 Private Key", Required: true},
		{Name: "public_key", Type: "string", Label: "X25519 Public Key", Required: true},
		{Name: "short_ids", Type: "string_list", Label: "Short IDs", Required: true},
		{Name: "flow", Type: "select", Label: "Flow", Required: false, Default: "xtls-rprx-vision", Options: []string{"xtls-rprx-vision", ""}},
	}
}

func GenerateRealityKeypair() (priv string, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(k.Bytes()),
		base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()),
		nil
}

func (VLESSReality) Defaults() (string, error) {
	priv, pub, err := GenerateRealityKeypair()
	if err != nil {
		return "", err
	}
	sid, err := RandomHex(8)
	if err != nil {
		return "", err
	}
	return marshalSemanticV2(
		SecuritySpec{
			Mode: SecurityReality,
			Reality: &RealitySpec{
				Dest:        "www.microsoft.com:443",
				PrivateKey:  priv,
				PublicKey:   pub,
				ShortIDs:    []string{sid},
				ServerNames: []string{"www.microsoft.com"},
			},
		},
		TransportSpec{Type: TransportRaw},
		VLESSOptions{Flow: "xtls-rprx-vision"},
	)
}

func decodeVLESSConfig(raw string) (VLESSConfig, error) {
	var cfg VLESSConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid vless config JSON", "check reality configuration fields", err)
	}
	return cfg, nil
}

func (v VLESSReality) ValidateNode(node Node, users []UserBinding) error {
	if err := validateBaseNode(node); err != nil {
		return err
	}
	ir, err := DecodeNodeSpec(node)
	if err != nil {
		return err
	}
	if err := ValidateCapabilities(v.Capabilities(), ir); err != nil {
		return err
	}
	var opts VLESSOptions
	if len(ir.Options) > 0 {
		if err := json.Unmarshal(ir.Options, &opts); err != nil {
			return errs.New(errs.CodeValidationError, "invalid vless options JSON", "check flow field", err)
		}
	}
	if opts.Flow != "" && opts.Flow != "xtls-rprx-vision" {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported VLESS flow %q", opts.Flow),
			"use '' or 'xtls-rprx-vision'",
			nil,
		)
	}
	if opts.Flow == "xtls-rprx-vision" && (ir.Transport.Type != TransportRaw || ir.Security.Mode == SecurityNone) {
		return errs.New(
			errs.CodeValidationError,
			"flow xtls-rprx-vision requires raw TCP transport and TLS or Reality security",
			"clear flow when using ws, grpc, or security=none",
			nil,
		)
	}
	for _, u := range users {
		var cred VLESSCredential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil || !IsValidUUID(cred.UUID) {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid VLESS UUID for user %q", u.Username), "regenerate user credential with a valid UUIDv4", err)
		}
	}
	return nil
}

func effectiveVLESSFlow(ir ResolvedInboundIR) string {
	if ir.Transport.Type != TransportRaw || ir.Security.Mode == SecurityNone {
		return ""
	}
	var opts VLESSOptions
	if len(ir.Options) > 0 {
		_ = json.Unmarshal(ir.Options, &opts)
	}
	return opts.Flow
}

func (VLESSReality) GenerateCredential(username string, nodeConfigJSON string) (string, string, error) {
	ir, err := DecodeNodeSpec(Node{Protocol: TypeVLESS, ConfigJSON: nodeConfigJSON})
	flow := ""
	if err == nil {
		flow = effectiveVLESSFlow(ir)
	}
	u, err := NewUUID()
	if err != nil {
		return "", "", err
	}
	cred := VLESSCredential{
		UUID: u,
		Flow: flow,
	}
	b, err := json.Marshal(cred)
	return username, string(b), err
}

func (v VLESSReality) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := v.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	flow := effectiveVLESSFlow(ir)

	listenerUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		var cred VLESSCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		entry := map[string]any{
			"username": u.Username,
			"uuid":     cred.UUID,
		}
		if flow != "" {
			entry["flow"] = flow
		}
		listenerUsers = append(listenerUsers, entry)
	}

	out := map[string]any{"users": listenerUsers}
	applyBaseLayers(out, "vless", ir)
	return out, nil
}

func (VLESSReality) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
