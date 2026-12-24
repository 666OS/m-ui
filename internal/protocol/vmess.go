package protocol

import (
	"encoding/json"
	"fmt"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	VMessCipherAuto             = "auto"
	VMessCipherAES128GCM        = "aes-128-gcm"
	VMessCipherChacha20Poly1305 = "chacha20-poly1305"
	VMessCipherNone             = "none"
	VMessCipherZero             = "zero"
)

var allowedVMessCiphers = []string{
	VMessCipherAuto,
	VMessCipherAES128GCM,
	VMessCipherChacha20Poly1305,
	VMessCipherNone,
	VMessCipherZero,
}

type VMessOptions struct {
	AlterID int `json:"alter_id,omitempty"`
}

type VMessCredential struct {
	UUID    string `json:"uuid"`
	AlterID int    `json:"alter_id,omitempty"`
}

type VMess struct{}

func (VMess) Name() string  { return TypeVMess }
func (VMess) Label() string { return "VMess" }

func (VMess) Capabilities() Capabilities {
	return Capabilities{
		Network:             "TCP",
		SecurityModes:       []string{SecurityNone, SecurityTLS, SecurityReality},
		DefaultSecurity:     SecurityNone,
		Transports:          []string{TransportRaw, TransportWS, TransportGRPC},
		DefaultTransport:    TransportRaw,
		SupportsPortRange:   false,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (VMess) Schema() []FieldSchema {
	return []FieldSchema{
		{
			Name:        "alter_id",
			Type:        "int",
			Label:       "Alter ID",
			Required:    false,
			Default:     0,
			Description: "0 enables AEAD (recommended); values > 0 enable legacy VMess",
		},
	}
}

func (VMess) Defaults() (string, error) {
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityNone},
		TransportSpec{Type: TransportRaw},
		VMessOptions{AlterID: 0},
	)
}

func decodeVMessOptions(raw string) (VMessOptions, error) {
	var opts VMessOptions
	if raw == "" {
		return opts, nil
	}
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return opts, errs.New(errs.CodeValidationError, "invalid vmess options JSON", "check alter_id field", err)
	}
	return opts, nil
}

func effectiveVMessAlterID(ir ResolvedInboundIR) (int, error) {
	if len(ir.Options) == 0 {
		return 0, nil
	}
	opts, err := decodeVMessOptions(string(ir.Options))
	if err != nil {
		return 0, err
	}
	if opts.AlterID < 0 {
		return 0, errs.New(errs.CodeValidationError, "alter_id must be 0 or greater", "use 0 for AEAD or a positive integer for legacy VMess", nil)
	}
	return opts.AlterID, nil
}

func (v VMess) ValidateNode(node Node, users []UserBinding) error {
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
	if _, err := effectiveVMessAlterID(ir); err != nil {
		return err
	}
	for _, u := range users {
		var cred VMessCredential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil || !IsValidUUID(cred.UUID) {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid VMess UUID for user %q", u.Username), "regenerate user credential with a valid UUIDv4", err)
		}
	}
	return nil
}

func (VMess) GenerateCredential(username string, nodeConfigJSON string) (string, string, error) {
	alterID := 0
	if ir, err := DecodeNodeSpec(Node{Protocol: TypeVMess, ConfigJSON: nodeConfigJSON}); err == nil {
		if aid, err := effectiveVMessAlterID(ir); err == nil {
			alterID = aid
		}
	}
	u, err := NewUUID()
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(VMessCredential{UUID: u, AlterID: alterID})
	return username, string(b), err
}

func (v VMess) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := v.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	alterID, _ := effectiveVMessAlterID(ir)

	listenerUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		var cred VMessCredential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		listenerUsers = append(listenerUsers, map[string]any{
			"username": u.Username,
			"uuid":     cred.UUID,
			"alterId":  alterID,
		})
	}

	out := map[string]any{"users": listenerUsers}
	applyBaseLayers(out, "vmess", ir)
	return out, nil
}

func (VMess) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
