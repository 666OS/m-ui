package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	SS2022AES128 = "2022-blake3-aes-128-gcm"
	SS2022AES256 = "2022-blake3-aes-256-gcm"
)

var allowedSS2022Ciphers = []string{SS2022AES128, SS2022AES256}

func AllowedSS2022Ciphers() []string {
	out := make([]string, len(allowedSS2022Ciphers))
	copy(out, allowedSS2022Ciphers)
	return out
}

type SS2022Config struct {
	Cipher    string `json:"cipher"`
	ServerPSK string `json:"server_psk"`
	UDP       bool   `json:"udp"`
}

type SS2022Credential struct {
	UserPSK string `json:"user_psk"`
}

type SS2022 struct{}

func (SS2022) Name() string  { return TypeSS2022 }
func (SS2022) Label() string { return "Shadowsocks" }

func (SS2022) Capabilities() Capabilities {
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

func (SS2022) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "cipher", Type: "select", Label: "Cipher", Required: true, Default: SS2022AES256, Options: AllowedSS2022Ciphers()},
		{Name: "server_psk", Type: "string", Label: "Server PSK (Base64)", Required: true},
		{Name: "udp", Type: "bool", Label: "Enable UDP", Required: false, Default: true},
	}
}

func SS2022KeyBytes(cipher string) (int, error) {
	switch cipher {
	case SS2022AES128:
		return 16, nil
	case SS2022AES256:
		return 32, nil
	default:
		return 0, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported multi-user SS2022 cipher %q", cipher),
			"use "+strings.Join(allowedSS2022Ciphers, " or ")+"; chacha20 is not supported for multi-user",
			nil,
		)
	}
}

func validatePSK(psk string, expectedLen int, label string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(psk))
	if err != nil || len(raw) != expectedLen {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid %s: expected base64-encoded %d-byte key", label, expectedLen),
			fmt.Sprintf("generate a %d-byte random key encoded with standard base64", expectedLen),
			err,
		)
	}
	return nil
}

func (SS2022) Defaults() (string, error) {
	psk, err := RandomBase64Key(32)
	if err != nil {
		return "", err
	}
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityNone},
		TransportSpec{Type: TransportRaw},
		SS2022Config{
			Cipher:    SS2022AES256,
			ServerPSK: psk,
			UDP:       true,
		},
	)
}

func decodeSS2022Config(raw string) (SS2022Config, error) {
	var cfg SS2022Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid ss2022 config JSON", "check cipher and server_psk fields", err)
	}
	return cfg, nil
}

func (s SS2022) ValidateNode(node Node, users []UserBinding) error {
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
	var cfg SS2022Config
	if len(ir.Options) > 0 {
		if err := json.Unmarshal(ir.Options, &cfg); err != nil {
			return errs.New(errs.CodeValidationError, "invalid ss2022 options JSON", "check cipher and server_psk fields", err)
		}
	}
	keyLen, err := SS2022KeyBytes(cfg.Cipher)
	if err != nil {
		return err
	}
	if err := validatePSK(cfg.ServerPSK, keyLen, "server_psk"); err != nil {
		return err
	}
	seenPSK := make(map[string]string, len(users))
	for _, u := range users {
		var cred SS2022Credential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid SS2022 credential for user %q", u.Username), "regenerate user PSK", err)
		}
		if err := validatePSK(cred.UserPSK, keyLen, "user_psk for "+u.Username); err != nil {
			return err
		}
		if prevUser, dup := seenPSK[cred.UserPSK]; dup {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("duplicate SS2022 user_psk shared by users %q and %q", prevUser, u.Username),
				"every user on an SS2022 node must have a unique user_psk",
				nil,
			)
		}
		seenPSK[cred.UserPSK] = u.Username
	}
	return nil
}

func (SS2022) GenerateCredential(username string, nodeConfigJSON string) (string, string, error) {
	ir, err := DecodeNodeSpec(Node{Protocol: TypeSS2022, ConfigJSON: nodeConfigJSON})
	if err != nil {
		return "", "", err
	}
	var cfg SS2022Config
	if err := json.Unmarshal(ir.Options, &cfg); err != nil {
		return "", "", errs.New(errs.CodeValidationError, "invalid ss2022 options JSON", "check cipher and server_psk fields", err)
	}
	keyLen, err := SS2022KeyBytes(cfg.Cipher)
	if err != nil {
		return "", "", err
	}
	psk, err := RandomBase64Key(keyLen)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(SS2022Credential{UserPSK: psk})
	return username, string(b), err
}

func (s SS2022) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := s.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	var cfg SS2022Config
	_ = json.Unmarshal(ir.Options, &cfg)

	userMap := make(map[string]string, len(users))
	for _, u := range users {
		var cred SS2022Credential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		userMap[u.Username] = cred.UserPSK
	}
	out := map[string]any{
		"cipher":   cfg.Cipher,
		"password": cfg.ServerPSK,
		"users":    userMap,
		"udp":      cfg.UDP,
	}
	applyBaseLayers(out, "shadowsocks", ir)
	return out, nil
}

func (SS2022) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
