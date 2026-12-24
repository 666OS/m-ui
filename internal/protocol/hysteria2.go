package protocol

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

type Hysteria2Config struct {
	Up                    int      `json:"up,omitempty"`
	Down                  int      `json:"down,omitempty"`
	IgnoreClientBandwidth bool     `json:"ignore_client_bandwidth,omitempty"`
	Obfs                  string   `json:"obfs,omitempty"`
	ObfsPassword          string   `json:"obfs_password,omitempty"`
	Masquerade            string   `json:"masquerade,omitempty"`
	ALPN                  []string `json:"alpn,omitempty"`
}

type Hysteria2Credential struct {
	Password string `json:"password"`
}

type Hysteria2 struct{}

func (Hysteria2) Name() string  { return TypeHysteria2 }
func (Hysteria2) Label() string { return "Hysteria2" }

func (Hysteria2) Capabilities() Capabilities {
	return Capabilities{
		Network:             "UDP",
		SecurityModes:       []string{SecurityTLS},
		DefaultSecurity:     SecurityTLS,
		Transports:          []string{TransportQUIC},
		DefaultTransport:    TransportQUIC,
		SupportsPortRange:   true,
		DefaultPortStrategy: "random",
		RequiresCertForTLS:  true,
	}
}

func (Hysteria2) Schema() []FieldSchema {
	return []FieldSchema{
		{Name: "cert_id", Type: "int", Label: "TLS Certificate", Required: true},
		{Name: "up", Type: "int", Label: "Up (Mbps)", Required: false, Default: 0},
		{Name: "down", Type: "int", Label: "Down (Mbps)", Required: false, Default: 0},
		{Name: "ignore_client_bandwidth", Type: "bool", Label: "Ignore Client Bandwidth", Required: false, Default: false},
		{Name: "obfs", Type: "select", Label: "Obfs", Required: false, Default: "", Options: []string{"", "salamander"}},
		{Name: "obfs_password", Type: "string", Label: "Obfs Password", Required: false},
		{Name: "masquerade", Type: "string", Label: "Masquerade (http(s)://)", Required: false},
		{Name: "alpn", Type: "string_list", Label: "ALPN", Required: false, Default: []string{"h3"}},
	}
}

func (Hysteria2) Defaults() (string, error) {
	alpn := []string{"h3"}
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityTLS, ALPN: alpn},
		TransportSpec{Type: TransportQUIC},
		Hysteria2Config{Up: 0, Down: 0, ALPN: alpn},
	)
}

func decodeHysteria2Config(raw string) (Hysteria2Config, error) {
	var cfg Hysteria2Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, errs.New(errs.CodeValidationError, "invalid hysteria2 config JSON", "check hysteria2 fields", err)
	}
	return cfg, nil
}

func (h Hysteria2) ValidateNode(node Node, users []UserBinding) error {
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
	var cfg Hysteria2Config
	if len(ir.Options) > 0 {
		if err := json.Unmarshal(ir.Options, &cfg); err != nil {
			return errs.New(errs.CodeValidationError, "invalid hysteria2 options JSON", "check hysteria2 fields", err)
		}
	}
	obfs := strings.TrimSpace(cfg.Obfs)
	if obfs != "" && obfs != "salamander" {
		return errs.New(errs.CodeValidationError, fmt.Sprintf("unsupported hysteria2 obfs %q", obfs), "use 'salamander' or leave empty", nil)
	}
	if obfs == "salamander" && strings.TrimSpace(cfg.Masquerade) != "" {
		return errs.New(
			errs.CodeValidationError,
			"Hysteria2 obfs=salamander and masquerade are mutually exclusive",
			"disable obfs to use HTTP/3 masquerade, or clear masquerade",
			nil,
		)
	}
	if obfs == "salamander" && strings.TrimSpace(cfg.ObfsPassword) == "" {
		return errs.New(errs.CodeValidationError, "obfs_password is required when obfs=salamander", "provide a non-empty obfs password", nil)
	}
	if cfg.Up < 0 || cfg.Down < 0 {
		return errs.New(errs.CodeValidationError, "Hysteria2 up and down bandwidth must be >= 0", "use 0 to leave unset or a positive Mbps value", nil)
	}
	if masq := strings.TrimSpace(cfg.Masquerade); masq != "" {
		u, err := url.Parse(masq)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errs.New(
				errs.CodeValidationError,
				"Hysteria2 masquerade must be a valid http:// or https:// URL",
				"file:// masquerade is forbidden for security; provide an http(s):// target URL",
				err,
			)
		}
	}

	seen := make(map[string]string, len(users))
	for _, u := range users {
		var cred Hysteria2Credential
		if err := json.Unmarshal([]byte(u.CredentialJSON), &cred); err != nil || strings.TrimSpace(cred.Password) == "" {
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid Hysteria2 password for user %q", u.Username), "provide a non-empty unique password", err)
		}
		if prevUser, dup := seen[cred.Password]; dup {
			return errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("duplicate Hysteria2 password shared by users %q and %q", prevUser, u.Username),
				"Hysteria2 requires every user password on the same node to be unique",
				nil,
			)
		}
		seen[cred.Password] = u.Username
	}
	return nil
}

func (Hysteria2) GenerateCredential(username string, _ string) (string, string, error) {
	pw, err := RandomHex(16)
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(Hysteria2Credential{Password: pw})
	return username, string(b), err
}

func (h Hysteria2) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := h.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	var cfg Hysteria2Config
	_ = json.Unmarshal(ir.Options, &cfg)

	userMap := make(map[string]string, len(users))
	for _, u := range users {
		var cred Hysteria2Credential
		_ = json.Unmarshal([]byte(u.CredentialJSON), &cred)
		userMap[u.Username] = cred.Password
	}
	if len(ir.Security.ALPN) == 0 {
		ir.Security.ALPN = []string{"h3"}
	}

	out := map[string]any{"users": userMap}
	applyBaseLayers(out, "hysteria2", ir)
	if cfg.IgnoreClientBandwidth {
		out["ignore-client-bandwidth"] = true
	} else {
		if cfg.Up > 0 {
			out["up"] = cfg.Up
		}
		if cfg.Down > 0 {
			out["down"] = cfg.Down
		}
	}
	if cfg.Obfs != "" {
		out["obfs"] = cfg.Obfs
		out["obfs-password"] = cfg.ObfsPassword
	}
	if cfg.Masquerade != "" {
		out["masquerade"] = cfg.Masquerade
	}
	return out, nil
}

func (Hysteria2) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
