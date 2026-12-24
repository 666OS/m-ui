package protocol

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	SnellVersionDefault = "5"
	SnellVersion4       = 4
	SnellVersion5       = 5
	SnellVersion6       = 6

	SnellModeDefault   = "default"
	SnellModeUnshaped  = "unshaped"
	SnellModeUnsafeRaw = "unsafe-raw"

	SnellObfsNone = "none"
	SnellObfsHTTP = "http"
	SnellObfsTLS  = "tls"

	SnellV6MinPSKLen = 12
	SnellV6MaxPSKLen = 255
)

var (
	allowedSnellVersions  = []string{"4", "5", "6"}
	allowedSnellModes     = []string{SnellModeDefault, SnellModeUnshaped, SnellModeUnsafeRaw}
	allowedSnellObfsModes = []string{SnellObfsNone, SnellObfsHTTP, SnellObfsTLS}
)

type SnellObfsOpts struct {
	Mode string `json:"mode,omitempty"`
	Host string `json:"host,omitempty"`
}

type SnellOptions struct {
	PSK      string         `json:"psk,omitempty"`
	Version  any            `json:"version,omitempty"`
	UDP      *bool          `json:"udp,omitempty"`
	Mode     string         `json:"mode,omitempty"`
	ObfsMode string         `json:"obfs_mode,omitempty"`
	ObfsHost string         `json:"obfs_host,omitempty"`
	ObfsOpts *SnellObfsOpts `json:"obfs-opts,omitempty"`
}

type resolvedSnellOptions struct {
	psk      string
	version  int
	udp      bool
	mode     string
	obfsMode string
	obfsHost string
}

func snellFields(includeUDP bool) []FieldSchema {
	fields := []FieldSchema{
		{
			Name:        "psk",
			Type:        "string",
			Label:       "PSK",
			Required:    true,
			Default:     "",
			Description: "Pre-shared key (v6 requires 12-255 bytes).",
		},
		{
			Name:        "version",
			Type:        "select",
			Label:       "Version",
			Required:    true,
			Default:     SnellVersionDefault,
			Options:     allowedSnellVersions,
			Description: "Snell protocol version (4, 5, or 6).",
		},
	}
	if includeUDP {
		fields = append(fields, FieldSchema{
			Name:        "udp",
			Type:        "bool",
			Label:       "UDP",
			Required:    false,
			Default:     true,
			Description: "Enable UDP over TCP tunnel.",
		})
	}
	fields = append(fields,
		FieldSchema{
			Name:        "mode",
			Type:        "select",
			Label:       "Mode (v6 only)",
			Required:    false,
			Default:     SnellModeDefault,
			Options:     allowedSnellModes,
			Description: "v6 only framing mode; must match the peer.",
		},
		FieldSchema{
			Name:        "obfs_mode",
			Type:        "select",
			Label:       "Obfs Mode (v4/v5)",
			Required:    false,
			Default:     SnellObfsNone,
			Options:     allowedSnellObfsModes,
			Description: "Simple obfuscation for v4/v5 only (not supported on v6).",
		},
		FieldSchema{
			Name:        "obfs_host",
			Type:        "string",
			Label:       "Obfs Host",
			Required:    false,
			Default:     "",
			Description: "Optional hostname for http/tls obfuscation (e.g. bing.com).",
		},
	)
	return fields
}

type Snell struct{}

func (Snell) Name() string  { return TypeSnell }
func (Snell) Label() string { return "Snell" }

func (Snell) Capabilities() Capabilities {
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

func (Snell) Schema() []FieldSchema {
	return snellFields(true)
}

func (Snell) Defaults() (string, error) {
	psk, err := RandomHex(16)
	if err != nil {
		return "", err
	}
	udp := true
	return marshalSemanticV2(
		SecuritySpec{Mode: SecurityNone},
		TransportSpec{Type: TransportRaw},
		SnellOptions{
			PSK:      psk,
			Version:  SnellVersionDefault,
			UDP:      &udp,
			Mode:     SnellModeDefault,
			ObfsMode: SnellObfsNone,
		},
	)
}

func normalizeSnellVersion(raw any) (int, error) {
	switch v := raw.(type) {
	case nil:
		return SnellVersion5, nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return SnellVersion5, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < SnellVersion4 || n > SnellVersion6 {
			return 0, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("unsupported Snell version %q", v),
				"choose version 4, 5, or 6",
				nil,
			)
		}
		return n, nil
	case float64:
		n := int(v)
		if float64(n) != v || n < SnellVersion4 || n > SnellVersion6 {
			return 0, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("unsupported Snell version %v", v),
				"choose version 4, 5, or 6",
				nil,
			)
		}
		return n, nil
	case int:
		if v < SnellVersion4 || v > SnellVersion6 {
			return 0, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("unsupported Snell version %d", v),
				"choose version 4, 5, or 6",
				nil,
			)
		}
		return v, nil
	default:
		return 0, errs.New(
			errs.CodeValidationError,
			"invalid Snell version field",
			"choose version 4, 5, or 6",
			nil,
		)
	}
}

func normalizeSnellMode(version int, raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		if version == SnellVersion6 {
			return SnellModeDefault, nil
		}
		return "", nil
	}
	if !slices.Contains(allowedSnellModes, mode) {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported Snell mode %q", raw),
			"use one of: default, unshaped, unsafe-raw",
			nil,
		)
	}
	if version != SnellVersion6 {
		if mode == SnellModeDefault {
			return "", nil
		}
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Snell mode %q is only supported on version 6", mode),
			"switch version to 6 or set mode to default",
			nil,
		)
	}
	return mode, nil
}

func normalizeSnellObfs(version int, rawMode, rawHost string) (string, string, error) {
	mode := strings.ToLower(strings.TrimSpace(rawMode))
	host := strings.TrimSpace(rawHost)
	if mode == "" || mode == SnellObfsNone {
		return "", "", nil
	}
	if !slices.Contains(allowedSnellObfsModes, mode) {
		return "", "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported Snell obfs mode %q", rawMode),
			"use one of: none, http, tls",
			nil,
		)
	}
	if version == SnellVersion6 {
		return "", "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Snell obfs mode %q is not supported on version 6", mode),
			"disable obfs or switch version to 4 or 5",
			nil,
		)
	}
	if hasControlChar(host) {
		return "", "", errs.New(
			errs.CodeValidationError,
			"Snell obfs host cannot contain control characters or line breaks",
			"enter a valid hostname such as bing.com",
			nil,
		)
	}
	return mode, host, nil
}

func validateSnellPSK(psk string, version int) (string, error) {
	trimmed := strings.TrimSpace(psk)
	if trimmed == "" {
		return "", errs.New(
			errs.CodeValidationError,
			"Snell PSK is required",
			"enter a pre-shared key (12-255 bytes for version 6)",
			nil,
		)
	}
	if hasControlChar(trimmed) {
		return "", errs.New(
			errs.CodeValidationError,
			"Snell PSK cannot contain control characters or line breaks",
			"use a single-line pre-shared key",
			nil,
		)
	}
	if version == SnellVersion6 && (len(trimmed) < SnellV6MinPSKLen || len(trimmed) > SnellV6MaxPSKLen) {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Snell v6 PSK length must be between %d and %d bytes", SnellV6MinPSKLen, SnellV6MaxPSKLen),
			"adjust the PSK length to 12-255 bytes or use version 4/5",
			nil,
		)
	}
	return trimmed, nil
}

func resolveSnellOptions(opts SnellOptions) (resolvedSnellOptions, error) {
	ver, err := normalizeSnellVersion(opts.Version)
	if err != nil {
		return resolvedSnellOptions{}, err
	}
	psk, err := validateSnellPSK(opts.PSK, ver)
	if err != nil {
		return resolvedSnellOptions{}, err
	}
	udp := true
	if opts.UDP != nil {
		udp = *opts.UDP
	}
	mode, err := normalizeSnellMode(ver, opts.Mode)
	if err != nil {
		return resolvedSnellOptions{}, err
	}
	rawObfsMode := opts.ObfsMode
	rawObfsHost := opts.ObfsHost
	if rawObfsMode == "" && opts.ObfsOpts != nil {
		rawObfsMode = opts.ObfsOpts.Mode
		rawObfsHost = opts.ObfsOpts.Host
	}
	obfsMode, obfsHost, err := normalizeSnellObfs(ver, rawObfsMode, rawObfsHost)
	if err != nil {
		return resolvedSnellOptions{}, err
	}
	return resolvedSnellOptions{
		psk:      psk,
		version:  ver,
		udp:      udp,
		mode:     mode,
		obfsMode: obfsMode,
		obfsHost: obfsHost,
	}, nil
}

func decodeSnellOptions(raw string) (resolvedSnellOptions, error) {
	if strings.TrimSpace(raw) == "" {
		return resolveSnellOptions(SnellOptions{})
	}
	var opts SnellOptions
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return resolvedSnellOptions{}, errs.New(
			errs.CodeValidationError,
			"invalid snell options JSON",
			"check psk, version, udp, mode, and obfs fields",
			err,
		)
	}
	return resolveSnellOptions(opts)
}

func effectiveSnellOptions(ir ResolvedInboundIR) (resolvedSnellOptions, error) {
	if len(ir.Options) == 0 {
		return decodeSnellOptions("")
	}
	return decodeSnellOptions(string(ir.Options))
}

func (s Snell) ValidateNode(node Node, _ []UserBinding) error {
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
	_, err = effectiveSnellOptions(ir)
	return err
}

func (Snell) GenerateCredential(username string, _ string) (string, string, error) {
	return username, "{}", nil
}

func (s Snell) BuildListener(node Node, users []UserBinding) (map[string]any, error) {
	if err := s.ValidateNode(node, users); err != nil {
		return nil, err
	}
	ir, _ := DecodeNodeSpec(node)
	opts, _ := effectiveSnellOptions(ir)

	out := map[string]any{
		"psk":     opts.psk,
		"version": opts.version,
		"udp":     opts.udp,
	}
	if opts.version == SnellVersion6 && opts.mode != "" {
		out["mode"] = opts.mode
	}
	if opts.obfsMode != "" {
		obfs := map[string]any{"mode": opts.obfsMode}
		if opts.obfsHost != "" {
			obfs["host"] = opts.obfsHost
		}
		out["obfs-opts"] = obfs
	}
	applyBaseLayers(out, "snell", ir)
	return out, nil
}

func (Snell) ShareLink(node Node, user UserBinding, publicHost string) (string, error) {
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
