package protocol

import (
	"slices"
	"strings"
)

const (
	OutboundDirect      = "direct"
	OutboundReject      = "reject"
	OutboundSocks5      = TypeSocks5
	OutboundHTTP        = TypeHTTP
	OutboundVLESS       = TypeVLESS
	OutboundVMess       = TypeVMess
	OutboundMieru       = TypeMieru
	OutboundTrustTunnel = TypeTrustTunnel
	OutboundSnell       = TypeSnell
	OutboundShadowQUIC  = TypeShadowQUIC
	OutboundTrojan      = TypeTrojan
	OutboundShadowsocks = TypeSS2022
	OutboundHysteria2   = TypeHysteria2
	OutboundTUIC        = TypeTUIC
	OutboundAnyTLS      = TypeAnyTLS

	VLESSVisionFlow = "xtls-rprx-vision"

	SSCipherAES128GCM        = "aes-128-gcm"
	SSCipherAES256GCM        = "aes-256-gcm"
	SSCipherChacha20Poly1305 = "chacha20-ietf-poly1305"
	SS2022Chacha20           = "2022-blake3-chacha20-poly1305"
)

type OutboundTypeSchema struct {
	Type                      string        `json:"type"`
	Label                     string        `json:"label"`
	HasServer                 bool          `json:"has_server"`
	DefaultPort               int           `json:"default_port"`
	SecurityModes             []string      `json:"security_modes"`
	DefaultSecurity           string        `json:"default_security"`
	Transports                []string      `json:"transports"`
	DefaultTransport          string        `json:"default_transport"`
	SupportsAuth              bool          `json:"supports_auth"`
	RequiresAuth              bool          `json:"requires_auth,omitempty"`
	SupportsUUID              bool          `json:"supports_uuid"`
	SupportsAlterID           bool          `json:"supports_alter_id"`
	DefaultAlterID            int           `json:"default_alter_id,omitempty"`
	SupportsPassword          bool          `json:"supports_password"`
	SupportsUDP               bool          `json:"supports_udp"`
	DefaultUDP                bool          `json:"default_udp"`
	SupportsFlow              bool          `json:"supports_flow"`
	Flows                     []string      `json:"flows,omitempty"`
	SupportsCipher            bool          `json:"supports_cipher"`
	Ciphers                   []string      `json:"ciphers,omitempty"`
	SupportsClientFingerprint bool          `json:"supports_client_fingerprint"`
	SupportsALPN              bool          `json:"supports_alpn"`
	Fields                    []FieldSchema `json:"fields,omitempty"`
}

type OutboundSchema struct {
	Types        []OutboundTypeSchema `json:"types"`
	Fingerprints []string             `json:"fingerprints"`
	SSCiphers    []string             `json:"ss_ciphers"`
}

var (
	outboundSchemas = []OutboundTypeSchema{
		{
			Type:             OutboundDirect,
			Label:            "Direct",
			HasServer:        false,
			DefaultPort:      0,
			SecurityModes:    []string{},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsUDP:      true,
			DefaultUDP:       true,
		},
		{
			Type:             OutboundReject,
			Label:            "Reject",
			HasServer:        false,
			DefaultPort:      0,
			SecurityModes:    []string{},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsUDP:      false,
			DefaultUDP:       false,
		},
		{
			Type:             OutboundSocks5,
			Label:            "SOCKS5",
			HasServer:        true,
			DefaultPort:      1080,
			SecurityModes:    []string{SecurityNone, SecurityTLS},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsAuth:     true,
			SupportsUDP:      true,
			DefaultUDP:       true,
		},
		{
			Type:             OutboundHTTP,
			Label:            "HTTP",
			HasServer:        true,
			DefaultPort:      8080,
			SecurityModes:    []string{SecurityNone, SecurityTLS},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsAuth:     true,
			SupportsUDP:      true,
			DefaultUDP:       false,
		},
		{
			Type:                      OutboundVLESS,
			Label:                     "VLESS",
			HasServer:                 true,
			DefaultPort:               443,
			SecurityModes:             []string{SecurityReality, SecurityTLS, SecurityNone},
			DefaultSecurity:           SecurityReality,
			Transports:                []string{TransportRaw, TransportWS, TransportGRPC},
			DefaultTransport:          TransportRaw,
			SupportsUUID:              true,
			SupportsUDP:               true,
			DefaultUDP:                true,
			SupportsFlow:              true,
			Flows:                     []string{VLESSVisionFlow},
			SupportsClientFingerprint: true,
			SupportsALPN:              true,
		},
		{
			Type:                      OutboundVMess,
			Label:                     "VMess",
			HasServer:                 true,
			DefaultPort:               443,
			SecurityModes:             []string{SecurityNone, SecurityTLS, SecurityReality},
			DefaultSecurity:           SecurityNone,
			Transports:                []string{TransportRaw, TransportWS, TransportGRPC},
			DefaultTransport:          TransportRaw,
			SupportsUUID:              true,
			SupportsAlterID:           true,
			DefaultAlterID:            0,
			SupportsCipher:            true,
			Ciphers:                   allowedVMessCiphers,
			SupportsUDP:               true,
			DefaultUDP:                true,
			SupportsClientFingerprint: true,
			SupportsALPN:              true,
		},
		{
			Type:             OutboundMieru,
			Label:            "Mieru",
			HasServer:        true,
			DefaultPort:      2999,
			SecurityModes:    []string{},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsAuth:     true,
			RequiresAuth:     true,
			SupportsUDP:      false,
			DefaultUDP:       false,
			Fields: []FieldSchema{
				{
					Name:        "transport",
					Type:        "select",
					Label:       "Transport",
					Required:    true,
					Default:     MieruTransportTCP,
					Options:     allowedMieruTransports,
					Description: "Underlying transport protocol (TCP or UDP).",
				},
				{
					Name:        "traffic_pattern",
					Type:        "string",
					Label:       "Traffic Pattern",
					Required:    false,
					Default:     "",
					Description: "Optional base64 string to fine-tune network behavior.",
				},
				{
					Name:        "multiplexing",
					Type:        "select",
					Label:       "Multiplexing",
					Required:    false,
					Default:     MieruMultiplexingLow,
					Options:     allowedMieruMultiplexing,
					Description: "Connection multiplexing level.",
				},
				{
					Name:        "handshake_mode",
					Type:        "select",
					Label:       "Handshake Mode",
					Required:    false,
					Default:     MieruHandshakeStandard,
					Options:     allowedMieruHandshakeModes,
					Description: "Handshake strategy (standard or zero-wait).",
				},
			},
		},
		{
			Type:                      OutboundTrustTunnel,
			Label:                     "TrustTunnel",
			HasServer:                 true,
			DefaultPort:               443,
			SecurityModes:             []string{SecurityTLS},
			DefaultSecurity:           SecurityTLS,
			Transports:                []string{},
			DefaultTransport:          TransportRaw,
			SupportsAuth:              true,
			RequiresAuth:              true,
			SupportsUDP:               true,
			DefaultUDP:                true,
			SupportsClientFingerprint: true,
			SupportsALPN:              true,
			Fields: []FieldSchema{
				{
					Name:        "quic",
					Type:        "bool",
					Label:       "QUIC",
					Required:    false,
					Default:     false,
					Description: "Enable HTTP/3 (QUIC) transport.",
				},
				{
					Name:        "congestion_controller",
					Type:        "select",
					Label:       "Congestion Controller",
					Required:    false,
					Default:     TrustTunnelCCBBR,
					Options:     allowedTrustTunnelCCs,
					Description: "QUIC congestion control algorithm.",
				},
				{
					Name:        "health_check",
					Type:        "bool",
					Label:       "Health Check",
					Required:    false,
					Default:     false,
					Description: "Enable periodic connection health checks.",
				},
				{
					Name:        "bbr_profile",
					Type:        "select",
					Label:       "BBR Profile",
					Required:    false,
					Default:     "",
					Options:     append([]string{""}, allowedTrustTunnelBBRProfiles...),
					Description: "Optional BBR congestion profile.",
				},
				{
					Name:        "max_connections",
					Type:        "int",
					Label:       "Max Connections",
					Required:    false,
					Default:     0,
					Description: "Optional maximum pooled connections (cannot combine with max_streams).",
				},
				{
					Name:        "min_streams",
					Type:        "int",
					Label:       "Min Streams",
					Required:    false,
					Default:     0,
					Description: "Optional minimum streams per connection (cannot combine with max_streams).",
				},
				{
					Name:        "max_streams",
					Type:        "int",
					Label:       "Max Streams",
					Required:    false,
					Default:     0,
					Description: "Optional maximum streams (cannot combine with max_connections or min_streams).",
				},
			},
		},
		{
			Type:             OutboundSnell,
			Label:            "Snell",
			HasServer:        true,
			DefaultPort:      44046,
			SecurityModes:    []string{},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsUDP:      true,
			DefaultUDP:       true,
			Fields:           snellFields(false),
		},
		{
			Type:             OutboundShadowQUIC,
			Label:            "ShadowQUIC",
			HasServer:        true,
			DefaultPort:      443,
			SecurityModes:    []string{},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportQUIC,
			SupportsAuth:     true,
			RequiresAuth:     true,
			SupportsUDP:      true,
			DefaultUDP:       true,
			Fields:           shadowQUICOutboundFields(),
		},
		{
			Type:                      OutboundTrojan,
			Label:                     "Trojan",
			HasServer:                 true,
			DefaultPort:               443,
			SecurityModes:             []string{SecurityTLS, SecurityReality},
			DefaultSecurity:           SecurityTLS,
			Transports:                []string{TransportRaw, TransportWS, TransportGRPC},
			DefaultTransport:          TransportRaw,
			SupportsPassword:          true,
			SupportsUDP:               true,
			DefaultUDP:                true,
			SupportsClientFingerprint: true,
			SupportsALPN:              true,
		},
		{
			Type:             OutboundShadowsocks,
			Label:            "Shadowsocks",
			HasServer:        true,
			DefaultPort:      8388,
			SecurityModes:    []string{},
			DefaultSecurity:  SecurityNone,
			Transports:       []string{},
			DefaultTransport: TransportRaw,
			SupportsPassword: true,
			SupportsUDP:      true,
			DefaultUDP:       true,
			SupportsCipher:   true,
			Ciphers:          allowedOutboundSSCiphers,
		},
		{
			Type:             OutboundHysteria2,
			Label:            "Hysteria2",
			HasServer:        true,
			DefaultPort:      443,
			SecurityModes:    []string{SecurityTLS},
			DefaultSecurity:  SecurityTLS,
			Transports:       []string{},
			DefaultTransport: TransportQUIC,
			SupportsPassword: true,
			SupportsUDP:      true,
			DefaultUDP:       true,
			SupportsALPN:     true,
			Fields: []FieldSchema{
				{
					Name:        "obfs",
					Type:        "select",
					Label:       "Obfs",
					Required:    false,
					Default:     "",
					Options:     []string{"", "salamander"},
					Description: "Optional obfuscation mode (salamander).",
				},
				{
					Name:        "obfs_password",
					Type:        "string",
					Label:       "Obfs Password",
					Required:    false,
					Default:     "",
					Description: "Required when obfs is set to salamander.",
				},
			},
		},
		{
			Type:             OutboundTUIC,
			Label:            "TUIC v5",
			HasServer:        true,
			DefaultPort:      443,
			SecurityModes:    []string{SecurityTLS},
			DefaultSecurity:  SecurityTLS,
			Transports:       []string{},
			DefaultTransport: TransportQUIC,
			SupportsUUID:     true,
			SupportsPassword: true,
			SupportsUDP:      true,
			DefaultUDP:       true,
			SupportsALPN:     true,
			Fields: []FieldSchema{
				{
					Name:        "congestion_controller",
					Type:        "select",
					Label:       "Congestion Controller",
					Required:    false,
					Default:     "",
					Options:     []string{"", "cubic", "new_reno", "bbr"},
					Description: "Optional QUIC congestion control algorithm.",
				},
			},
		},
		{
			Type:                      OutboundAnyTLS,
			Label:                     "AnyTLS",
			HasServer:                 true,
			DefaultPort:               443,
			SecurityModes:             []string{SecurityTLS},
			DefaultSecurity:           SecurityTLS,
			Transports:                []string{},
			DefaultTransport:          TransportRaw,
			SupportsPassword:          true,
			SupportsUDP:               true,
			DefaultUDP:                true,
			SupportsClientFingerprint: true,
			SupportsALPN:              true,
		},
	}

	outboundSchemaByType   map[string]OutboundTypeSchema
	supportedOutboundTypes []string

	reservedProxyNames = map[string]struct{}{
		"DIRECT":      {},
		"REJECT":      {},
		"REJECT-DROP": {},
		"COMPATIBLE":  {},
		"PASS":        {},
		"GLOBAL":      {},
	}

	orderedClientFingerprints = []string{
		"chrome",
		"firefox",
		"safari",
		"iOS",
		"android",
		"edge",
		"360",
		"qq",
		"random",
	}

	allowedClientFingerprints map[string]string

	allowedOutboundSSCiphers = []string{
		SS2022AES256,
		SS2022AES128,
		SS2022Chacha20,
		SSCipherAES256GCM,
		SSCipherAES128GCM,
		SSCipherChacha20Poly1305,
	}
)

func init() {
	outboundSchemaByType = make(map[string]OutboundTypeSchema, len(outboundSchemas))
	supportedOutboundTypes = make([]string, 0, len(outboundSchemas))
	for _, s := range outboundSchemas {
		outboundSchemaByType[s.Type] = s
		supportedOutboundTypes = append(supportedOutboundTypes, s.Type)
	}
	allowedClientFingerprints = make(map[string]string, len(orderedClientFingerprints))
	for _, fp := range orderedClientFingerprints {
		allowedClientFingerprints[strings.ToLower(fp)] = fp
	}
}

func cloneOutboundTypeSchema(s OutboundTypeSchema) OutboundTypeSchema {
	cp := s
	if s.SecurityModes != nil {
		cp.SecurityModes = slices.Clone(s.SecurityModes)
	} else {
		cp.SecurityModes = []string{}
	}
	if s.Transports != nil {
		cp.Transports = slices.Clone(s.Transports)
	} else {
		cp.Transports = []string{}
	}
	if len(s.Flows) > 0 {
		cp.Flows = slices.Clone(s.Flows)
	}
	if len(s.Ciphers) > 0 {
		cp.Ciphers = slices.Clone(s.Ciphers)
	}
	if len(s.Fields) > 0 {
		cp.Fields = make([]FieldSchema, len(s.Fields))
		for i, f := range s.Fields {
			fc := f
			if len(f.Options) > 0 {
				fc.Options = slices.Clone(f.Options)
			}
			cp.Fields[i] = fc
		}
	}
	return cp
}

func GetOutboundSchema(typ string) (OutboundTypeSchema, bool) {
	s, ok := outboundSchemaByType[strings.ToLower(strings.TrimSpace(typ))]
	if !ok {
		return OutboundTypeSchema{}, false
	}
	return cloneOutboundTypeSchema(s), true
}

func OutboundSchemas() OutboundSchema {
	types := make([]OutboundTypeSchema, 0, len(outboundSchemas))
	for _, s := range outboundSchemas {
		types = append(types, cloneOutboundTypeSchema(s))
	}
	return OutboundSchema{
		Types:        types,
		Fingerprints: AllowedClientFingerprints(),
		SSCiphers:    AllowedOutboundSSCiphers(),
	}
}

func SupportedOutboundTypes() []string {
	return slices.Clone(supportedOutboundTypes)
}

func AllowedClientFingerprints() []string {
	return slices.Clone(orderedClientFingerprints)
}

func AllowedOutboundSSCiphers() []string {
	return slices.Clone(allowedOutboundSSCiphers)
}

func IsReservedProxyName(name string) bool {
	_, ok := reservedProxyNames[strings.ToUpper(strings.TrimSpace(name))]
	return ok
}

