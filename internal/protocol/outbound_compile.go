package protocol

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

func CompileOutboundClientProxy(spec OutboundSpec) (ClientProxyIR, error) {
	norm, err := NormalizeAndValidateOutbound(spec)
	if err != nil {
		return ClientProxyIR{}, err
	}
	cp := ClientProxyIR{
		Name:          norm.Name,
		Protocol:      norm.Type,
		Server:        norm.Server,
		Port:          norm.Port,
		Security:      norm.Config.Security,
		Transport:     norm.Config.Transport,
		Username:      norm.Config.Username,
		UUID:          norm.Config.UUID,
		AlterID:       norm.Config.AlterID,
		Password:      norm.Config.Password,
		Flow:          norm.Config.Flow,
		Cipher:        norm.Config.Cipher,
		WSHeaders:     maps.Clone(norm.Config.WSHeaders),
		UDP:           norm.Config.UDP,
		InterfaceName: norm.Config.InterfaceName,
		RoutingMark:   norm.Config.RoutingMark,
		Options:       maps.Clone(norm.Config.Options),
	}
	if norm.Config.TLS != nil {
		cp.ServerName = norm.Config.TLS.ServerName
		cp.SkipCertVerify = norm.Config.TLS.SkipCertVerify
		cp.ClientFingerprint = norm.Config.TLS.ClientFingerprint
	}
	if norm.Type == OutboundHysteria2 && norm.Config.Options != nil {
		if obfs, ok := norm.Config.Options["obfs"].(string); ok && obfs != "" {
			cp.Obfs = obfs
			if pw, ok := norm.Config.Options["obfs_password"].(string); ok {
				cp.ObfsPass = pw
			}
		}
	}
	if norm.Type == OutboundTUIC && norm.Config.Options != nil {
		if cc, ok := norm.Config.Options["congestion_controller"].(string); ok && cc != "" {
			cp.Congestion = cc
		}
	}
	return cp, nil
}

func CompileMihomoProxy(cp ClientProxyIR) (map[string]any, error) {
	out := map[string]any{
		"name": cp.Name,
	}
	if cp.UDP != nil {
		out["udp"] = *cp.UDP
	}
	if cp.InterfaceName != "" {
		out["interface-name"] = cp.InterfaceName
	}
	if cp.RoutingMark > 0 {
		out["routing-mark"] = cp.RoutingMark
	}

	switch cp.Protocol {
	case OutboundDirect:
		out["type"] = "direct"
		return out, nil
	case OutboundReject:
		out["type"] = "reject"
		return out, nil
	case OutboundSocks5:
		out["type"] = "socks5"
		out["server"] = cp.Server
		out["port"] = cp.Port
		if cp.Username != "" {
			out["username"] = cp.Username
		}
		if cp.Password != "" {
			out["password"] = cp.Password
		}
		if cp.Security.Mode == SecurityTLS {
			out["tls"] = true
			if cp.SkipCertVerify {
				out["skip-cert-verify"] = true
			}
			if cp.ServerName != "" {
				out["sni"] = cp.ServerName
			}
		}
		return out, nil
	case OutboundHTTP:
		out["type"] = "http"
		out["server"] = cp.Server
		out["port"] = cp.Port
		if cp.Username != "" {
			out["username"] = cp.Username
		}
		if cp.Password != "" {
			out["password"] = cp.Password
		}
		if cp.Security.Mode == SecurityTLS {
			out["tls"] = true
			if cp.SkipCertVerify {
				out["skip-cert-verify"] = true
			}
			if cp.ServerName != "" {
				out["sni"] = cp.ServerName
			}
		}
		return out, nil
	case OutboundVLESS:
		out["type"] = "vless"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["uuid"] = cp.UUID
		if cp.Flow != "" {
			out["flow"] = cp.Flow
		}
		applyProxyTLSAndReality(out, cp)
		applyProxyTransport(out, cp)
		return out, nil
	case OutboundVMess:
		out["type"] = "vmess"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["uuid"] = cp.UUID
		out["alterId"] = cp.AlterID
		cipher := cp.Cipher
		if cipher == "" {
			cipher = VMessCipherAuto
		}
		out["cipher"] = cipher
		applyProxyTLSAndReality(out, cp)
		applyProxyTransport(out, cp)
		return out, nil
	case OutboundMieru:
		out["type"] = "mieru"
		out["server"] = cp.Server
		if ps := strings.TrimSpace(cp.PortSpec); ps != "" && strings.ContainsAny(ps, "-,/") {
			out["port-range"] = strings.ReplaceAll(ps, "/", ",")
		} else {
			out["port"] = cp.Port
		}
		tr := MieruTransportTCP
		mux := MieruMultiplexingLow
		handshake := MieruHandshakeStandard
		var pattern string
		if cp.Options != nil {
			if v, ok := cp.Options["transport"].(string); ok && strings.TrimSpace(v) != "" {
				tr = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := cp.Options["multiplexing"].(string); ok && strings.TrimSpace(v) != "" {
				mux = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := cp.Options["handshake_mode"].(string); ok && strings.TrimSpace(v) != "" {
				handshake = strings.ToUpper(strings.TrimSpace(v))
			}
			if v, ok := cp.Options["traffic_pattern"].(string); ok {
				pattern = strings.TrimSpace(v)
			}
		}
		out["transport"] = tr
		out["multiplexing"] = mux
		out["handshake-mode"] = handshake
		out["username"] = cp.Username
		out["password"] = cp.Password
		if pattern != "" {
			out["traffic-pattern"] = pattern
		}
		return out, nil
	case OutboundTrustTunnel:
		out["type"] = "trusttunnel"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["username"] = cp.Username
		out["password"] = cp.Password
		if cp.ServerName != "" {
			out["sni"] = cp.ServerName
		}
		if cp.ClientFingerprint != "" {
			out["client-fingerprint"] = cp.ClientFingerprint
		}
		if cp.SkipCertVerify {
			out["skip-cert-verify"] = true
		}
		if len(cp.Security.ALPN) > 0 {
			out["alpn"] = slices.Clone(cp.Security.ALPN)
		}
		if cp.Options != nil {
			if quic, ok := cp.Options["quic"].(bool); ok && quic {
				out["quic"] = true
				if cc, ok := cp.Options["congestion_controller"].(string); ok && strings.TrimSpace(cc) != "" {
					out["congestion-controller"] = strings.TrimSpace(cc)
				}
			}
			if hc, ok := cp.Options["health_check"].(bool); ok {
				out["health-check"] = hc
			}
			if bbr, ok := cp.Options["bbr_profile"].(string); ok && strings.TrimSpace(bbr) != "" {
				out["bbr-profile"] = strings.TrimSpace(bbr)
			}
			maxStreams, _ := parseOptionalNonNegInt(cp.Options["max_streams"], "max_streams")
			maxConns, _ := parseOptionalNonNegInt(cp.Options["max_connections"], "max_connections")
			minStreams, _ := parseOptionalNonNegInt(cp.Options["min_streams"], "min_streams")
			if maxStreams > 0 {
				out["max-streams"] = maxStreams
			} else {
				if maxConns > 0 {
					out["max-connections"] = maxConns
				}
				if minStreams > 0 {
					out["min-streams"] = minStreams
				}
			}
		}
		return out, nil
	case OutboundSnell:
		out["type"] = "snell"
		out["server"] = cp.Server
		out["port"] = cp.Port
		psk := cp.Password
		ver := SnellVersion5
		var mode, obfsMode, obfsHost string
		if cp.Options != nil {
			if v, ok := cp.Options["psk"].(string); ok && strings.TrimSpace(v) != "" {
				psk = strings.TrimSpace(v)
			}
			if rawVer, exists := cp.Options["version"]; exists {
				if parsed, err := normalizeSnellVersion(rawVer); err == nil {
					ver = parsed
				}
			}
			if v, ok := cp.Options["mode"].(string); ok {
				mode = strings.TrimSpace(v)
			}
			if v, ok := cp.Options["obfs_mode"].(string); ok {
				obfsMode = strings.TrimSpace(v)
			}
			if v, ok := cp.Options["obfs_host"].(string); ok {
				obfsHost = strings.TrimSpace(v)
			}
		}
		out["psk"] = psk
		out["version"] = ver
		if ver == SnellVersion6 && mode != "" {
			out["mode"] = mode
		}
		if obfsMode != "" && obfsMode != SnellObfsNone {
			obfs := map[string]any{"mode": obfsMode}
			if obfsHost != "" {
				obfs["host"] = obfsHost
			}
			out["obfs-opts"] = obfs
		}
		return out, nil
	case OutboundShadowQUIC:
		out["type"] = "shadowquic"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["username"] = cp.Username
		out["password"] = cp.Password
		sni := cp.ServerName
		var alpn []string
		if len(cp.Security.ALPN) > 0 {
			alpn = slices.Clone(cp.Security.ALPN)
		}
		var zeroRTT bool
		var cc string
		if cp.Options != nil {
			if sni == "" {
				if v, ok := cp.Options["sni"].(string); ok {
					sni = strings.TrimSpace(v)
				}
			}
			if len(alpn) == 0 {
				if parsed, err := normalizeShadowQUICALPN(cp.Options["alpn"]); err == nil && len(parsed) > 0 {
					alpn = parsed
				}
			}
			if parsed, err := normalizeShadowQUICBool(cp.Options["zero_rtt"], "zero_rtt"); err == nil {
				zeroRTT = parsed
			}
			if v, ok := cp.Options["congestion_controller"].(string); ok {
				cc = strings.TrimSpace(v)
			}
		}
		if sni != "" {
			out["sni"] = sni
		}
		if len(alpn) > 0 {
			out["alpn"] = alpn
		}
		out["zero-rtt"] = zeroRTT
		if cc != "" {
			out["congestion-controller"] = cc
		}
		return out, nil
	case OutboundTrojan:
		out["type"] = "trojan"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["password"] = cp.Password
		if cp.ServerName != "" {
			out["sni"] = cp.ServerName
		}
		if cp.ClientFingerprint != "" {
			out["client-fingerprint"] = cp.ClientFingerprint
		}
		if cp.Security.Mode == SecurityTLS && cp.SkipCertVerify {
			out["skip-cert-verify"] = true
		}
		if len(cp.Security.ALPN) > 0 {
			out["alpn"] = slices.Clone(cp.Security.ALPN)
		}
		if cp.Security.Mode == SecurityReality && cp.Security.Reality != nil {
			ro := map[string]any{
				"public-key": cp.Security.Reality.PublicKey,
			}
			if len(cp.Security.Reality.ShortIDs) > 0 && cp.Security.Reality.ShortIDs[0] != "" {
				ro["short-id"] = cp.Security.Reality.ShortIDs[0]
			}
			out["reality-opts"] = ro
		}
		applyProxyTransport(out, cp)
		return out, nil
	case OutboundShadowsocks:
		out["type"] = "ss"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["cipher"] = cp.Cipher
		out["password"] = cp.Password
		return out, nil
	case OutboundHysteria2:
		out["type"] = "hysteria2"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["password"] = cp.Password
		if cp.Obfs != "" {
			out["obfs"] = cp.Obfs
			out["obfs-password"] = cp.ObfsPass
		}
		if cp.ServerName != "" {
			out["sni"] = cp.ServerName
		}
		if cp.SkipCertVerify {
			out["skip-cert-verify"] = true
		}
		if len(cp.Security.ALPN) > 0 {
			out["alpn"] = slices.Clone(cp.Security.ALPN)
		}
		return out, nil
	case OutboundTUIC:
		out["type"] = "tuic"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["uuid"] = cp.UUID
		out["password"] = cp.Password
		if cp.Congestion != "" {
			out["congestion-controller"] = cp.Congestion
		}
		if cp.ServerName != "" {
			out["sni"] = cp.ServerName
		}
		if cp.SkipCertVerify {
			out["skip-cert-verify"] = true
		}
		if len(cp.Security.ALPN) > 0 {
			out["alpn"] = slices.Clone(cp.Security.ALPN)
		}
		return out, nil
	case OutboundAnyTLS:
		out["type"] = "anytls"
		out["server"] = cp.Server
		out["port"] = cp.Port
		out["password"] = cp.Password
		if cp.ServerName != "" {
			out["sni"] = cp.ServerName
		}
		if cp.ClientFingerprint != "" {
			out["client-fingerprint"] = cp.ClientFingerprint
		}
		if cp.SkipCertVerify {
			out["skip-cert-verify"] = true
		}
		if len(cp.Security.ALPN) > 0 {
			out["alpn"] = slices.Clone(cp.Security.ALPN)
		}
		return out, nil
	default:
		return nil, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("Unsupported outbound type %q.", cp.Protocol),
			"Choose one of: "+strings.Join(supportedOutboundTypes, ", ")+".",
			nil,
		)
	}
}

func applyProxyTLSAndReality(out map[string]any, cp ClientProxyIR) {
	if cp.Security.Mode != SecurityTLS && cp.Security.Mode != SecurityReality {
		return
	}
	out["tls"] = true
	if cp.ServerName != "" {
		out["servername"] = cp.ServerName
	}
	if cp.ClientFingerprint != "" {
		out["client-fingerprint"] = cp.ClientFingerprint
	}
	if cp.Security.Mode == SecurityTLS && cp.SkipCertVerify {
		out["skip-cert-verify"] = true
	}
	if len(cp.Security.ALPN) > 0 {
		out["alpn"] = slices.Clone(cp.Security.ALPN)
	}
	if cp.Security.Mode == SecurityReality && cp.Security.Reality != nil {
		ro := map[string]any{
			"public-key": cp.Security.Reality.PublicKey,
		}
		if len(cp.Security.Reality.ShortIDs) > 0 && cp.Security.Reality.ShortIDs[0] != "" {
			ro["short-id"] = cp.Security.Reality.ShortIDs[0]
		}
		out["reality-opts"] = ro
	}
}

func applyProxyTransport(out map[string]any, cp ClientProxyIR) {
	switch cp.Transport.Type {
	case TransportWS:
		out["network"] = "ws"
		wsOpts := map[string]any{
			"path": cp.Transport.WSPath,
		}
		if len(cp.WSHeaders) > 0 {
			wsOpts["headers"] = maps.Clone(cp.WSHeaders)
		}
		out["ws-opts"] = wsOpts
	case TransportGRPC:
		out["network"] = "grpc"
		out["grpc-opts"] = map[string]any{
			"grpc-service-name": cp.Transport.GRPCServiceName,
		}
	}
}

func CompileOutboundProxy(spec OutboundSpec) (map[string]any, error) {
	cp, err := CompileOutboundClientProxy(spec)
	if err != nil {
		return nil, err
	}
	return CompileMihomoProxy(cp)
}
