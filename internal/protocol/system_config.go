package protocol

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	DNSCacheLRU            = "lru"
	DNSCacheARC            = "arc"
	DefaultGeoUpdateHours  = 24
	MaxKeepAliveSeconds    = 3600
	MaxGeoUpdateHours      = 720
)

type RuntimeConfig struct {
	TCPConcurrent     *bool `json:"tcp_concurrent,omitempty"`
	KeepAliveIdle     int   `json:"keep_alive_idle"`
	KeepAliveInterval int   `json:"keep_alive_interval"`
	GeoAutoUpdate     bool  `json:"geo_auto_update"`
	GeoUpdateInterval int   `json:"geo_update_interval"`
}

func DefaultRuntimeConfig() RuntimeConfig {
	tcpConcurrent := true
	return RuntimeConfig{
		TCPConcurrent:     &tcpConcurrent,
		KeepAliveIdle:     0,
		KeepAliveInterval: 0,
		GeoAutoUpdate:     false,
		GeoUpdateInterval: 0,
	}
}

func NormalizeAndValidateRuntime(in RuntimeConfig) (RuntimeConfig, error) {
	tcpConcurrent := true
	if in.TCPConcurrent != nil {
		tcpConcurrent = *in.TCPConcurrent
	}
	if in.KeepAliveIdle != 0 && (in.KeepAliveIdle < 1 || in.KeepAliveIdle > MaxKeepAliveSeconds) {
		return RuntimeConfig{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("keep_alive_idle must be 0 or between 1 and %d seconds", MaxKeepAliveSeconds),
			"leave blank (0) to use mihomo default, or enter 1..3600",
			nil,
		)
	}
	if in.KeepAliveInterval != 0 && (in.KeepAliveInterval < 1 || in.KeepAliveInterval > MaxKeepAliveSeconds) {
		return RuntimeConfig{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("keep_alive_interval must be 0 or between 1 and %d seconds", MaxKeepAliveSeconds),
			"leave blank (0) to use mihomo default, or enter 1..3600",
			nil,
		)
	}
	if in.GeoAutoUpdate {
		if in.GeoUpdateInterval < 1 || in.GeoUpdateInterval > MaxGeoUpdateHours {
			return RuntimeConfig{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("geo_update_interval must be between 1 and %d hours when geo_auto_update is enabled", MaxGeoUpdateHours),
				"enter an interval between 1 and 720 hours (default 24)",
				nil,
			)
		}
	} else if in.GeoUpdateInterval != 0 && (in.GeoUpdateInterval < 1 || in.GeoUpdateInterval > MaxGeoUpdateHours) {
		return RuntimeConfig{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("geo_update_interval must be 0 or between 1 and %d hours", MaxGeoUpdateHours),
			"leave blank (0) or enter 1..720",
			nil,
		)
	}
	return RuntimeConfig{
		TCPConcurrent:     &tcpConcurrent,
		KeepAliveIdle:     in.KeepAliveIdle,
		KeepAliveInterval: in.KeepAliveInterval,
		GeoAutoUpdate:     in.GeoAutoUpdate,
		GeoUpdateInterval: in.GeoUpdateInterval,
	}, nil
}

type DNSConfig struct {
	Enable                bool                `json:"enable"`
	IPv6                  bool                `json:"ipv6"`
	CacheAlgorithm        string              `json:"cache-algorithm"`
	PreferH3              bool                `json:"prefer-h3"`
	RespectRules          bool                `json:"respect-rules"`
	DefaultNameserver     []string            `json:"default-nameserver"`
	Nameserver            []string            `json:"nameserver"`
	ProxyServerNameserver []string            `json:"proxy-server-nameserver"`
	DirectNameserver      []string            `json:"direct-nameserver"`
	NameserverPolicy      map[string][]string `json:"nameserver-policy"`
}

func DefaultDNSConfig() DNSConfig {
	return DNSConfig{
		Enable:                true,
		IPv6:                  false,
		CacheAlgorithm:        DNSCacheARC,
		PreferH3:              false,
		RespectRules:          false,
		DefaultNameserver:     []string{"1.1.1.1", "8.8.8.8"},
		Nameserver:            []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"},
		ProxyServerNameserver: []string{},
		DirectNameserver:      []string{},
		NameserverPolicy:      map[string][]string{},
	}
}

type SniffProtocolConfig struct {
	Enabled             bool     `json:"enabled"`
	Ports               []string `json:"ports"`
	OverrideDestination *bool    `json:"override-destination,omitempty"`
}

type SniffProtocols struct {
	HTTP SniffProtocolConfig `json:"HTTP"`
	TLS  SniffProtocolConfig `json:"TLS"`
	QUIC SniffProtocolConfig `json:"QUIC"`
}

type SnifferConfig struct {
	Enable              bool           `json:"enable"`
	ForceDNSMapping     bool           `json:"force-dns-mapping"`
	ParsePureIP         bool           `json:"parse-pure-ip"`
	OverrideDestination bool           `json:"override-destination"`
	Sniff               SniffProtocols `json:"sniff"`
	ForceDomain         []string       `json:"force-domain"`
	SkipDomain          []string       `json:"skip-domain"`
	SkipSrcAddress      []string       `json:"skip-src-address"`
	SkipDstAddress      []string       `json:"skip-dst-address"`
}

func DefaultSnifferConfig() SnifferConfig {
	return SnifferConfig{
		Enable:              true,
		ForceDNSMapping:     false,
		ParsePureIP:         true,
		OverrideDestination: false,
		Sniff: SniffProtocols{
			HTTP: SniffProtocolConfig{Enabled: true, Ports: []string{"80", "8080-8880"}},
			TLS:  SniffProtocolConfig{Enabled: true, Ports: []string{"443", "8443"}},
			QUIC: SniffProtocolConfig{Enabled: true, Ports: []string{"443", "8443"}},
		},
		ForceDomain:    []string{},
		SkipDomain:     []string{},
		SkipSrcAddress: []string{},
		SkipDstAddress: []string{},
	}
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func validateNoEmptyControlSpace(field, val string) error {
	if val == "" {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s contains an empty entry", field),
			"remove empty items before saving",
			nil,
		)
	}
	if hasControlOrSpace(val) {
		return errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q cannot contain whitespace or control characters", field, val),
			"remove spaces, tabs, or newlines from each entry",
			nil,
		)
	}
	return nil
}

func validatePureIP(field, val string) (string, error) {
	if err := validateNoEmptyControlSpace(field, val); err != nil {
		return "", err
	}
	addr, err := netip.ParseAddr(val)
	if err != nil || addr.Zone() != "" {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q must be a plain IPv4 or IPv6 address", field, val),
			"use an IP address like 223.5.5.5 or 1.1.1.1 without scheme or port",
			err,
		)
	}
	return addr.String(), nil
}

func validateDNSUpstream(field, val string) (string, error) {
	if err := validateNoEmptyControlSpace(field, val); err != nil {
		return "", err
	}
	if val == "system" {
		return val, nil
	}
	if addr, err := netip.ParseAddr(val); err == nil && addr.Zone() == "" {
		return addr.String(), nil
	}
	u, err := url.Parse(val)
	if err != nil {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q is not a valid DNS upstream", field, val),
			"use system, a plain IP, or udp://, tcp://, tls://, https:// URL",
			err,
		)
	}
	switch strings.ToLower(u.Scheme) {
	case "udp", "tcp", "tls", "https":
	default:
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q has unsupported DNS scheme %q", field, val, u.Scheme),
			"use system, a plain IP, or one of: udp, tcp, tls, https",
			nil,
		)
	}
	if u.Hostname() == "" {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q must include a non-empty host", field, val),
			"provide a host such as https://dns.google/dns-query",
			nil,
		)
	}
	if u.User != nil {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q cannot contain userinfo credentials", field, val),
			"remove username/password from the DNS upstream URL",
			nil,
		)
	}
	if u.Fragment != "" {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("%s entry %q cannot contain a URL fragment", field, val),
			"remove the #fragment portion from the DNS upstream URL",
			nil,
		)
	}
	if portStr := u.Port(); portStr != "" {
		if _, ok := parseDigitsPort(portStr); !ok {
			return "", errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s entry %q has invalid port %q", field, val, portStr),
				"port must be an integer between 1 and 65535",
				nil,
			)
		}
	}
	return val, nil
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func dedupePreserveOrder(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func NormalizeAndValidateDNS(in DNSConfig) (DNSConfig, error) {
	cacheAlg := in.CacheAlgorithm
	if cacheAlg == "" {
		cacheAlg = DNSCacheARC
	} else if hasControlOrSpace(cacheAlg) {
		return DNSConfig{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid dns cache-algorithm %q", in.CacheAlgorithm),
			"use lru or arc without whitespace or control characters",
			nil,
		)
	} else {
		cacheAlg = strings.ToLower(cacheAlg)
	}

	out := DNSConfig{
		Enable:                in.Enable,
		IPv6:                  in.IPv6,
		CacheAlgorithm:        cacheAlg,
		PreferH3:              in.PreferH3,
		RespectRules:          in.RespectRules,
		DefaultNameserver:     normalizeStringSlice(in.DefaultNameserver),
		Nameserver:            normalizeStringSlice(in.Nameserver),
		ProxyServerNameserver: normalizeStringSlice(in.ProxyServerNameserver),
		DirectNameserver:      normalizeStringSlice(in.DirectNameserver),
		NameserverPolicy:      map[string][]string{},
	}

	switch out.CacheAlgorithm {
	case DNSCacheLRU, DNSCacheARC:
	default:
		return DNSConfig{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid dns cache-algorithm %q", in.CacheAlgorithm),
			"use lru or arc",
			nil,
		)
	}

	for i, raw := range out.DefaultNameserver {
		norm, err := validatePureIP("default-nameserver", raw)
		if err != nil {
			return DNSConfig{}, err
		}
		out.DefaultNameserver[i] = norm
	}
	out.DefaultNameserver = dedupePreserveOrder(out.DefaultNameserver)

	for i, raw := range out.Nameserver {
		norm, err := validateDNSUpstream("nameserver", raw)
		if err != nil {
			return DNSConfig{}, err
		}
		out.Nameserver[i] = norm
	}
	out.Nameserver = dedupePreserveOrder(out.Nameserver)

	for i, raw := range out.ProxyServerNameserver {
		norm, err := validateDNSUpstream("proxy-server-nameserver", raw)
		if err != nil {
			return DNSConfig{}, err
		}
		out.ProxyServerNameserver[i] = norm
	}
	out.ProxyServerNameserver = dedupePreserveOrder(out.ProxyServerNameserver)

	for i, raw := range out.DirectNameserver {
		norm, err := validateDNSUpstream("direct-nameserver", raw)
		if err != nil {
			return DNSConfig{}, err
		}
		out.DirectNameserver[i] = norm
	}
	out.DirectNameserver = dedupePreserveOrder(out.DirectNameserver)

	if len(in.NameserverPolicy) > 0 {
		keys := make([]string, 0, len(in.NameserverPolicy))
		for k := range in.NameserverPolicy {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := validateNoEmptyControlSpace("nameserver-policy key", k); err != nil {
				return DNSConfig{}, err
			}
			lowerKey := strings.ToLower(k)
			if strings.HasPrefix(lowerKey, "geosite:") || strings.HasPrefix(lowerKey, "geoip:") || strings.HasPrefix(lowerKey, "rule-set:") {
				return DNSConfig{}, errs.New(
					errs.CodeValidationError,
					fmt.Sprintf("nameserver-policy key %q uses unsupported prefix", k),
					"use explicit domain or wildcard patterns (e.g. +.cn) instead of geosite:, geoip:, or rule-set:",
					nil,
				)
			}
			vals := in.NameserverPolicy[k]
			if len(vals) == 0 {
				return DNSConfig{}, errs.New(
					errs.CodeValidationError,
					fmt.Sprintf("nameserver-policy %q must have at least one upstream server", k),
					"add a DNS upstream or remove the policy entry",
					nil,
				)
			}
			normVals := make([]string, len(vals))
			for i, v := range vals {
				norm, err := validateDNSUpstream("nameserver-policy["+k+"]", v)
				if err != nil {
					return DNSConfig{}, err
				}
				normVals[i] = norm
			}
			out.NameserverPolicy[k] = dedupePreserveOrder(normVals)
		}
	}

	if out.Enable && len(out.Nameserver) == 0 {
		return DNSConfig{}, errs.New(
			errs.CodeValidationError,
			"dns nameserver cannot be empty when DNS is enabled",
			"add at least one upstream DNS server",
			nil,
		)
	}
	if out.RespectRules && len(out.ProxyServerNameserver) == 0 {
		return DNSConfig{}, errs.New(
			errs.CodeValidationError,
			"proxy-server-nameserver is required when respect-rules is enabled",
			"configure a bootstrap/proxy-server nameserver to prevent DNS resolution deadlocks",
			nil,
		)
	}

	return out, nil
}

func CompileDNS(cfg DNSConfig) map[string]any {
	if !cfg.Enable {
		return nil
	}
	m := map[string]any{
		"enable":          true,
		"ipv6":            cfg.IPv6,
		"cache-algorithm": cfg.CacheAlgorithm,
		"prefer-h3":       cfg.PreferH3,
		"respect-rules":   cfg.RespectRules,
		"nameserver":      slices.Clone(cfg.Nameserver),
	}
	if len(cfg.DefaultNameserver) > 0 {
		m["default-nameserver"] = slices.Clone(cfg.DefaultNameserver)
	}
	if len(cfg.ProxyServerNameserver) > 0 {
		m["proxy-server-nameserver"] = slices.Clone(cfg.ProxyServerNameserver)
	}
	if len(cfg.DirectNameserver) > 0 {
		m["direct-nameserver"] = slices.Clone(cfg.DirectNameserver)
	}
	if len(cfg.NameserverPolicy) > 0 {
		policy := make(map[string]any, len(cfg.NameserverPolicy))
		for k, v := range cfg.NameserverPolicy {
			if len(v) == 1 {
				policy[k] = v[0]
			} else {
				policy[k] = slices.Clone(v)
			}
		}
		m["nameserver-policy"] = policy
	}
	return m
}

func validateSniffProtocol(name string, in SniffProtocolConfig, defaultPorts []string) (SniffProtocolConfig, error) {
	out := SniffProtocolConfig{
		Enabled: in.Enabled,
		Ports:   normalizeStringSlice(in.Ports),
	}
	if in.OverrideDestination != nil {
		v := *in.OverrideDestination
		out.OverrideDestination = &v
	}
	if len(out.Ports) == 0 && out.Enabled {
		out.Ports = slices.Clone(defaultPorts)
	}
	for _, p := range out.Ports {
		if err := validateNoEmptyControlSpace("sniff."+name+".ports", p); err != nil {
			return SniffProtocolConfig{}, err
		}
		if err := ValidatePortSpec(p); err != nil {
			return SniffProtocolConfig{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("invalid port spec %q for sniffer %s: %s", p, name, err.Error()),
				"use a single port (443) or range (8080-8880)",
				err,
			)
		}
	}
	out.Ports = dedupePreserveOrder(out.Ports)
	return out, nil
}

func validateDomainList(field string, in []string) ([]string, error) {
	out := normalizeStringSlice(in)
	for _, d := range out {
		if err := validateNoEmptyControlSpace(field, d); err != nil {
			return nil, err
		}
	}
	return dedupePreserveOrder(out), nil
}

func validateCIDRList(field string, in []string) ([]string, error) {
	out := normalizeStringSlice(in)
	for i, raw := range out {
		if err := validateNoEmptyControlSpace(field, raw); err != nil {
			return nil, err
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("%s entry %q must be a valid IPv4/IPv6 CIDR prefix", field, raw),
				"use CIDR notation such as 10.0.0.0/8 or fd00::/8",
				err,
			)
		}
		out[i] = prefix.String()
	}
	return dedupePreserveOrder(out), nil
}

func NormalizeAndValidateSniffer(in SnifferConfig) (SnifferConfig, error) {
	httpCfg, err := validateSniffProtocol("HTTP", in.Sniff.HTTP, []string{"80", "8080-8880"})
	if err != nil {
		return SnifferConfig{}, err
	}
	tlsCfg, err := validateSniffProtocol("TLS", in.Sniff.TLS, []string{"443", "8443"})
	if err != nil {
		return SnifferConfig{}, err
	}
	quicCfg, err := validateSniffProtocol("QUIC", in.Sniff.QUIC, []string{"443", "8443"})
	if err != nil {
		return SnifferConfig{}, err
	}

	forceDomain, err := validateDomainList("force-domain", in.ForceDomain)
	if err != nil {
		return SnifferConfig{}, err
	}
	skipDomain, err := validateDomainList("skip-domain", in.SkipDomain)
	if err != nil {
		return SnifferConfig{}, err
	}
	skipSrc, err := validateCIDRList("skip-src-address", in.SkipSrcAddress)
	if err != nil {
		return SnifferConfig{}, err
	}
	skipDst, err := validateCIDRList("skip-dst-address", in.SkipDstAddress)
	if err != nil {
		return SnifferConfig{}, err
	}

	if in.Enable && !httpCfg.Enabled && !tlsCfg.Enabled && !quicCfg.Enabled {
		return SnifferConfig{}, errs.New(
			errs.CodeValidationError,
			"at least one sniffer protocol (HTTP, TLS, or QUIC) must be enabled",
			"enable HTTP, TLS, or QUIC before activating the sniffer",
			nil,
		)
	}

	return SnifferConfig{
		Enable:              in.Enable,
		ForceDNSMapping:     in.ForceDNSMapping,
		ParsePureIP:         in.ParsePureIP,
		OverrideDestination: in.OverrideDestination,
		Sniff: SniffProtocols{
			HTTP: httpCfg,
			TLS:  tlsCfg,
			QUIC: quicCfg,
		},
		ForceDomain:    forceDomain,
		SkipDomain:     skipDomain,
		SkipSrcAddress: skipSrc,
		SkipDstAddress: skipDst,
	}, nil
}

func CompileSniffer(cfg SnifferConfig) map[string]any {
	if !cfg.Enable {
		return nil
	}
	sniff := map[string]any{}
	addProto := func(name string, p SniffProtocolConfig) {
		if !p.Enabled {
			return
		}
		entry := map[string]any{
			"ports": slices.Clone(p.Ports),
		}
		if p.OverrideDestination != nil {
			entry["override-destination"] = *p.OverrideDestination
		}
		sniff[name] = entry
	}
	addProto("HTTP", cfg.Sniff.HTTP)
	addProto("TLS", cfg.Sniff.TLS)
	addProto("QUIC", cfg.Sniff.QUIC)

	m := map[string]any{
		"enable":               true,
		"force-dns-mapping":    cfg.ForceDNSMapping,
		"parse-pure-ip":        cfg.ParsePureIP,
		"override-destination": cfg.OverrideDestination,
		"sniff":                sniff,
	}
	if len(cfg.ForceDomain) > 0 {
		m["force-domain"] = slices.Clone(cfg.ForceDomain)
	}
	if len(cfg.SkipDomain) > 0 {
		m["skip-domain"] = slices.Clone(cfg.SkipDomain)
	}
	if len(cfg.SkipSrcAddress) > 0 {
		m["skip-src-address"] = slices.Clone(cfg.SkipSrcAddress)
	}
	if len(cfg.SkipDstAddress) > 0 {
		m["skip-dst-address"] = slices.Clone(cfg.SkipDstAddress)
	}
	return m
}
