package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestDefaultDNSAndSnifferDefaults(t *testing.T) {
	dns := DefaultDNSConfig()
	if !dns.Enable {
		t.Fatal("expected DNS default enable=true")
	}
	if dns.IPv6 {
		t.Fatal("expected DNS default ipv6=false")
	}
	if dns.CacheAlgorithm != DNSCacheARC {
		t.Fatalf("expected DNS default cache-algorithm=arc, got %q", dns.CacheAlgorithm)
	}
	wantDefaultNS := []string{"1.1.1.1", "8.8.8.8"}
	if !slices.Equal(dns.DefaultNameserver, wantDefaultNS) {
		t.Fatalf("unexpected default-nameserver: %v", dns.DefaultNameserver)
	}
	wantNS := []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"}
	if !slices.Equal(dns.Nameserver, wantNS) {
		t.Fatalf("unexpected nameserver: %v", dns.Nameserver)
	}
	norm, err := NormalizeAndValidateDNS(dns)
	if err != nil {
		t.Fatalf("default DNS config should validate: %v", err)
	}
	compiled := CompileDNS(norm)
	if compiled == nil || compiled["enable"] != true {
		t.Fatalf("expected CompileDNS to emit enabled dns block, got %+v", compiled)
	}
	if CompileDNS(DNSConfig{Enable: false}) != nil {
		t.Fatal("expected CompileDNS to return nil when disabled")
	}

	sn := DefaultSnifferConfig()
	if !sn.Enable || !sn.ParsePureIP || sn.ForceDNSMapping || sn.OverrideDestination {
		t.Fatalf("unexpected default Sniffer config: %+v", sn)
	}
	if _, err := NormalizeAndValidateSniffer(sn); err != nil {
		t.Fatalf("expected default Sniffer valid: %v", err)
	}
	compiled = CompileSniffer(sn)
	if compiled == nil || compiled["enable"] != true || compiled["parse-pure-ip"] != true || compiled["force-dns-mapping"] != false || compiled["override-destination"] != false {
		t.Fatalf("unexpected compiled default Sniffer: %#v", compiled)
	}
	if CompileSniffer(SnifferConfig{Enable: false}) != nil {
		t.Fatal("expected CompileSniffer to return nil when disabled")
	}
}

func TestDNSValidationAndCompilation(t *testing.T) {
	valid := DNSConfig{
		Enable:                true,
		IPv6:                  true,
		CacheAlgorithm:        "arc",
		PreferH3:              false,
		RespectRules:          true,
		DefaultNameserver:     []string{"223.5.5.5", "2001:4860:4860::8888"},
		Nameserver:            []string{"system", "1.1.1.1", "udp://8.8.8.8:53", "tcp://9.9.9.9:53", "tls://dns.quad9.net:853", "https://dns.google/dns-query"},
		ProxyServerNameserver: []string{"223.5.5.5", "https://doh.pub/dns-query"},
		DirectNameserver:      []string{"system", "119.29.29.29"},
		NameserverPolicy: map[string][]string{
			"+.cn":        {"223.5.5.5"},
			"example.org": {"https://dns.google/dns-query", "tls://1.1.1.1"},
		},
	}
	norm, err := NormalizeAndValidateDNS(valid)
	if err != nil {
		t.Fatalf("expected valid DNS config, got error: %v", err)
	}
	compiled := CompileDNS(norm)
	if compiled == nil {
		t.Fatal("expected compiled DNS map")
	}
	if compiled["enable"] != true || compiled["respect-rules"] != true {
		t.Fatalf("unexpected compiled DNS fields: %+v", compiled)
	}
	if _, forbidden := compiled["listen"]; forbidden {
		t.Fatal("dns listen must never be emitted")
	}
	if _, forbidden := compiled["enhanced-mode"]; forbidden {
		t.Fatal("dns enhanced-mode must never be emitted")
	}

	cases := []struct {
		name string
		cfg  DNSConfig
	}{
		{
			name: "enabled without nameserver",
			cfg:  DNSConfig{Enable: true, CacheAlgorithm: "arc"},
		},
		{
			name: "respect-rules without proxy-server-nameserver",
			cfg:  DNSConfig{Enable: true, RespectRules: true, Nameserver: []string{"1.1.1.1"}},
		},
		{
			name: "respect-rules true even when disabled without proxy-server-nameserver",
			cfg:  DNSConfig{Enable: false, RespectRules: true},
		},
		{
			name: "invalid cache algorithm",
			cfg:  DNSConfig{Enable: true, CacheAlgorithm: "fifo", Nameserver: []string{"1.1.1.1"}},
		},
		{
			name: "cache algorithm leading whitespace",
			cfg:  DNSConfig{Enable: true, CacheAlgorithm: " lru", Nameserver: []string{"1.1.1.1"}},
		},
		{
			name: "cache algorithm trailing whitespace",
			cfg:  DNSConfig{Enable: true, CacheAlgorithm: "arc ", Nameserver: []string{"1.1.1.1"}},
		},
		{
			name: "non-IP default-nameserver",
			cfg:  DNSConfig{Enable: true, DefaultNameserver: []string{"https://dns.google/dns-query"}, Nameserver: []string{"1.1.1.1"}},
		},
		{
			name: "invalid upstream scheme",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"http://1.1.1.1"}},
		},
		{
			name: "upstream with userinfo",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"https://user:pass@dns.google/dns-query"}},
		},
		{
			name: "upstream with fragment",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"https://dns.google/dns-query#frag"}},
		},
		{
			name: "empty host in URL",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"https:///dns-query"}},
		},
		{
			name: "invalid port in URL",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"udp://1.1.1.1:70000"}},
		},
		{
			name: "whitespace in upstream",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1 "}},
		},
		{
			name: "control char in upstream",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1\n"}},
		},
		{
			name: "empty policy key",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"": {"1.1.1.1"}}},
		},
		{
			name: "whitespace policy key",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"a b.com": {"1.1.1.1"}}},
		},
		{
			name: "control char policy key",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"example.com\n": {"1.1.1.1"}}},
		},
		{
			name: "policy key geosite lowercase",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"geosite:cn": {"223.5.5.5"}}},
		},
		{
			name: "policy key geosite mixed case",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"GeoSite:google": {"1.1.1.1"}}},
		},
		{
			name: "policy key geoip lowercase",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"geoip:private": {"223.5.5.5"}}},
		},
		{
			name: "policy key geoip uppercase",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"GEOIP:cn": {"223.5.5.5"}}},
		},
		{
			name: "policy key rule-set lowercase",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"rule-set:direct": {"223.5.5.5"}}},
		},
		{
			name: "policy key rule-set mixed case",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"Rule-Set:ads": {"1.1.1.1"}}},
		},
		{
			name: "empty policy values",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"example.com": {}}},
		},
		{
			name: "invalid policy upstream",
			cfg:  DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1"}, NameserverPolicy: map[string][]string{"example.com": {"ftp://1.1.1.1"}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAndValidateDNS(tc.cfg); err == nil {
				t.Fatalf("%s: expected validation error, got nil", tc.name)
			}
		})
	}
}

func TestSnifferValidationAndCompilation(t *testing.T) {
	ov := true
	valid := SnifferConfig{
		Enable:              true,
		ForceDNSMapping:     true,
		ParsePureIP:         true,
		OverrideDestination: false,
		Sniff: SniffProtocols{
			HTTP: SniffProtocolConfig{Enabled: true, Ports: []string{"80", "8080-8880"}, OverrideDestination: &ov},
			TLS:  SniffProtocolConfig{Enabled: true, Ports: []string{"443", "8443"}},
			QUIC: SniffProtocolConfig{Enabled: true, Ports: []string{}},
		},
		ForceDomain:    []string{"+.a.example.com"},
		SkipDomain:     []string{"Mijia Cloud"},
		SkipSrcAddress: []string{"10.0.0.0/8", "fd00::/8"},
		SkipDstAddress: []string{"192.168.0.0/16", "fe80::/10"},
	}
	valid.SkipDomain = []string{"+.apple.com", "push.example.com"}

	norm, err := NormalizeAndValidateSniffer(valid)
	if err != nil {
		t.Fatalf("expected valid sniffer config, got error: %v", err)
	}
	if len(norm.Sniff.QUIC.Ports) == 0 {
		t.Fatal("expected default QUIC ports to be populated")
	}
	compiled := CompileSniffer(norm)
	if compiled == nil {
		t.Fatal("expected compiled sniffer map")
	}

	cases := []struct {
		name string
		cfg  SnifferConfig
	}{
		{
			name: "enabled with no protocols",
			cfg:  SnifferConfig{Enable: true},
		},
		{
			name: "invalid port spec",
			cfg: SnifferConfig{
				Enable: true,
				Sniff:  SniffProtocols{HTTP: SniffProtocolConfig{Enabled: true, Ports: []string{"99999"}}},
			},
		},
		{
			name: "invalid skip-src-address CIDR",
			cfg: SnifferConfig{
				Enable:         true,
				Sniff:          SniffProtocols{TLS: SniffProtocolConfig{Enabled: true, Ports: []string{"443"}}},
				SkipSrcAddress: []string{"10.0.0.1"},
			},
		},
		{
			name: "invalid skip-dst-address CIDR",
			cfg: SnifferConfig{
				Enable:         true,
				Sniff:          SniffProtocols{TLS: SniffProtocolConfig{Enabled: true, Ports: []string{"443"}}},
				SkipDstAddress: []string{"not-a-cidr"},
			},
		},
		{
			name: "whitespace in force-domain",
			cfg: SnifferConfig{
				Enable:      true,
				Sniff:       SniffProtocols{TLS: SniffProtocolConfig{Enabled: true, Ports: []string{"443"}}},
				ForceDomain: []string{"bad domain.com"},
			},
		},
		{
			name: "control char in skip-domain",
			cfg: SnifferConfig{
				Enable:     true,
				Sniff:      SniffProtocols{TLS: SniffProtocolConfig{Enabled: true, Ports: []string{"443"}}},
				SkipDomain: []string{"bad\tdomain.com"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAndValidateSniffer(tc.cfg); err == nil {
				t.Fatalf("%s: expected validation error, got nil", tc.name)
			}
		})
	}
}

func TestRuntimeConfigDefaultsLegacyAndBounds(t *testing.T) {
	def := DefaultRuntimeConfig()
	if def.TCPConcurrent == nil || !*def.TCPConcurrent {
		t.Fatalf("expected default tcp_concurrent=true, got %+v", def.TCPConcurrent)
	}
	if def.GeoAutoUpdate || def.KeepAliveIdle != 0 || def.KeepAliveInterval != 0 || def.GeoUpdateInterval != 0 {
		t.Fatalf("unexpected default runtime config: %+v", def)
	}

	legacy := DefaultRuntimeConfig()
	if err := json.Unmarshal([]byte(`{"keep_alive_idle":30}`), &legacy); err != nil {
		t.Fatalf("unmarshal legacy runtime: %v", err)
	}
	normLegacy, err := NormalizeAndValidateRuntime(legacy)
	if err != nil {
		t.Fatalf("normalize legacy runtime: %v", err)
	}
	if normLegacy.TCPConcurrent == nil || !*normLegacy.TCPConcurrent || normLegacy.KeepAliveIdle != 30 {
		t.Fatalf("expected legacy tcp_concurrent=true and keep_alive_idle=30, got %+v", normLegacy)
	}

	var zero RuntimeConfig
	normZero, err := NormalizeAndValidateRuntime(zero)
	if err != nil || normZero.TCPConcurrent == nil || !*normZero.TCPConcurrent {
		t.Fatalf("expected zero RuntimeConfig to default tcp_concurrent=true, got %+v err=%v", normZero, err)
	}

	f := false
	normFalse, err := NormalizeAndValidateRuntime(RuntimeConfig{TCPConcurrent: &f, GeoAutoUpdate: true, GeoUpdateInterval: 24, KeepAliveIdle: 60, KeepAliveInterval: 15})
	if err != nil {
		t.Fatalf("expected valid explicit runtime config, got %v", err)
	}
	if normFalse.TCPConcurrent == nil || *normFalse.TCPConcurrent {
		t.Fatalf("expected explicit tcp_concurrent=false preserved")
	}

	for _, tc := range []struct {
		name string
		cfg  RuntimeConfig
	}{
		{"negative keep_alive_idle", RuntimeConfig{KeepAliveIdle: -1}},
		{"too large keep_alive_idle", RuntimeConfig{KeepAliveIdle: 3601}},
		{"negative keep_alive_interval", RuntimeConfig{KeepAliveInterval: -5}},
		{"too large keep_alive_interval", RuntimeConfig{KeepAliveInterval: 3601}},
		{"geo enabled with zero interval", RuntimeConfig{GeoAutoUpdate: true, GeoUpdateInterval: 0}},
		{"geo enabled with too large interval", RuntimeConfig{GeoAutoUpdate: true, GeoUpdateInterval: 721}},
		{"geo disabled with negative interval", RuntimeConfig{GeoAutoUpdate: false, GeoUpdateInterval: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAndValidateRuntime(tc.cfg); err == nil {
				t.Fatalf("%s: expected validation error, got nil", tc.name)
			}
		})
	}
}
