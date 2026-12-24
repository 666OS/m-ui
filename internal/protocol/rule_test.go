package protocol

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func testRefs() RuleRefs {
	set := func(names ...string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, n := range names {
			m[n] = struct{}{}
		}
		return m
	}
	return RuleRefs{Outbounds: set("out-1"), Inbounds: set("in-1", "in/slash"), Users: set("alice", "bob")}
}

func one(rType, payload string) []RuleSpec {
	return []RuleSpec{{Enabled: true, Type: rType, Payload: payload, Outbound: "DIRECT"}}
}

func TestRulePayloadMatrix(t *testing.T) {
	cases := []struct {
		name    string
		rType   string
		payload string
		want    string
	}{
		{"domain ok", RuleDomain, "example.com", "example.com"},
		{"domain space", RuleDomain, "exa mple.com", ""},
		{"domain empty", RuleDomain, "  ", ""},
		{"domain comma", RuleDomain, "a.com,b.com", ""},
		{"domain newline", RuleDomain, "a.com\nb.com", ""},
		{"domain nul", RuleDomain, "a.com\x00", ""},
		{"domain too long", RuleDomain, strings.Repeat("a", 257), ""},
		{"suffix ok", RuleDomainSuffix, "example.com", "example.com"},
		{"suffix tab", RuleDomainSuffix, "a\tb", ""},
		{"keyword ok", RuleDomainKeyword, "ads", "ads"},
		{"keyword comma", RuleDomainKeyword, "a,b", ""},
		{"cidr v4", RuleIPCIDR, "10.0.0.0/8", "10.0.0.0/8"},
		{"cidr v6 canonical", RuleIPCIDR, "2001:DB8::/32", "2001:db8::/32"},
		{"cidr v4-mapped v6", RuleIPCIDR, "::ffff:192.0.2.0/120", "::ffff:192.0.2.0/120"},
		{"cidr bare ip", RuleIPCIDR, "10.0.0.1", ""},
		{"cidr bad prefix", RuleIPCIDR, "10.0.0.0/33", ""},
		{"cidr garbage", RuleIPCIDR, "not-a-cidr", ""},
		{"cidr zone", RuleIPCIDR, "fe80::1%eth0/64", ""},
		{"cidr comma", RuleIPCIDR, "10.0.0.0/8,192.0.2.1/32", ""},
		{"port single", RuleDstPort, "443", "443"},
		{"port range", RuleDstPort, "8000-9000", "8000-9000"},
		{"port list", RuleDstPort, "80/443/8000-9000", "80/443/8000-9000"},
		{"port zero", RuleDstPort, "0", ""},
		{"port high", RuleDstPort, "65536", ""},
		{"port reversed", RuleDstPort, "9000-8000", ""},
		{"port alpha", RuleDstPort, "http", ""},
		{"port empty segment", RuleDstPort, "80//443", ""},
		{"port signed", RuleDstPort, "+80", ""},
		{"port comma list", RuleDstPort, "80,443", ""},
		{"network tcp", RuleNetwork, "tcp", "tcp"},
		{"network upper", RuleNetwork, "UDP", "udp"},
		{"network bad", RuleNetwork, "icmp", ""},
		{"in-name ok", RuleInName, "in-1", "in-1"},
		{"in-name case", RuleInName, "IN-1", ""},
		{"in-name unknown", RuleInName, "nope", ""},
		{"in-name slash", RuleInName, "in/slash", ""},
		{"in-user ok", RuleInUser, "alice", "alice"},
		{"in-user case", RuleInUser, "Alice", ""},
		{"in-user unknown", RuleInUser, "carol", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeAndValidateRules(one(tc.rType, tc.payload), testRefs())
			if tc.want == "" {
				if err == nil {
					t.Fatalf("expected rejection, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected accept, got %v", err)
			}
			if got[0].Payload != tc.want || got[0].Type != tc.rType {
				t.Fatalf("got %+v want payload %q", got[0], tc.want)
			}
		})
	}
}

func TestRuleTypeOutboundAndFlags(t *testing.T) {
	refs := testRefs()
	reject := func(label string, rules []RuleSpec) {
		t.Helper()
		if _, err := NormalizeAndValidateRules(rules, refs); err == nil {
			t.Fatalf("%s: expected rejection", label)
		}
	}
	row := func(rType, payload, outbound string) RuleSpec {
		return RuleSpec{Enabled: true, Type: rType, Payload: payload, Outbound: outbound}
	}

	reject("MATCH as normal row", []RuleSpec{row("MATCH", "", "DIRECT")})
	reject("match lowercase", []RuleSpec{row("match", "x", "DIRECT")})
	for _, banned := range []string{"AND", "OR", "NOT", "RULE-SET", "SUB-RULE", "GEOIP", "GEOSITE", "PROCESS-NAME", "SRC-PORT", "IP-CIDR6", ""} {
		reject("unsupported "+banned, []RuleSpec{row(banned, "x", "DIRECT")})
	}
	reject("unknown outbound", []RuleSpec{row(RuleDomain, "a.com", "nope")})
	reject("outbound case mismatch", []RuleSpec{row(RuleDomain, "a.com", "OUT-1")})
	reject("outbound lowercase builtin", []RuleSpec{row(RuleDomain, "a.com", "direct")})
	reject("REJECT-DROP not allowed", []RuleSpec{row(RuleDomain, "a.com", "REJECT-DROP")})
	reject("empty outbound", []RuleSpec{row(RuleDomain, "a.com", "")})
	reject("outbound comma", []RuleSpec{row(RuleDomain, "a.com", "DIRECT,no-resolve")})
	reject("outbound control char", []RuleSpec{row(RuleDomain, "a.com", "out-1\x00")})
	bad := row(RuleDomain, "a.com", "DIRECT")
	bad.NoResolve = true
	reject("no-resolve on DOMAIN", []RuleSpec{bad})
	reject("too many rules", make([]RuleSpec, MaxRules+1))

	good := row(RuleIPCIDR, "10.0.0.0/8", "out-1")
	good.NoResolve = true
	got, err := NormalizeAndValidateRules([]RuleSpec{good, row("domain", " a.com ", "REJECT")}, refs)
	if err != nil {
		t.Fatalf("expected accept: %v", err)
	}
	if got[1].Type != RuleDomain || got[1].Payload != "a.com" {
		t.Fatalf("expected normalized row, got %+v", got[1])
	}
}

func TestCompileRulesOrderingAndMatch(t *testing.T) {
	rules := []RuleSpec{
		{Enabled: true, Type: RuleDomain, Payload: "a.com", Outbound: "DIRECT"},
		{Enabled: false, Type: RuleDomain, Payload: "off.com", Outbound: "REJECT"},
		{Enabled: true, Type: RuleIPCIDR, Payload: "10.0.0.0/8", Outbound: "out-1", NoResolve: true},
	}
	got := CompileRules(rules, "REJECT")
	want := []string{"DOMAIN,a.com,DIRECT", "IP-CIDR,10.0.0.0/8,out-1,no-resolve", "MATCH,REJECT"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if got := CompileRules(nil, "DIRECT"); !slices.Equal(got, []string{"MATCH,DIRECT"}) {
		t.Fatalf("empty table must render only MATCH,DIRECT, got %v", got)
	}
}

func TestRuleSpecEnabledDefaultsToTrue(t *testing.T) {
	var rs []RuleSpec
	if err := json.Unmarshal([]byte(`[{"type":"DOMAIN","payload":"a.com","outbound":"DIRECT"},{"enabled":false,"type":"DOMAIN","payload":"b.com","outbound":"DIRECT"}]`), &rs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !rs[0].Enabled || rs[1].Enabled {
		t.Fatalf("unexpected enabled flags: %+v", rs)
	}
}
