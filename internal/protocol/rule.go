package protocol

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	RuleDomain        = "DOMAIN"
	RuleDomainSuffix  = "DOMAIN-SUFFIX"
	RuleDomainKeyword = "DOMAIN-KEYWORD"
	RuleIPCIDR        = "IP-CIDR"
	RuleDstPort       = "DST-PORT"
	RuleNetwork       = "NETWORK"
	RuleInName        = "IN-NAME"
	RuleInUser        = "IN-USER"
	RuleRuleSet       = "RULE-SET"
	RuleMatch         = "MATCH"

	TargetDirect = "DIRECT"
	TargetReject = "REJECT"

	MaxRules          = 1000
	maxRulePayloadLen = 256
	maxDstPortItems   = 28
)

var ruleTypes = []string{
	RuleDomain,
	RuleDomainSuffix,
	RuleDomainKeyword,
	RuleIPCIDR,
	RuleDstPort,
	RuleNetwork,
	RuleInName,
	RuleInUser,
	RuleRuleSet,
}

func SupportedRuleTypes() []string { return slices.Clone(ruleTypes) }

func IsBuiltInRouteTarget(target string) bool {
	return target == TargetDirect || target == TargetReject
}

type RuleSpec struct {
	Enabled   bool   `json:"enabled"`
	Type      string `json:"type"`
	Payload   string `json:"payload"`
	Outbound  string `json:"outbound"`
	NoResolve bool   `json:"no_resolve,omitempty"`
}

func (r *RuleSpec) UnmarshalJSON(data []byte) error {
	var raw struct {
		Enabled   *bool  `json:"enabled"`
		Type      string `json:"type"`
		Payload   string `json:"payload"`
		Outbound  string `json:"outbound"`
		NoResolve bool   `json:"no_resolve"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*r = RuleSpec{Enabled: raw.Enabled == nil || *raw.Enabled, Type: raw.Type, Payload: raw.Payload, Outbound: raw.Outbound, NoResolve: raw.NoResolve}
	return nil
}

type RuleRefs struct {
	Outbounds map[string]struct{}
	Inbounds  map[string]struct{}
	Users     map[string]struct{}
	Providers map[string]struct{}
}

func ruleErr(msg, hint string) error {
	return errs.New(errs.CodeValidationError, msg, hint, nil)
}

func ValidateRuleOutbound(target string, enabled map[string]struct{}) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", ruleErr("Outbound is required.", "Select DIRECT, REJECT, an enabled outbound, or a proxy group.")
	}
	if hasControlChar(target) || strings.Contains(target, ",") {
		return "", ruleErr("Outbound contains invalid characters.", "Select DIRECT, REJECT, an enabled outbound, or a proxy group.")
	}
	if IsBuiltInRouteTarget(target) {
		return target, nil
	}
	if _, ok := enabled[target]; !ok {
		return "", ruleErr(
			fmt.Sprintf("Outbound %q is unknown or disabled.", target),
			"Select DIRECT, REJECT, an existing enabled outbound, or a proxy group (exact case match).",
		)
	}
	return target, nil
}

func normalizeDstPort(payload string) (string, error) {
	items := strings.Split(payload, "/")
	if len(items) > maxDstPortItems {
		return "", fmt.Errorf("at most %d entries", maxDstPortItems)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		lo, hi, isRange := strings.Cut(item, "-")
		loN, err := parsePort(lo)
		if err != nil {
			return "", err
		}
		if !isRange {
			out = append(out, strconv.Itoa(loN))
			continue
		}
		hiN, err := parsePort(hi)
		if err != nil {
			return "", err
		}
		if loN > hiN {
			return "", fmt.Errorf("range %q is reversed", item)
		}
		out = append(out, fmt.Sprintf("%d-%d", loN, hiN))
	}
	return strings.Join(out, "/"), nil
}

func parsePort(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("port %q is not a number", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q is outside 1-65535", s)
	}
	return n, nil
}

func normalizeRulePayload(idx int, rType, payload string, refs RuleRefs) (string, error) {
	if payload == "" {
		return "", ruleErr(fmt.Sprintf("Rule %d (%s) requires a payload.", idx, rType), "Enter a match value for this rule.")
	}
	if hasControlChar(payload) {
		return "", ruleErr(fmt.Sprintf("Rule %d payload cannot contain control characters or line breaks.", idx), "Remove control characters from the payload.")
	}
	if strings.Contains(payload, ",") {
		return "", ruleErr(fmt.Sprintf("Rule %d payload cannot contain commas.", idx), "Remove commas to keep Mihomo rules unambiguous.")
	}
	if len(payload) > maxRulePayloadLen {
		return "", ruleErr(fmt.Sprintf("Rule %d payload is longer than %d characters.", idx, maxRulePayloadLen), "Shorten the payload.")
	}

	switch rType {
	case RuleDomain, RuleDomainSuffix, RuleDomainKeyword:
		if strings.IndexFunc(payload, unicode.IsSpace) >= 0 {
			return "", ruleErr(fmt.Sprintf("Rule %d payload cannot contain whitespace.", idx), "Use a bare domain or keyword such as example.com.")
		}
		return payload, nil
	case RuleIPCIDR:
		prefix, err := netip.ParsePrefix(payload)
		if err != nil {
			return "", errs.New(errs.CodeValidationError,
				fmt.Sprintf("Rule %d has invalid CIDR %q.", idx, payload),
				"Use IPv4 or IPv6 CIDR notation such as 10.0.0.0/8 or 2001:db8::/32.", err)
		}
		return prefix.String(), nil
	case RuleDstPort:
		norm, err := normalizeDstPort(payload)
		if err != nil {
			return "", errs.New(errs.CodeValidationError,
				fmt.Sprintf("Rule %d has invalid port %q.", idx, payload),
				"Use a port (1-65535), range (8000-9000), or slash-separated list (80/443).", err)
		}
		return norm, nil
	case RuleNetwork:
		lower := strings.ToLower(payload)
		if lower != "tcp" && lower != "udp" {
			return "", ruleErr(fmt.Sprintf("Rule %d has invalid network %q.", idx, payload), "Use tcp or udp.")
		}
		return lower, nil
	case RuleInName:
		return normalizeRefPayload(idx, rType, payload, "inbound", refs.Inbounds)
	case RuleRuleSet:
		return normalizeRefPayload(idx, rType, payload, "enabled rule provider", refs.Providers)
	default:
		return normalizeRefPayload(idx, rType, payload, "user", refs.Users)
	}
}

func normalizeRefPayload(idx int, rType, payload, noun string, known map[string]struct{}) (string, error) {
	if strings.Contains(payload, "/") {
		return "", ruleErr(
			fmt.Sprintf("Rule %d (%s) payload cannot contain '/'.", idx, rType),
			"Mihomo uses '/' as a multi-value delimiter; rename the "+noun+" first.",
		)
	}
	if _, ok := known[payload]; !ok {
		return "", ruleErr(
			fmt.Sprintf("Rule %d (%s) references unknown %s %q.", idx, rType, noun, payload),
			fmt.Sprintf("Select an existing %s (exact case match).", noun),
		)
	}
	return payload, nil
}

func NormalizeAndValidateRules(rules []RuleSpec, refs RuleRefs) ([]RuleSpec, error) {
	if len(rules) > MaxRules {
		return nil, ruleErr(fmt.Sprintf("At most %d rules are supported.", MaxRules), "Remove unused rules.")
	}
	out := make([]RuleSpec, 0, len(rules))
	for i, r := range rules {
		idx := i + 1
		rType := strings.ToUpper(strings.TrimSpace(r.Type))
		if rType == RuleMatch {
			return nil, ruleErr(
				fmt.Sprintf("Rule %d: MATCH is the fixed bottom row and cannot be added as a rule.", idx),
				"Change the MATCH outbound instead.",
			)
		}
		if !slices.Contains(ruleTypes, rType) {
			return nil, ruleErr(
				fmt.Sprintf("Rule %d has unsupported type %q.", idx, r.Type),
				"Use DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, DST-PORT, NETWORK, IN-NAME, IN-USER, or RULE-SET.",
			)
		}
		payload, err := normalizeRulePayload(idx, rType, strings.TrimSpace(r.Payload), refs)
		if err != nil {
			return nil, err
		}
		if r.NoResolve && rType != RuleIPCIDR && rType != RuleRuleSet {
			return nil, ruleErr(fmt.Sprintf("Rule %d (%s) does not support no-resolve.", idx, rType), "Only IP-CIDR and RULE-SET rules support no-resolve.")
		}
		outbound, err := ValidateRuleOutbound(r.Outbound, refs.Outbounds)
		if err != nil {
			return nil, withRulePrefix(idx, err)
		}
		out = append(out, RuleSpec{Enabled: r.Enabled, Type: rType, Payload: payload, Outbound: outbound, NoResolve: r.NoResolve})
	}
	return out, nil
}

func withRulePrefix(idx int, err error) error {
	if ae, ok := err.(*errs.AppError); ok {
		return errs.New(ae.Code, fmt.Sprintf("Rule %d: %s", idx, ae.Message), ae.Hint, nil)
	}
	return err
}

func CompileRule(r RuleSpec) string {
	base := r.Type + "," + r.Payload + "," + r.Outbound
	if r.NoResolve {
		return base + ",no-resolve"
	}
	return base
}

func CompileRules(rules []RuleSpec, matchOutbound string) []string {
	out := make([]string, 0, len(rules)+1)
	for _, r := range rules {
		if r.Enabled {
			out = append(out, CompileRule(r))
		}
	}
	return append(out, RuleMatch+","+matchOutbound)
}
