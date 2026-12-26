package protocol

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	GroupSelect      = "select"
	GroupURLTest     = "url-test"
	GroupFallback    = "fallback"
	GroupLoadBalance = "load-balance"

	StrategyRoundRobin        = "round-robin"
	StrategyConsistentHashing = "consistent-hashing"
	StrategyStickySessions    = "sticky-sessions"

	HashKeyInUser = "in-user"

	DefaultProbeURL      = "https://www.gstatic.com/generate_204"
	DefaultProbeInterval = 300

	MaxProxyGroupMembers = 256
)

var (
	groupTypes     = []string{GroupSelect, GroupURLTest, GroupFallback, GroupLoadBalance}
	groupStrategys = []string{StrategyRoundRobin, StrategyConsistentHashing, StrategyStickySessions}

	expectedStatusRe = regexp.MustCompile(`^\*$|^\d{3}(?:-\d{3})?(?:/\d{3}(?:-\d{3})?)*$`)
)

func SupportedProxyGroupTypes() []string { return slices.Clone(groupTypes) }

func SupportedLoadBalanceStrategies() []string { return slices.Clone(groupStrategys) }

type ProxyGroupOptions struct {
	DisableUDP        bool   `json:"disable_udp,omitempty"`
	DefaultSelected   string `json:"default_selected,omitempty"`
	IncludeAllProxies bool   `json:"include_all_proxies,omitempty"`
	ExcludeType       string `json:"exclude_type,omitempty"`
	Tolerance         *int   `json:"tolerance,omitempty"`
	Strategy          string `json:"strategy,omitempty"`
	HashKey           string `json:"hash_key,omitempty"`
	URL               string `json:"url,omitempty"`
	Interval          *int   `json:"interval,omitempty"`
	Lazy              *bool  `json:"lazy,omitempty"`
	Timeout           *int   `json:"timeout,omitempty"`
	MaxFailedTimes    *int   `json:"max_failed_times,omitempty"`
	ExpectedStatus    string `json:"expected_status,omitempty"`
}

type ProxyGroupSpec struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Proxies []string `json:"proxies"`
	ProxyGroupOptions
}

type DynamicOutbound struct {
	Name    string
	Type    string
	Enabled bool
}

type GroupRefs struct {
	Outbounds     map[string]struct{}
	OutboundTypes map[string]string
	Groups        map[string][]string
}

func NormalizeExcludeType(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if hasControlChar(trimmed) {
		return "", groupErr("exclude-type cannot contain control characters or line breaks.", "Select valid outbound types separated by '|'.")
	}
	parts := strings.Split(trimmed, "|")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		item := strings.ToLower(strings.TrimSpace(p))
		if item == "" {
			return "", groupErr("exclude-type cannot contain empty entries.", "Use valid outbound types separated by '|', e.g. direct|reject.")
		}
		if _, ok := outboundSchemaByType[item]; !ok {
			return "", groupErr(fmt.Sprintf("Unsupported exclude-type %q.", item), "Choose from: "+strings.Join(supportedOutboundTypes, ", ")+".")
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return strings.Join(out, "|"), nil
}

func ExcludeTypeSet(raw string) map[string]struct{} {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	set := map[string]struct{}{}
	for _, p := range strings.Split(trimmed, "|") {
		if item := strings.ToLower(strings.TrimSpace(p)); item != "" {
			set[item] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

func MatchDynamicGroupOutbounds(outbounds []DynamicOutbound, excludeType string) []string {
	excluded := ExcludeTypeSet(excludeType)
	out := make([]string, 0, len(outbounds))
	for _, ob := range outbounds {
		if !ob.Enabled {
			continue
		}
		if len(excluded) > 0 {
			if _, skip := excluded[strings.ToLower(strings.TrimSpace(ob.Type))]; skip {
				continue
			}
		}
		out = append(out, ob.Name)
	}
	slices.Sort(out)
	return out
}

func groupErr(msg, hint string) error {
	return errs.New(errs.CodeValidationError, msg, hint, nil)
}

func ValidateRouteName(kind, name string) error {
	if name == "" {
		return groupErr(kind+" name is required.", "Enter a short unique name.")
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return groupErr(kind+" name cannot be '.' or '..' or contain slashes.", "Use a simple name without path separators.")
	}
	if hasControlChar(name) || strings.Contains(name, ",") {
		return groupErr(kind+" name cannot contain commas, control characters, or line breaks.", "Use a single-line name without commas.")
	}
	if IsReservedProxyName(name) {
		return errs.New(errs.CodeConflict, fmt.Sprintf("%q is a reserved built-in name.", name), "DIRECT, REJECT, REJECT-DROP, COMPATIBLE, PASS, and GLOBAL are reserved.", nil)
	}
	return nil
}

func isNonNegative(p *int) bool { return p == nil || *p >= 0 }

func NormalizeAndValidateProxyGroup(spec ProxyGroupSpec, refs GroupRefs) (ProxyGroupSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	if err := ValidateRouteName("Proxy group", spec.Name); err != nil {
		return ProxyGroupSpec{}, err
	}
	spec.Type = strings.ToLower(strings.TrimSpace(spec.Type))
	if !slices.Contains(groupTypes, spec.Type) {
		return ProxyGroupSpec{}, groupErr(fmt.Sprintf("Unsupported proxy group type %q.", spec.Type), "Choose select, url-test, fallback, or load-balance.")
	}

	if !spec.IncludeAllProxies {
		spec.ExcludeType = ""
	} else {
		normExclude, err := NormalizeExcludeType(spec.ExcludeType)
		if err != nil {
			return ProxyGroupSpec{}, err
		}
		spec.ExcludeType = normExclude
	}

	if len(spec.Proxies) == 0 && !spec.IncludeAllProxies {
		return ProxyGroupSpec{}, groupErr("A proxy group needs at least one member.", "Add DIRECT, REJECT, an outbound, or another group, or enable include-all-proxies.")
	}
	if len(spec.Proxies) > MaxProxyGroupMembers {
		return ProxyGroupSpec{}, groupErr(fmt.Sprintf("At most %d members are supported.", MaxProxyGroupMembers), "Remove unused members.")
	}
	members := make([]string, 0, len(spec.Proxies))
	seen := make(map[string]struct{}, len(spec.Proxies))
	for _, m := range spec.Proxies {
		m = strings.TrimSpace(m)
		if strings.EqualFold(m, spec.Name) {
			return ProxyGroupSpec{}, errs.New(errs.CodeConflict, fmt.Sprintf("Group %q cannot contain itself.", spec.Name), "Remove the self reference.", nil)
		}
		if _, dup := seen[m]; dup {
			return ProxyGroupSpec{}, groupErr(fmt.Sprintf("Member %q is listed more than once.", m), "Keep each member once.")
		}
		seen[m] = struct{}{}
		if !IsBuiltInRouteTarget(m) {
			_, isOut := refs.Outbounds[m]
			_, isGroup := refs.Groups[m]
			if !isOut && !isGroup {
				return ProxyGroupSpec{}, groupErr(fmt.Sprintf("Member %q is unknown or disabled.", m), "Pick DIRECT, REJECT, an enabled outbound, or an existing group (exact case match).")
			}
		}
		members = append(members, m)
	}
	spec.Proxies = members

	if err := normalizeGroupOptions(&spec, refs); err != nil {
		return ProxyGroupSpec{}, err
	}
	if cycle := findGroupCycle(spec, refs.Groups); cycle != nil {
		return ProxyGroupSpec{}, errs.New(
			errs.CodeConflict,
			fmt.Sprintf("Proxy group reference cycle: %s.", strings.Join(cycle, " -> ")),
			"Remove one of the group references to break the loop.",
			nil,
		)
	}
	return spec, nil
}

func normalizeGroupOptions(spec *ProxyGroupSpec, refs GroupRefs) error {
	o := &spec.ProxyGroupOptions
	probing := spec.Type != GroupSelect

	o.DefaultSelected = strings.TrimSpace(o.DefaultSelected)
	if o.DefaultSelected != "" {
		if spec.Type != GroupSelect {
			return groupErr("default-selected is only valid on select groups.", "Clear the default selection.")
		}
		inExplicit := slices.Contains(spec.Proxies, o.DefaultSelected)
		if !inExplicit {
			if !o.IncludeAllProxies {
				return groupErr(fmt.Sprintf("Default selection %q is not a member of this group.", o.DefaultSelected), "Pick one of the group members.")
			}
			if _, ok := refs.Outbounds[o.DefaultSelected]; !ok {
				return groupErr(fmt.Sprintf("Default selection %q is not a member of this group.", o.DefaultSelected), "Pick an explicit member or an enabled outbound.")
			}
			if excluded := ExcludeTypeSet(o.ExcludeType); len(excluded) > 0 && refs.OutboundTypes != nil {
				if typ, hasType := refs.OutboundTypes[o.DefaultSelected]; hasType {
					if _, skip := excluded[strings.ToLower(strings.TrimSpace(typ))]; skip {
						return groupErr(fmt.Sprintf("Default selection %q is excluded by exclude-type.", o.DefaultSelected), "Pick a non-excluded outbound or remove its type from exclude-type.")
					}
				}
			}
		}
	}

	if o.Tolerance != nil {
		if spec.Type != GroupURLTest {
			return groupErr("tolerance is only valid on url-test groups.", "Clear the tolerance.")
		}
		if *o.Tolerance < 0 {
			return groupErr("Tolerance must be zero or a positive number of milliseconds.", "Use 0 or more.")
		}
	}

	if !probing {
		if o.Strategy != "" || o.HashKey != "" || o.URL != "" || o.Interval != nil || o.Lazy != nil ||
			o.Timeout != nil || o.MaxFailedTimes != nil || o.ExpectedStatus != "" {
			return groupErr("Health-check and balancing fields are not valid on select groups.", "Clear the health-check fields.")
		}
		return nil
	}

	o.Strategy = strings.ToLower(strings.TrimSpace(o.Strategy))
	o.HashKey = strings.ToLower(strings.TrimSpace(o.HashKey))
	if spec.Type == GroupLoadBalance {
		if o.Strategy == "" {
			o.Strategy = StrategyRoundRobin
		}
		if !slices.Contains(groupStrategys, o.Strategy) {
			return groupErr(fmt.Sprintf("Unsupported load-balance strategy %q.", o.Strategy), "Use round-robin, consistent-hashing, or sticky-sessions.")
		}
		if o.HashKey != "" && o.HashKey != HashKeyInUser {
			return groupErr(fmt.Sprintf("Unsupported hash key %q.", o.HashKey), "Leave empty or use in-user.")
		}
		if o.HashKey != "" && o.Strategy == StrategyRoundRobin {
			return groupErr("round-robin does not hash, so hash-key is not allowed.", "Clear the hash key or choose consistent-hashing or sticky-sessions.")
		}
	} else if o.Strategy != "" || o.HashKey != "" {
		return groupErr("strategy and hash-key are only valid on load-balance groups.", "Clear the balancing fields.")
	}

	o.URL = strings.TrimSpace(o.URL)
	if o.URL == "" {
		o.URL = DefaultProbeURL
	}
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || hasControlChar(o.URL) {
		return groupErr("Health-check URL must be a valid http or https URL.", "Example: "+DefaultProbeURL)
	}
	if o.Interval == nil {
		v := DefaultProbeInterval
		o.Interval = &v
	}
	if o.Lazy == nil {
		v := true
		o.Lazy = &v
	}
	for label, p := range map[string]*int{"Interval": o.Interval, "Timeout": o.Timeout, "Max failed times": o.MaxFailedTimes} {
		if !isNonNegative(p) {
			return groupErr(label+" must be zero or a positive number.", "Use 0 or more.")
		}
	}
	o.ExpectedStatus = strings.TrimSpace(o.ExpectedStatus)
	if err := validateExpectedStatus(o.ExpectedStatus); err != nil {
		return err
	}
	return nil
}

func validateExpectedStatus(raw string) error {
	if raw == "" || raw == "*" {
		return nil
	}
	if !expectedStatusRe.MatchString(raw) {
		return groupErr(fmt.Sprintf("Invalid expected status %q.", raw), "Use * or codes/ranges such as 200/302/400-503.")
	}
	for _, part := range strings.Split(raw, "/") {
		loStr, hiStr, isRange := strings.Cut(part, "-")
		lo, err := strconv.Atoi(loStr)
		if err != nil || lo < 100 || lo > 599 {
			return groupErr(fmt.Sprintf("Expected status code %q must be between 100 and 599.", loStr), "Use valid HTTP status codes such as 200 or 204-299.")
		}
		if isRange {
			hi, err := strconv.Atoi(hiStr)
			if err != nil || hi < 100 || hi > 599 {
				return groupErr(fmt.Sprintf("Expected status code %q must be between 100 and 599.", hiStr), "Use valid HTTP status codes such as 200 or 204-299.")
			}
			if lo > hi {
				return groupErr(fmt.Sprintf("Expected status range %q is inverted.", part), "Put the smaller status code first, e.g. 200-299.")
			}
		}
	}
	return nil
}

func findGroupCycle(spec ProxyGroupSpec, others map[string][]string) []string {
	graph := make(map[string][]string, len(others)+1)
	for k, v := range others {
		graph[k] = v
	}
	graph[spec.Name] = spec.Proxies

	const (
		visiting = 1
		done     = 2
	)
	state := map[string]int{}
	var path []string
	var walk func(n string) []string
	walk = func(n string) []string {
		members, isGroup := graph[n]
		if !isGroup {
			return nil
		}
		switch state[n] {
		case visiting:
			i := slices.Index(path, n)
			return append(slices.Clone(path[i:]), n)
		case done:
			return nil
		}
		state[n] = visiting
		path = append(path, n)
		for _, m := range members {
			if c := walk(m); c != nil {
				return c
			}
		}
		path = path[:len(path)-1]
		state[n] = done
		return nil
	}
	return walk(spec.Name)
}

func CompileProxyGroup(spec ProxyGroupSpec) map[string]any {
	m := map[string]any{
		"name": spec.Name,
		"type": spec.Type,
	}
	if len(spec.Proxies) > 0 {
		m["proxies"] = slices.Clone(spec.Proxies)
	}
	o := spec.ProxyGroupOptions
	if o.IncludeAllProxies {
		m["include-all-proxies"] = true
		if o.ExcludeType != "" {
			m["exclude-type"] = o.ExcludeType
		}
	}
	if o.DisableUDP {
		m["disable-udp"] = true
	}
	if o.DefaultSelected != "" {
		m["default-selected"] = o.DefaultSelected
	}
	if o.Tolerance != nil {
		m["tolerance"] = *o.Tolerance
	}
	if o.Strategy != "" {
		m["strategy"] = o.Strategy
	}
	if o.HashKey != "" {
		m["hash-key"] = o.HashKey
	}
	if o.URL != "" {
		m["url"] = o.URL
	}
	if o.Interval != nil {
		m["interval"] = *o.Interval
	}
	if o.Lazy != nil {
		m["lazy"] = *o.Lazy
	}
	if o.Timeout != nil {
		m["timeout"] = *o.Timeout
	}
	if o.MaxFailedTimes != nil {
		m["max-failed-times"] = *o.MaxFailedTimes
	}
	if o.ExpectedStatus != "" {
		m["expected-status"] = o.ExpectedStatus
	}
	return m
}
