package protocol

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	RuleProviderTypeHTTP   = "http"
	RuleProviderTypeFile   = "file"
	RuleProviderTypeInline = "inline"

	RuleProviderBehaviorDomain    = "domain"
	RuleProviderBehaviorIPCIDR    = "ipcidr"
	RuleProviderBehaviorClassical = "classical"

	RuleProviderFormatYAML = "yaml"
	RuleProviderFormatText = "text"
	RuleProviderFormatMRS  = "mrs"

	DefaultRuleProviderInterval  = 86400
	DefaultRuleProviderSizeLimit = 16 << 20
	RuleProvidersDirPrefix       = "rule_providers/"
)

type RuleProviderSpec struct {
	Name            string
	Type            string
	Behavior        string
	Format          string
	URL             string
	Path            string
	IntervalSeconds int
	Proxy           string
	SizeLimit       int64
	Payload         string
	Enabled         bool
}

func isValidProviderName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return name != "." && name != ".."
}

func validateRuleProviderPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if hasControlChar(p) || strings.Contains(p, `\`) {
		return "", ruleErr("Provider path contains invalid characters.", "Use a relative path inside rule_providers/.")
	}
	if strings.HasPrefix(p, "/") {
		return "", ruleErr("Provider path must be relative.", "Use a relative path inside rule_providers/, e.g. rule_providers/cn.yaml.")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", ruleErr("Provider path cannot contain '..'.", "Keep provider files strictly inside rule_providers/.")
		}
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, RuleProvidersDirPrefix) || cleaned == "rule_providers" {
		return "", ruleErr(
			fmt.Sprintf("Provider path %q must be inside %s.", raw, RuleProvidersDirPrefix),
			"Prefix the path with rule_providers/ (for example rule_providers/list.yaml).",
		)
	}
	return cleaned, nil
}

func ParseRuleProviderPayload(raw string) []string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func NormalizeAndValidateRuleProvider(spec RuleProviderSpec, enabledTargets map[string]struct{}) (RuleProviderSpec, error) {
	name := strings.TrimSpace(spec.Name)
	if !isValidProviderName(name) {
		return RuleProviderSpec{}, ruleErr(
			fmt.Sprintf("Invalid provider name %q.", spec.Name),
			"Use 1-64 ASCII characters: letters, digits, '-', '_', or '.'.",
		)
	}

	pType := strings.ToLower(strings.TrimSpace(spec.Type))
	switch pType {
	case RuleProviderTypeHTTP, RuleProviderTypeFile, RuleProviderTypeInline:
	default:
		return RuleProviderSpec{}, ruleErr(fmt.Sprintf("Unsupported provider type %q.", spec.Type), "Use http, file, or inline.")
	}

	behavior := strings.ToLower(strings.TrimSpace(spec.Behavior))
	switch behavior {
	case RuleProviderBehaviorDomain, RuleProviderBehaviorIPCIDR, RuleProviderBehaviorClassical:
	default:
		return RuleProviderSpec{}, ruleErr(fmt.Sprintf("Unsupported provider behavior %q.", spec.Behavior), "Use domain, ipcidr, or classical.")
	}

	format := strings.ToLower(strings.TrimSpace(spec.Format))
	if format == "" {
		format = RuleProviderFormatYAML
	}
	switch format {
	case RuleProviderFormatYAML, RuleProviderFormatText, RuleProviderFormatMRS:
	default:
		return RuleProviderSpec{}, ruleErr(fmt.Sprintf("Unsupported provider format %q.", spec.Format), "Use yaml, text, or mrs.")
	}
	if format == RuleProviderFormatMRS && behavior == RuleProviderBehaviorClassical {
		return RuleProviderSpec{}, ruleErr(
			"Format mrs only supports behavior domain or ipcidr.",
			"Switch behavior to domain/ipcidr or change format to yaml/text.",
		)
	}

	if spec.IntervalSeconds < 0 {
		return RuleProviderSpec{}, ruleErr("interval_seconds must be >= 0.", "Use 0 to disable periodic updates or a positive value like 86400.")
	}
	if spec.SizeLimit < 0 {
		return RuleProviderSpec{}, ruleErr("size_limit must be >= 0.", "Use 0 to apply the default 16 MiB cap or a positive byte limit.")
	}

	proxy := strings.TrimSpace(spec.Proxy)
	if proxy != "" {
		validated, err := ValidateRuleOutbound(proxy, enabledTargets)
		if err != nil {
			return RuleProviderSpec{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("Provider proxy %q is invalid.", proxy),
				"Leave proxy empty or select DIRECT, REJECT, an enabled outbound, or a proxy group.",
				err,
			)
		}
		proxy = validated
	}

	out := RuleProviderSpec{
		Name:            name,
		Type:            pType,
		Behavior:        behavior,
		Format:          format,
		IntervalSeconds: spec.IntervalSeconds,
		Proxy:           proxy,
		SizeLimit:       spec.SizeLimit,
		Enabled:         spec.Enabled,
	}

	switch pType {
	case RuleProviderTypeHTTP:
		rawURL := strings.TrimSpace(spec.URL)
		if err := validateRuleProviderHTTPURL(rawURL); err != nil {
			return RuleProviderSpec{}, err
		}
		out.URL = rawURL
		p, err := validateRuleProviderPath(spec.Path)
		if err != nil {
			return RuleProviderSpec{}, err
		}
		if p == "" {
			p = RuleProvidersDirPrefix + name + "." + format
		}
		out.Path = p
		if out.SizeLimit == 0 {
			out.SizeLimit = DefaultRuleProviderSizeLimit
		}
	case RuleProviderTypeFile:
		p, err := validateRuleProviderPath(spec.Path)
		if err != nil {
			return RuleProviderSpec{}, err
		}
		if p == "" {
			return RuleProviderSpec{}, ruleErr(
				"Provider path is required for type=file.",
				"Set a relative path inside rule_providers/, e.g. rule_providers/custom.yaml.",
			)
		}
		out.Path = p
		out.SizeLimit = 0
	case RuleProviderTypeInline:
		lines := ParseRuleProviderPayload(spec.Payload)
		if len(lines) == 0 {
			return RuleProviderSpec{}, ruleErr(
				"Inline provider requires at least one payload line.",
				"Enter one rule entry per line matching the selected behavior.",
			)
		}
		out.Payload = strings.Join(lines, "\n")
		out.Path = ""
		out.SizeLimit = 0
		out.IntervalSeconds = 0
	}

	return out, nil
}

var blockedRuleProviderPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func validateRuleProviderHTTPURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return ruleErr(
			fmt.Sprintf("Invalid HTTP provider URL %q: only https:// URLs are allowed.", rawURL),
			"Provide a public https:// URL (plaintext http:// is blocked).",
		)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return ruleErr(
			fmt.Sprintf("Invalid HTTP provider URL %q: missing host.", rawURL),
			"Provide a valid public https:// URL.",
		)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return ruleErr(
			fmt.Sprintf("Provider URL host %q is not allowed (SSRF protection).", host),
			"Use a public HTTPS hostname instead of loopback or metadata addresses.",
		)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return ruleErr(
				fmt.Sprintf("Provider URL address %q is not allowed (SSRF protection).", host),
				"Use a public HTTPS URL instead of loopback, private, or link-local IP addresses.",
			)
		}
		for _, pfx := range blockedRuleProviderPrefixes {
			if pfx.Contains(addr) {
				return ruleErr(
					fmt.Sprintf("Provider URL address %q is not allowed (SSRF protection).", host),
					"Use a public HTTPS URL instead of private, loopback, or metadata IP addresses.",
				)
			}
		}
	}
	return nil
}

func CompileRuleProviders(specs []RuleProviderSpec) map[string]map[string]any {
	out := make(map[string]map[string]any)
	for _, p := range specs {
		if !p.Enabled {
			continue
		}
		entry := map[string]any{
			"type":     p.Type,
			"behavior": p.Behavior,
		}
		if p.Format != "" {
			entry["format"] = p.Format
		}
		switch p.Type {
		case RuleProviderTypeHTTP:
			entry["url"] = p.URL
			if p.Path != "" {
				entry["path"] = p.Path
			}
			if p.IntervalSeconds > 0 {
				entry["interval"] = p.IntervalSeconds
			}
			if p.Proxy != "" {
				entry["proxy"] = p.Proxy
			}
			if p.SizeLimit > 0 {
				entry["size-limit"] = p.SizeLimit
			}
		case RuleProviderTypeFile:
			entry["path"] = p.Path
		case RuleProviderTypeInline:
			entry["payload"] = ParseRuleProviderPayload(p.Payload)
		}
		out[p.Name] = entry
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
