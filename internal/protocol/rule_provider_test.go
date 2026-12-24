package protocol

import (
	"testing"
)

func TestRuleProviderValidationAndCompile(t *testing.T) {
	targets := map[string]struct{}{"Proxy": {}}

	hp, err := NormalizeAndValidateRuleProvider(RuleProviderSpec{
		Name:            "cn_domain",
		Type:            RuleProviderTypeHTTP,
		Behavior:        RuleProviderBehaviorDomain,
		Format:          RuleProviderFormatMRS,
		URL:             "https://example.com/cn.mrs",
		IntervalSeconds: 86400,
		Proxy:           "DIRECT",
		Enabled:         true,
	}, targets)
	if err != nil {
		t.Fatalf("expected valid http mrs provider, got %v", err)
	}
	if hp.Path != "rule_providers/cn_domain.mrs" {
		t.Fatalf("unexpected auto path: %q", hp.Path)
	}
	if hp.SizeLimit != DefaultRuleProviderSizeLimit {
		t.Fatalf("expected default size_limit=%d, got %d", DefaultRuleProviderSizeLimit, hp.SizeLimit)
	}

	ip, err := NormalizeAndValidateRuleProvider(RuleProviderSpec{
		Name:     "local_inline",
		Type:     RuleProviderTypeInline,
		Behavior: RuleProviderBehaviorDomain,
		Format:   RuleProviderFormatYAML,
		Payload:  "\n .example.com \n\n  .github.com\n",
		Enabled:  true,
	}, targets)
	if err != nil {
		t.Fatalf("expected valid inline provider, got %v", err)
	}
	compiled := CompileRuleProviders([]RuleProviderSpec{hp, ip})
	if len(compiled) != 2 {
		t.Fatalf("expected 2 compiled providers, got %d", len(compiled))
	}
	lines, ok := compiled["local_inline"]["payload"].([]string)
	if !ok || len(lines) != 2 || lines[0] != ".example.com" || lines[1] != ".github.com" {
		t.Fatalf("unexpected inline payload: %#v", compiled["local_inline"]["payload"])
	}

	badCases := []struct {
		name string
		spec RuleProviderSpec
	}{
		{
			name: "mrs with classical behavior",
			spec: RuleProviderSpec{Name: "bad_mrs", Type: "http", Behavior: "classical", Format: "mrs", URL: "https://example.com/a.mrs", Enabled: true},
		},
		{
			name: "path traversal dotdot",
			spec: RuleProviderSpec{Name: "bad_path1", Type: "file", Behavior: "domain", Format: "yaml", Path: "rule_providers/../secret.yaml", Enabled: true},
		},
		{
			name: "absolute path",
			spec: RuleProviderSpec{Name: "bad_path2", Type: "file", Behavior: "domain", Format: "yaml", Path: "/etc/passwd", Enabled: true},
		},
		{
			name: "outside rule_providers prefix",
			spec: RuleProviderSpec{Name: "bad_path3", Type: "file", Behavior: "domain", Format: "yaml", Path: "other/list.yaml", Enabled: true},
		},
		{
			name: "file url scheme",
			spec: RuleProviderSpec{Name: "bad_url1", Type: "http", Behavior: "domain", Format: "yaml", URL: "file:///etc/passwd", Enabled: true},
		},
		{
			name: "gopher url scheme",
			spec: RuleProviderSpec{Name: "bad_url2", Type: "http", Behavior: "domain", Format: "yaml", URL: "gopher://127.0.0.1:70/_x", Enabled: true},
		},
		{
			name: "inline empty payload",
			spec: RuleProviderSpec{Name: "bad_inline", Type: "inline", Behavior: "domain", Format: "yaml", Payload: "   \n  \n", Enabled: true},
		},
		{
			name: "unknown proxy",
			spec: RuleProviderSpec{Name: "bad_proxy", Type: "http", Behavior: "domain", Format: "yaml", URL: "https://example.com/a.yaml", Proxy: "NoSuchProxy", Enabled: true},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAndValidateRuleProvider(tc.spec, targets); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	refs := RuleRefs{
		Outbounds: map[string]struct{}{"Proxy": {}},
		Providers: map[string]struct{}{"cn_domain": {}},
	}
	norm, err := NormalizeAndValidateRules([]RuleSpec{
		{Enabled: true, Type: RuleRuleSet, Payload: "cn_domain", Outbound: "Proxy", NoResolve: true},
	}, refs)
	if err != nil {
		t.Fatalf("expected valid RULE-SET rule, got %v", err)
	}
	if got := CompileRule(norm[0]); got != "RULE-SET,cn_domain,Proxy,no-resolve" {
		t.Fatalf("unexpected compiled RULE-SET: %q", got)
	}
	if _, err := NormalizeAndValidateRules([]RuleSpec{
		{Enabled: true, Type: RuleRuleSet, Payload: "missing_provider", Outbound: "DIRECT"},
	}, refs); err == nil {
		t.Fatal("expected unknown provider RULE-SET to fail validation")
	}
}

func TestRuleProviderRejectsHTTPAndSSRF(t *testing.T) {
	badURLs := []string{
		"http://example.com/rules.yaml",
		"https://127.0.0.1/rules.yaml",
		"https://[::1]/rules.yaml",
		"https://localhost/rules.yaml",
		"https://foo.localhost/rules.yaml",
		"https://10.0.0.1/rules.yaml",
		"https://172.16.0.1/rules.yaml",
		"https://192.168.1.1/rules.yaml",
		"https://169.254.169.254/latest/meta-data/",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://[fe80::1]/rules.yaml",
		"https://[fc00::1]/rules.yaml",
		"https://0.0.0.0/rules.yaml",
	}
	for _, u := range badURLs {
		_, err := NormalizeAndValidateRuleProvider(RuleProviderSpec{
			Name:     "test_ssrf",
			Type:     RuleProviderTypeHTTP,
			Behavior: RuleProviderBehaviorDomain,
			Format:   RuleProviderFormatYAML,
			URL:      u,
			Enabled:  true,
		}, nil)
		if err == nil {
			t.Fatalf("expected URL %q to be rejected (HTTPS/SSRF policy)", u)
		}
	}

	got, err := NormalizeAndValidateRuleProvider(RuleProviderSpec{
		Name:     "test_ok",
		Type:     RuleProviderTypeHTTP,
		Behavior: RuleProviderBehaviorDomain,
		Format:   RuleProviderFormatYAML,
		URL:      "https://example.com/rules.yaml",
		Enabled:  true,
	}, nil)
	if err != nil {
		t.Fatalf("expected public HTTPS URL allowed, got %v", err)
	}
	if got.URL != "https://example.com/rules.yaml" {
		t.Fatalf("unexpected URL: %q", got.URL)
	}
}
