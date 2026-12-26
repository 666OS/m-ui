package protocol

import (
	"errors"
	"net/url"
	"path"
	"testing"

	"github.com/666OS/m-ui/internal/errs"
)

func wantErrCode(t *testing.T, label string, err error, code string) {
	t.Helper()
	var ae *errs.AppError
	if !errors.As(err, &ae) || ae.Code != code {
		t.Fatalf("%s: expected %s, got %v", label, code, err)
	}
}

func TestValidateRouteNameRejectsPathTraversal(t *testing.T) {
	bad := []string{
		"",
		".",
		"..",
		"a/b",
		"/leading",
		"trailing/",
		`a\b`,
		`..\etc`,
		"a,b",
		"a\nb",
	}
	for _, name := range bad {
		wantErrCode(t, name, ValidateRouteName("Proxy group", name), errs.CodeValidationError)
	}

	good := []string{"Proxy", "hk-01", "node.example", "us..west", "a b", "中文组"}
	for _, name := range good {
		if err := ValidateRouteName("Proxy group", name); err != nil {
			t.Fatalf("unexpected error for %q: %v", name, err)
		}
		cleaned := path.Clean("/proxies/" + url.PathEscape(name))
		if cleaned == "/proxies" || cleaned == "/" {
			t.Fatalf("valid name %q resolved to unsafe path %q", name, cleaned)
		}
	}
}

func TestProxyGroupSelfRefCaseInsensitiveAndExpectedStatusBounds(t *testing.T) {
	refs := GroupRefs{
		Outbounds: map[string]struct{}{"out-a": {}},
		Groups:    map[string][]string{},
	}

	_, err := NormalizeAndValidateProxyGroup(ProxyGroupSpec{
		Name:    "SelfGroup",
		Type:    GroupSelect,
		Proxies: []string{"selfgroup"},
	}, refs)
	wantErrCode(t, "case-insensitive self-ref", err, errs.CodeConflict)

	badStatuses := []string{"099", "600", "200-600", "050-200", "300-200", "200/404-400"}
	for _, s := range badStatuses {
		_, err := NormalizeAndValidateProxyGroup(ProxyGroupSpec{
			Name:    "hc",
			Type:    GroupFallback,
			Proxies: []string{"out-a"},
			ProxyGroupOptions: ProxyGroupOptions{
				ExpectedStatus: s,
			},
		}, refs)
		wantErrCode(t, "expected-status "+s, err, errs.CodeValidationError)
	}

	goodStatuses := []string{"*", "200", "200/204", "100-599", "200-299/302/404-404"}
	for _, s := range goodStatuses {
		_, err := NormalizeAndValidateProxyGroup(ProxyGroupSpec{
			Name:    "hc",
			Type:    GroupFallback,
			Proxies: []string{"out-a"},
			ProxyGroupOptions: ProxyGroupOptions{
				ExpectedStatus: s,
			},
		}, refs)
		if err != nil {
			t.Fatalf("expected valid expected-status %q, got %v", s, err)
		}
	}
}

func TestProxyGroupIncludeAllProxiesAndExcludeType(t *testing.T) {
	refs := GroupRefs{
		Outbounds: map[string]struct{}{
			"out-1": {},
			"out-2": {},
		},
		OutboundTypes: map[string]string{
			"out-1": OutboundSocks5,
			"out-2": OutboundDirect,
		},
		Groups: map[string][]string{},
	}

	// All 4 group types allow empty proxies when include_all_proxies is true.
	for _, gt := range SupportedProxyGroupTypes() {
		spec, err := NormalizeAndValidateProxyGroup(ProxyGroupSpec{
			Name:    "grp-" + gt,
			Type:    gt,
			Proxies: nil,
			ProxyGroupOptions: ProxyGroupOptions{
				IncludeAllProxies: true,
				ExcludeType:       " DIRECT | reject | direct ",
			},
		}, refs)
		if err != nil {
			t.Fatalf("%s with include_all_proxies failed: %v", gt, err)
		}
		if spec.ExcludeType != "direct|reject" {
			t.Fatalf("expected normalized exclude_type 'direct|reject', got %q", spec.ExcludeType)
		}
		compiled := CompileProxyGroup(spec)
		if _, hasProxies := compiled["proxies"]; hasProxies {
			t.Fatalf("%s: expected empty proxies omitted from compiled YAML, got %+v", gt, compiled)
		}
		if compiled["include-all-proxies"] != true || compiled["exclude-type"] != "direct|reject" {
			t.Fatalf("%s: unexpected compiled dynamic fields: %+v", gt, compiled)
		}
	}

	// When include_all_proxies is false, exclude_type is cleared and empty proxies rejected.
	normOff, err := NormalizeAndValidateProxyGroup(ProxyGroupSpec{
		Name:    "grp-off",
		Type:    GroupSelect,
		Proxies: []string{"out-1"},
		ProxyGroupOptions: ProxyGroupOptions{
			IncludeAllProxies: false,
			ExcludeType:       "direct",
		},
	}, refs)
	if err != nil || normOff.ExcludeType != "" {
		t.Fatalf("expected exclude_type cleared when include_all_proxies=false, got %q err=%v", normOff.ExcludeType, err)
	}
	_, err = NormalizeAndValidateProxyGroup(ProxyGroupSpec{
		Name:    "grp-empty",
		Type:    GroupSelect,
		Proxies: nil,
	}, refs)
	wantErrCode(t, "empty proxies without include_all_proxies", err, errs.CodeValidationError)

	// Invalid exclude_type rejected.
	for _, bad := range []string{"direct||reject", "direct|", "|reject", "direct.*", "unknown", "ss", "direct\nreject"} {
		_, err := NormalizeAndValidateProxyGroup(ProxyGroupSpec{
			Name:    "grp-bad",
			Type:    GroupSelect,
			Proxies: nil,
			ProxyGroupOptions: ProxyGroupOptions{
				IncludeAllProxies: true,
				ExcludeType:       bad,
			},
		}, refs)
		wantErrCode(t, "bad exclude_type "+bad, err, errs.CodeValidationError)
	}

	// default_selected accepts dynamic matching outbound, rejects excluded or unknown.
	_, err = NormalizeAndValidateProxyGroup(ProxyGroupSpec{
		Name: "grp-def-ok", Type: GroupSelect,
		ProxyGroupOptions: ProxyGroupOptions{IncludeAllProxies: true, ExcludeType: "direct", DefaultSelected: "out-1"},
	}, refs)
	if err != nil {
		t.Fatalf("expected dynamic default_selected accepted, got %v", err)
	}
	_, err = NormalizeAndValidateProxyGroup(ProxyGroupSpec{
		Name: "grp-def-excl", Type: GroupSelect,
		ProxyGroupOptions: ProxyGroupOptions{IncludeAllProxies: true, ExcludeType: "direct", DefaultSelected: "out-2"},
	}, refs)
	wantErrCode(t, "excluded default_selected", err, errs.CodeValidationError)
	_, err = NormalizeAndValidateProxyGroup(ProxyGroupSpec{
		Name: "grp-def-miss", Type: GroupSelect,
		ProxyGroupOptions: ProxyGroupOptions{IncludeAllProxies: true, DefaultSelected: "missing"},
	}, refs)
	wantErrCode(t, "missing default_selected", err, errs.CodeValidationError)

	// Pure matcher filters disabled and excluded types, sorted by name.
	matched := MatchDynamicGroupOutbounds([]DynamicOutbound{
		{Name: "out-c", Type: "socks5", Enabled: true},
		{Name: "out-b", Type: "direct", Enabled: true},
		{Name: "out-d", Type: "http", Enabled: false},
		{Name: "out-a", Type: "trojan", Enabled: true},
	}, "DIRECT|reject")
	if len(matched) != 2 || matched[0] != "out-a" || matched[1] != "out-c" {
		t.Fatalf("unexpected MatchDynamicGroupOutbounds: %+v", matched)
	}
}
