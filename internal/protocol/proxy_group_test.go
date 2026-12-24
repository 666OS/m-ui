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
