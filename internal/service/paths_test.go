package service

import "testing"

func TestValidatePanelPathsRejectsUnsafePublicURL(t *testing.T) {
	badURLs := []string{
		"https://user:pass@sub.example.com",
		"https://sub.example.com?token=abc",
		"https://sub.example.com#frag",
		"https://sub.example.com/\nX-Evil: 1",
		"https://sub.example.com/with space",
		"ftp://sub.example.com",
	}
	for _, u := range badURLs {
		if _, err := ValidatePanelPaths("/panel/", "/sub/", u); err == nil {
			t.Fatalf("expected unsafe public_url %q to be rejected", u)
		}
	}

	pp, err := ValidatePanelPaths("/panel/", "/sub/", "https://sub.example.com/")
	if err != nil {
		t.Fatalf("expected valid public_url allowed, got %v", err)
	}
	if pp.PublicURL != "https://sub.example.com" {
		t.Fatalf("expected trailing slash trimmed, got %q", pp.PublicURL)
	}
}
