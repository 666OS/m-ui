package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/web"
)

func TestEmbeddedSPAFallbackIsolation(t *testing.T) {
	base := t.TempDir()
	paths := config.DefaultPaths(filepath.Join(base, "data"), filepath.Join(base, "run"), "mihomo")
	_ = paths.EnsureDirs()
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app := service.NewApp(st, paths, mihomo.NewPipeline(paths, fakeValidator{}, &fakeController{}), &fakeController{})
	staticFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}
	ts := httptest.NewServer(NewServer(app, staticFS))
	defer ts.Close()

	for _, spaPath := range []string{"/", "/inbounds", "/users/123"} {
		res, err := http.Get(ts.URL + spaPath)
		if err != nil {
			t.Fatalf("GET %s failed: %v", spaPath, err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `<div id="root"></div>`) {
			t.Fatalf("expected SPA index.html for %s, got status=%d body=%q", spaPath, res.StatusCode, string(body))
		}
	}

	for _, apiPath := range []string{"/api/unknown", "/sub/missing-token"} {
		res, err := http.Get(ts.URL + apiPath)
		if err != nil {
			t.Fatalf("GET %s failed: %v", apiPath, err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode == http.StatusOK || strings.Contains(string(body), `<div id="root"></div>`) {
			t.Fatalf("expected backend error for %s, got status=%d body=%q", apiPath, res.StatusCode, string(body))
		}
	}
}

func TestAcceptEncodingHasQValues(t *testing.T) {
	cases := []struct {
		header string
		token  string
		want   bool
	}{
		{"br, gzip", "br", true},
		{"br;q=0", "br", false},
		{"br;q=0.0", "br", false},
		{"gzip;q=0.000, br;q=0.5", "gzip", false},
		{"gzip;q=0.000, br;q=0.5", "br", true},
		{"br;q=bad", "br", false},
	}
	for _, tc := range cases {
		if got := acceptEncodingHas(tc.header, tc.token); got != tc.want {
			t.Fatalf("acceptEncodingHas(%q, %q) = %v, want %v", tc.header, tc.token, got, tc.want)
		}
	}
}
