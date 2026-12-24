package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestPathsCLIShowSetAndConflict(t *testing.T) {
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "")

	code, _, _ := runCLI(t, dir, dir, "paths", "show")
	if code != exitBusinessErr {
		t.Fatalf("expected exit 1 on uninitialized DB, got %d", code)
	}
	if _, err := os.Stat(paths.DBPath); !os.IsNotExist(err) {
		t.Fatalf("paths show must not create database at %s", paths.DBPath)
	}

	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	app := service.NewApp(st, paths, nil, nil)
	if _, err := app.EnsurePanelPaths(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	code, env, _ := runCLI(t, dir, dir, "paths", "show")
	if code != exitOK {
		t.Fatalf("paths show failed: code=%d env=%#v", code, env)
	}
	data := env["data"].(map[string]any)
	wp := data["web_path"].(string)
	sp := data["sub_path"].(string)
	if wp == "" || wp == "/" || sp != "/sub/" {
		t.Fatalf("unexpected default paths: %#v", data)
	}

	code, _, _ = runCLI(t, dir, dir, "paths", "set", "--web-path", "/panel/", "--sub-path", "/panel/sub/")
	if code != exitBusinessErr {
		t.Fatalf("expected exit 1 on overlapping paths, got %d", code)
	}

	code, env, _ = runCLI(t, dir, dir, "paths", "set", "--web-path", "/admin-secret/", "--sub-path", "/feed/", "--public-url", "https://sub.example.com/")
	if code != exitOK {
		t.Fatalf("paths set failed: code=%d env=%#v", code, env)
	}
	saved := env["data"].(map[string]any)
	if saved["web_path"] != "/admin-secret/" || saved["sub_path"] != "/feed/" || saved["public_url"] != "https://sub.example.com" {
		t.Fatalf("unexpected saved paths: %#v", saved)
	}
}

func TestPathsCLIPanelURL(t *testing.T) {
	dir := t.TempDir()
	paths := config.DefaultPaths(dir, dir, "")
	st, err := store.Open(context.Background(), paths.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	app := service.NewApp(st, paths, nil, nil)
	pp, err := app.EnsurePanelPaths(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	webSuffix := strings.TrimSuffix(pp.WebPath, "/")
	defaultURL := "http://127.0.0.1:26660" + webSuffix

	for _, args := range [][]string{{"paths"}, {"paths", "show"}} {
		code, env, _ := runCLI(t, dir, dir, args...)
		if code != exitOK {
			t.Fatalf("%v failed: code=%d env=%#v", args, code, env)
		}
		data := env["data"].(map[string]any)
		if data["panel_url"] != defaultURL {
			t.Fatalf("%v: expected panel_url %q, got %#v", args, defaultURL, data["panel_url"])
		}
		if data["web_path"] != pp.WebPath {
			t.Fatalf("%v: expected web_path %q, got %#v", args, pp.WebPath, data["web_path"])
		}
	}

	variants := []struct {
		listen   string
		wantURL  string
		wantNote string
	}{
		{"0.0.0.0:26660", "http://<server-ip>:26660" + webSuffix, "listening on all interfaces"},
		{"[::]:26660", "http://<server-ip>:26660" + webSuffix, "listening on all interfaces"},
		{"[::1]:26660", "http://[::1]:26660" + webSuffix, ""},
		{"localhost:8080", "http://localhost:8080" + webSuffix, ""},
	}
	for _, tc := range variants {
		code, env, _ := runCLI(t, dir, dir, "paths", "show", "--listen", tc.listen)
		if code != exitOK {
			t.Fatalf("paths show --listen %s failed: code=%d env=%#v", tc.listen, code, env)
		}
		data := env["data"].(map[string]any)
		if data["panel_url"] != tc.wantURL {
			t.Fatalf("listen %s: expected panel_url %q, got %#v", tc.listen, tc.wantURL, data["panel_url"])
		}
		note, _ := data["panel_url_note"].(string)
		if tc.wantNote == "" && note != "" {
			t.Fatalf("listen %s: expected no note, got %q", tc.listen, note)
		}
		if tc.wantNote != "" && !strings.Contains(note, tc.wantNote) {
			t.Fatalf("listen %s: expected note containing %q, got %q", tc.listen, tc.wantNote, note)
		}
	}

	var stdout, stderr bytes.Buffer
	code := executeRoot([]string{"--data-dir", dir, "--socket-dir", dir, "paths", "show"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("text paths show failed: code=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "panel_url: "+defaultURL+"\n") || !strings.Contains(out, "web_path: "+pp.WebPath+"\n") {
		t.Fatalf("unexpected text paths output: %q", out)
	}

	stdout.Reset()
	stderr.Reset()
	code = executeRoot([]string{"--data-dir", dir, "--socket-dir", dir, "--listen", "0.0.0.0:26660", "paths"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("text paths failed: code=%d stderr=%s", code, stderr.String())
	}
	out = stdout.String()
	if !strings.Contains(out, "panel_url: http://<server-ip>:26660"+webSuffix+"\n") || !strings.Contains(out, "panel_url_note: ") {
		t.Fatalf("unexpected wildcard text output: %q", out)
	}
}
