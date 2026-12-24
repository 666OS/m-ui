package mihomo

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestClientSelectProxyAndNowsOverUnixSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "mui")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotPath, gotBody string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.EscapedPath(), "/proxies/"):
			b, _ := io.ReadAll(r.Body)
			gotPath, gotBody = r.URL.EscapedPath(), string(b)
			if strings.Contains(gotPath, "missing") {
				http.Error(w, `{"message":"Selector not found"}`, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{
				"sel": map[string]any{"now": "out-b"},
				"lb":  map[string]any{"type": "LoadBalance"},
			}})
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	c := NewClient(sock)
	ctx := context.Background()
	if err := c.SelectProxy(ctx, "my group/1", "out-b"); err != nil {
		t.Fatalf("SelectProxy: %v", err)
	}
	mu.Lock()
	if gotPath != "/proxies/my%20group%2F1" || gotBody != `{"name":"out-b"}` {
		t.Fatalf("unexpected request %q %q", gotPath, gotBody)
	}
	mu.Unlock()
	if err := c.SelectProxy(ctx, "missing", "x"); err == nil {
		t.Fatal("expected error on 404")
	}
	nows, err := c.ProxyNows(ctx)
	if err != nil || len(nows) != 1 || nows["sel"] != "out-b" {
		t.Fatalf("ProxyNows: %v %v", nows, err)
	}
}
