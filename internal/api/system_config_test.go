package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os/exec"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
)

func TestSystemConfigAPIContract(t *testing.T) {
	ts, _, _, initPW := newTestServer(t)

	for _, method := range []string{http.MethodGet, http.MethodPut} {
		req, _ := http.NewRequest(method, ts.URL+"/api/system/config", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s /api/system/config expected 401, got %d", method, resp.StatusCode)
		}
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	resp, env := doJSON(t, ts, http.MethodGet, "/api/system/config", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/system/config: %d %+v", resp.StatusCode, env)
	}
	var cur service.SystemConfig
	if err := json.Unmarshal(env.Data, &cur); err != nil {
		t.Fatal(err)
	}
	if !cur.DNS.Enable || !cur.Sniffer.Enable || !cur.Sniffer.ParsePureIP || cur.Sniffer.ForceDNSMapping || cur.Sniffer.OverrideDestination {
		t.Fatalf("unexpected default DNS/Sniffer config: dns.enable=%v sniffer=%+v", cur.DNS.Enable, cur.Sniffer)
	}

	invalid := cur
	invalid.DNS.Enable = true
	invalid.DNS.Nameserver = []string{}
	resp, env = doJSON(t, ts, http.MethodPut, "/api/system/config", invalid, cookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty nameserver, got %d %+v", resp.StatusCode, env)
	}

	negCases := []struct {
		name string
		cfg  service.SystemConfig
	}{
		{
			name: "non-IP default-nameserver",
			cfg: service.SystemConfig{
				DNS: protocol.DNSConfig{
					Enable:            true,
					CacheAlgorithm:    "arc",
					DefaultNameserver: []string{"https://dns.google/dns-query"},
					Nameserver:        []string{"1.1.1.1"},
				},
				Sniffer: protocol.DefaultSnifferConfig(),
			},
		},
		{
			name: "geosite nameserver-policy key",
			cfg: service.SystemConfig{
				DNS: protocol.DNSConfig{
					Enable:           true,
					CacheAlgorithm:   "arc",
					Nameserver:       []string{"1.1.1.1"},
					NameserverPolicy: map[string][]string{"geosite:cn": {"223.5.5.5"}},
				},
				Sniffer: protocol.DefaultSnifferConfig(),
			},
		},
		{
			name: "invalid CIDR in skip-src-address",
			cfg: service.SystemConfig{
				DNS: protocol.DefaultDNSConfig(),
				Sniffer: protocol.SnifferConfig{
					Enable: true,
					Sniff: protocol.SniffProtocols{
						HTTP: protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"80"}},
					},
					SkipSrcAddress: []string{"10.0.0.1"},
				},
			},
		},
		{
			name: "sniffer enabled with all protocols disabled",
			cfg: service.SystemConfig{
				DNS: protocol.DefaultDNSConfig(),
				Sniffer: protocol.SnifferConfig{
					Enable: true,
					Sniff: protocol.SniffProtocols{
						HTTP: protocol.SniffProtocolConfig{Enabled: false, Ports: []string{}},
						TLS:  protocol.SniffProtocolConfig{Enabled: false, Ports: []string{}},
						QUIC: protocol.SniffProtocolConfig{Enabled: false, Ports: []string{}},
					},
				},
			},
		},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			resp, env = doJSON(t, ts, http.MethodPut, "/api/system/config", tc.cfg, cookie)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s: expected 400, got %d %+v", tc.name, resp.StatusCode, env)
			}
		})
	}

	valid := service.SystemConfig{
		DNS: protocol.DNSConfig{
			Enable:                true,
			IPv6:                  true,
			CacheAlgorithm:        "lru",
			RespectRules:          true,
			DefaultNameserver:     []string{"223.5.5.5"},
			Nameserver:            []string{"https://dns.google/dns-query"},
			ProxyServerNameserver: []string{"223.5.5.5"},
			NameserverPolicy:      map[string][]string{"+.cn": {"223.5.5.5"}},
		},
		Sniffer: protocol.SnifferConfig{
			Enable:              true,
			ForceDNSMapping:     true,
			ParsePureIP:         true,
			OverrideDestination: false,
			Sniff: protocol.SniffProtocols{
				HTTP: protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"80"}},
				TLS:  protocol.SniffProtocolConfig{Enabled: true, Ports: []string{"443"}},
				QUIC: protocol.SniffProtocolConfig{Enabled: false, Ports: []string{}},
			},
			SkipSrcAddress: []string{"10.0.0.0/8"},
		},
	}
	resp, env = doJSON(t, ts, http.MethodPut, "/api/system/config", valid, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/system/config valid: %d %+v", resp.StatusCode, env)
	}

	resp, env = doJSON(t, ts, http.MethodGet, "/api/system/config", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/system/config after save: %d %+v", resp.StatusCode, env)
	}
	var saved service.SystemConfig
	if err := json.Unmarshal(env.Data, &saved); err != nil {
		t.Fatal(err)
	}
	if !saved.DNS.Enable || !saved.Sniffer.Enable || saved.DNS.CacheAlgorithm != "lru" {
		t.Fatalf("unexpected persisted config: %+v", saved)
	}
}

func TestRenderedConfigAndValidateEndpoints(t *testing.T) {
	ts, _, ctrl, initPW := newTestServer(t)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/system/config/rendered"},
		{http.MethodPost, "/api/system/config/validate"},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s expected 401, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	cookie := loginAndChangePassword(t, ts, initPW)

	resp, env := doJSON(t, ts, http.MethodGet, "/api/system/config/rendered", nil, cookie)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when config.yaml missing, got %d %+v", resp.StatusCode, env)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing no-store/nosniff headers on rendered response: %v", resp.Header)
	}

	for _, bad := range []map[string]any{
		{"yaml": "mode: rule"},
		{"path": "/etc/passwd"},
		{"log_level": "info", "file": "/tmp/a.yaml"},
	} {
		resp, env = doJSON(t, ts, http.MethodPost, "/api/system/config/validate", bad, cookie)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for raw payload %v, got %d %+v", bad, resp.StatusCode, env)
		}
	}

	resp, env = doJSON(t, ts, http.MethodPost, "/api/system/apply", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/system/apply failed: %d %+v", resp.StatusCode, env)
	}
	reloadsBefore := ctrl.reloads.Load()

	resp, env = doJSON(t, ts, http.MethodGet, "/api/system/config/rendered", nil, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/system/config/rendered failed: %d %+v", resp.StatusCode, env)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing no-store/nosniff headers: %v", resp.Header)
	}
	var renderedBefore service.RenderedConfig
	if err := json.Unmarshal(env.Data, &renderedBefore); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(renderedBefore.YAML))
	if renderedBefore.SHA256 != hex.EncodeToString(sum[:]) || renderedBefore.UpdatedAt <= 0 {
		t.Fatalf("sha256/updated_at mismatch: %+v", renderedBefore)
	}

	invalidDrafts := []service.ValidateSystemConfigInput{
		{
			LogLevel: "invalid-level",
			IPv6:     true,
			DNS:      protocol.DefaultDNSConfig(),
			Sniffer:  protocol.DefaultSnifferConfig(),
		},
		{
			LogLevel: "info",
			IPv6:     true,
			DNS: protocol.DNSConfig{
				Enable:         true,
				CacheAlgorithm: "arc",
				Nameserver:     []string{},
			},
			Sniffer: protocol.DefaultSnifferConfig(),
		},
		{
			LogLevel: "info",
			IPv6:     true,
			DNS: protocol.DNSConfig{
				Enable:                true,
				CacheAlgorithm:        "arc",
				RespectRules:          true,
				Nameserver:            []string{"1.1.1.1"},
				ProxyServerNameserver: []string{},
			},
			Sniffer: protocol.DefaultSnifferConfig(),
		},
	}
	for _, draft := range invalidDrafts {
		resp, env = doJSON(t, ts, http.MethodPost, "/api/system/config/validate", draft, cookie)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 validation result for invalid draft, got %d %+v", resp.StatusCode, env)
		}
		var res mihomo.ValidateResult
		if err := json.Unmarshal(env.Data, &res); err != nil {
			t.Fatal(err)
		}
		if res.Valid || res.Output == "" {
			t.Fatalf("expected valid=false with output, got %+v", res)
		}
	}

	validDraft := service.ValidateSystemConfigInput{
		LogLevel: "debug",
		IPv6:     false,
		DNS: protocol.DNSConfig{
			Enable:            true,
			IPv6:              true,
			CacheAlgorithm:    "arc",
			DefaultNameserver: []string{"223.5.5.5"},
			Nameserver:        []string{"https://dns.google/dns-query"},
		},
		Sniffer: protocol.DefaultSnifferConfig(),
	}
	resp, env = doJSON(t, ts, http.MethodPost, "/api/system/config/validate", validDraft, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("validate valid draft failed: %d %+v", resp.StatusCode, env)
	}
	var valRes mihomo.ValidateResult
	if err := json.Unmarshal(env.Data, &valRes); err != nil {
		t.Fatal(err)
	}
	if !valRes.Valid || len(valRes.SHA256) != 64 || valRes.SHA256 == renderedBefore.SHA256 {
		t.Fatalf("expected valid=true with new draft sha256, got %+v", valRes)
	}

	if ctrl.reloads.Load() != reloadsBefore {
		t.Fatalf("validate triggered reload: before=%d after=%d", reloadsBefore, ctrl.reloads.Load())
	}
	resp, env = doJSON(t, ts, http.MethodGet, "/api/system/config/rendered", nil, cookie)
	var renderedAfter service.RenderedConfig
	_ = json.Unmarshal(env.Data, &renderedAfter)
	if renderedAfter.SHA256 != renderedBefore.SHA256 || renderedAfter.YAML != renderedBefore.YAML {
		t.Fatalf("active config.yaml changed after validate")
	}
	resp, env = doJSON(t, ts, http.MethodGet, "/api/system/config", nil, cookie)
	var dbCfg service.SystemConfig
	_ = json.Unmarshal(env.Data, &dbCfg)
	if !dbCfg.DNS.Enable || dbCfg.DNS.IPv6 {
		t.Fatalf("DB dns config changed after validate: %+v", dbCfg.DNS)
	}
}

func TestValidateSpecWithRealMihomoBinary(t *testing.T) {
	bin, err := exec.LookPath("mihomo")
	if err != nil {
		t.Skip("mihomo binary not installed in PATH")
	}
	base := t.TempDir()
	paths := config.DefaultPaths(base+"/data", base+"/run", bin)
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	p := mihomo.NewPipeline(paths, mihomo.NewExecValidator(bin), &stubController{})
	res, err := p.ValidateSpec(context.Background(), mihomo.ConfigSpec{
		SocketPath: paths.SocketPath,
		LogLevel:   "info",
		IPv6:       true,
		DNS: protocol.CompileDNS(protocol.DNSConfig{
			Enable:            true,
			IPv6:              true,
			CacheAlgorithm:    "arc",
			DefaultNameserver: []string{"223.5.5.5"},
			Nameserver:        []string{"https://dns.google/dns-query"},
		}),
	})
	if err != nil {
		t.Fatalf("ValidateSpec real mihomo error: %v", err)
	}
	if !res.Valid || len(res.SHA256) != 64 {
		t.Fatalf("expected real mihomo -t pass, got %+v", res)
	}
}
