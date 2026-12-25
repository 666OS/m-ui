package realityprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubResolver struct {
	cnames map[string]string
	ips    map[string][]netip.Addr
	err    error
	block  chan struct{}
	onCall func()
}

func (r *stubResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if r.onCall != nil {
		r.onCall()
	}
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if r.err != nil {
		return "", r.err
	}
	if c, ok := r.cnames[host]; ok {
		return c, nil
	}
	return host + ".", nil
}

func (r *stubResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	if addrs, ok := r.ips[host]; ok {
		return addrs, nil
	}
	return nil, errors.New("not found")
}

func newTestTLSCert(t *testing.T, dnsNames ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func startH2TestServer(t *testing.T, cert tls.Certificate, tlsCfgMod func(*tls.Config), handler http.Handler) (port int, closeFn func()) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
	}
	if tlsCfgMod != nil {
		tlsCfgMod(tlsCfg)
	}
	srv.TLS = tlsCfg
	srv.StartTLS()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(portStr)
	return p, srv.Close
}

func TestLoadCatalogAndStrictSchema(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog failed: %v", err)
	}
	if cat.Version != 1 || len(cat.EnabledTargets()) == 0 {
		t.Fatalf("unexpected catalog: %+v", cat)
	}
	for _, tgt := range cat.Targets {
		if strings.Contains(strings.ToLower(tgt.Host), "microsoft.com") {
			t.Fatalf("catalog must not depend on hardcoded microsoft.com: %s", tgt.Host)
		}
	}

	badCases := []struct {
		name string
		raw  string
	}{
		{"unknown root field", `{"version":1,"reviewed_at":"2026-12-25","source":"x","extra":1,"targets":[{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]}`},
		{"unknown target field", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true,"foo":"bar"}]}`},
		{"trailing json", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]} {}`},
		{"wrong version", `{"version":2,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]}`},
		{"ip literal host", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"1.1.1.1","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]}`},
		{"uppercase host", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"Example.ORG","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]}`},
		{"non 443 port", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"a.example","port":8443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]}`},
		{"duplicate host", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true},{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":true}]}`},
		{"no enabled targets", `{"version":1,"reviewed_at":"2026-12-25","source":"x","targets":[{"host":"a.example","port":443,"category":"docs","reviewed_at":"2026-12-25","enabled":false}]}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseCatalog([]byte(tc.raw)); err == nil {
				t.Fatalf("expected ParseCatalog to reject %s", tc.name)
			}
		})
	}
}

func TestIsPublicGlobalUnicastAndFailClosed(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "0.1.2.3",
		"10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1",
		"192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"64:ff9b::1", "64:ff9b:1::1", "100::1",
		"2001::1", "2001:2::1", "2001:10::1", "2001:20::1", "2001:db8::1",
		"2002::1", "3fff::1", "5f00::1", "fc00::1", "fe80::1", "ff02::1",
		"fe80::1%eth0",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if IsPublicGlobalUnicast(addr) {
			t.Fatalf("expected %s to be blocked", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if !IsPublicGlobalUnicast(addr) {
			t.Fatalf("expected %s to be allowed", raw)
		}
	}

	if _, err := ValidateResolvedIPs(nil); err == nil {
		t.Fatal("expected empty IP slice to fail closed")
	}
	if _, err := ValidateResolvedIPs([]netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("10.0.0.5"),
	}); err == nil {
		t.Fatal("expected mixed public/private IP slice to fail closed")
	}
}

func TestCDNDetection(t *testing.T) {
	if _, ok := MatchCDNCNAME("foo.edge.cloudflare.net."); !ok {
		t.Fatal("expected cloudflare cname match")
	}
	if _, ok := MatchCDNCNAME("dualstack.g.sni.global.fastly.net."); !ok {
		t.Fatal("expected fastly cname match")
	}
	if _, ok := MatchCDNCNAME("origin.example.org."); ok {
		t.Fatal("unexpected cdn match for origin.example.org")
	}

	cases := []struct {
		name string
		hdr  http.Header
		want bool
	}{
		{"cf-ray", http.Header{"Cf-Ray": []string{"abc-SJC"}}, true},
		{"cloudfront", http.Header{"X-Amz-Cf-Id": []string{"id1"}}, true},
		{"fastly id", http.Header{"X-Fastly-Request-Id": []string{"id2"}}, true},
		{"fastly served-by+cache", http.Header{"X-Served-By": []string{"cache-lax123"}, "X-Cache": []string{"HIT"}}, true},
		{"akamai", http.Header{"X-Akamai-Transformed": []string{"1"}}, true},
		{"bunny", http.Header{"Cdn-Pullzone": []string{"99"}}, true},
		{"server token", http.Header{"Server": []string{"cloudflare"}}, true},
		{"generic cache headers only", http.Header{"Cache-Control": []string{"max-age=60"}, "Etag": []string{"\"1\""}, "Age": []string{"10"}, "Via": []string{"1.1 proxy"}, "X-Cache": []string{"HIT"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := DetectCDNHeaders(tc.hdr); got != tc.want {
				t.Fatalf("DetectCDNHeaders(%v) = %v, want %v", tc.hdr, got, tc.want)
			}
		})
	}
}

func TestScannerProbeConditionsAndSelection(t *testing.T) {
	okCert, okPool := newTestTLSCert(t, "ok.test")
	okPort, closeOK := startH2TestServer(t, okCert, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer closeOK()

	redirCert, redirPool := newTestTLSCert(t, "redir.test")
	redirPort, closeRedir := startH2TestServer(t, redirCert, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.test/", http.StatusFound)
	}))
	defer closeRedir()

	cdnCert, cdnPool := newTestTLSCert(t, "cdn.test")
	cdnPort, closeCDN := startH2TestServer(t, cdnCert, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Ray", "12345-SJC")
		w.WriteHeader(http.StatusOK)
	}))
	defer closeCDN()

	traceCert, tracePool := newTestTLSCert(t, "trace.test")
	tracePort, closeTrace := startH2TestServer(t, traceCert, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fl=123\ncolo=SJC\nvisit_scheme=https\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer closeTrace()

	tls12Cert, tls12Pool := newTestTLSCert(t, "tls12.test")
	tls12Port, closeTLS12 := startH2TestServer(t, tls12Cert, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.MaxVersion = tls.VersionTLS12
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer closeTLS12()

	h1Cert, h1Pool := newTestTLSCert(t, "h1.test")
	h1Port, closeH1 := startH2TestServer(t, h1Cert, func(c *tls.Config) {
		c.NextProtos = []string{"http/1.1"}
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer closeH1()

	loopback := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	runOne := func(host string, port int, pool *x509.CertPool, cname string, allowNonPub bool) CandidateResult {
		t.Helper()
		cnames := map[string]string{}
		if cname != "" {
			cnames[host] = cname
		}
		sc := &Scanner{
			catalog: Catalog{
				Version:    1,
				ReviewedAt: "2026-12-25",
				Source:     "test",
				Targets:    []CatalogTarget{{Host: host, Port: port, Category: "test", ReviewedAt: "2026-12-25", Enabled: true}},
			},
			resolver:         &stubResolver{cnames: cnames, ips: map[string][]netip.Addr{host: loopback}},
			rootCAs:          pool,
			perTargetTimeout: 3 * time.Second,
			scanTimeout:      5 * time.Second,
			concurrency:      1,
			allowNonPublic:   allowNonPub,
			checkTrace:       true,
			nowFn:            time.Now,
		}
		rep, err := sc.Scan(context.Background())
		if err != nil {
			t.Fatalf("Scan(%s) error: %v", host, err)
		}
		return rep.Results[0]
	}

	okRes := runOne("ok.test", okPort, okPool, "", true)
	if okRes.Status != "ok" || okRes.TLSVersion != "TLSv1.3" || okRes.ALPN != "h2" {
		t.Fatalf("expected ok TLS1.3/h2 result, got %+v", okRes)
	}
	if r := runOne("ok.test", okPort, okPool, "", false); r.Status != "rejected" || !strings.HasPrefix(r.Reason, "non_public_ip:") {
		t.Fatalf("expected production SSRF guard to reject loopback IP, got %+v", r)
	}
	if r := runOne("ok.test", okPort, okPool, "edge.cloudflare.net.", true); r.Status != "rejected" || !strings.HasPrefix(r.Reason, "cdn_cname:") {
		t.Fatalf("expected cname rejection, got %+v", r)
	}
	if r := runOne("redir.test", redirPort, redirPool, "", true); r.Status != "rejected" || r.Reason != "redirect:302" {
		t.Fatalf("expected redirect rejection, got %+v", r)
	}
	if r := runOne("cdn.test", cdnPort, cdnPool, "", true); r.Status != "rejected" || r.Reason != "cdn_header:cloudflare" {
		t.Fatalf("expected cdn header rejection, got %+v", r)
	}
	if r := runOne("trace.test", tracePort, tracePool, "", true); r.Status != "rejected" || r.Reason != "cdn_trace:cloudflare" {
		t.Fatalf("expected trace rejection, got %+v", r)
	}
	if r := runOne("tls12.test", tls12Port, tls12Pool, "", true); r.Status != "rejected" {
		t.Fatalf("expected tls1.2 rejection, got %+v", r)
	}
	if r := runOne("h1.test", h1Port, h1Pool, "", true); r.Status != "rejected" {
		t.Fatalf("expected http/1.1 alpn rejection, got %+v", r)
	}
	if r := runOne("ok.test", okPort, x509.NewCertPool(), "", true); r.Status != "rejected" || r.Reason != "tls_cert_invalid" {
		t.Fatalf("expected untrusted cert rejection, got %+v", r)
	}
}

func TestScannerLatencyWindowAndSingleFlight(t *testing.T) {
	sc := &Scanner{
		latencyWindow: 100 * time.Millisecond,
		randIntn: func(n int) int {
			return n - 1
		},
	}
	eligible := []CandidateResult{
		{Host: "a.test", TLSRTTMs: 30},
		{Host: "b.test", TLSRTTMs: 110},
		{Host: "c.test", TLSRTTMs: 400},
	}
	picked := sc.selectCandidate(eligible)
	if picked == nil || picked.Host != "b.test" {
		t.Fatalf("expected b.test within latency window, got %+v", picked)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	res := &stubResolver{
		block: release,
		onCall: func() {
			once.Do(func() { close(started) })
		},
		err: errors.New("offline"),
	}
	sf := &Scanner{
		catalog: Catalog{
			Version:    1,
			ReviewedAt: "2026-12-25",
			Source:     "test",
			Targets:    []CatalogTarget{{Host: "a.test", Port: 443, Category: "test", ReviewedAt: "2026-12-25", Enabled: true}},
		},
		resolver:         res,
		perTargetTimeout: 3 * time.Second,
		scanTimeout:      5 * time.Second,
		concurrency:      1,
		nowFn:            time.Now,
	}

	done := make(chan ScanReport, 1)
	go func() {
		rep, _ := sf.Scan(context.Background())
		done <- rep
	}()
	<-started
	if _, err := sf.Scan(context.Background()); !errors.Is(err, ErrScanInProgress) {
		t.Fatalf("expected ErrScanInProgress, got %v", err)
	}
	close(release)
	rep := <-done
	if rep.Selected != nil || rep.EligibleCount != 0 {
		t.Fatalf("expected honest null fallback when all fail, got %+v", rep)
	}
}
