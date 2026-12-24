package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyPublicIPsFiltersNonPublic(t *testing.T) {
	inputs := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.1.2",
		"192.168.1.10",
		"100.64.0.5",
		"169.254.1.1",
		"0.0.0.0",
		"203.0.113.10",
		"1.1.1.1",
		"203.0.113.10",
		"::1",
		"fe80::1",
		"fd00::1",
		"2001:db8::1",
		"2606:4700:4700::1111",
		"::ffff:8.8.8.8",
	}
	addrs := make([]netip.Addr, 0, len(inputs))
	for _, s := range inputs {
		addrs = append(addrs, netip.MustParseAddr(s))
	}

	got := classifyPublicIPs(addrs)
	wantV4 := []string{"1.1.1.1", "203.0.113.10", "8.8.8.8"}
	wantV6 := []string{"2606:4700:4700::1111"}
	if !reflect.DeepEqual(got.IPv4, wantV4) {
		t.Fatalf("IPv4 mismatch: got %v want %v", got.IPv4, wantV4)
	}
	if !reflect.DeepEqual(got.IPv6, wantV6) {
		t.Fatalf("IPv6 mismatch: got %v want %v", got.IPv6, wantV6)
	}
}

func TestDetectLocalPublicIPs(t *testing.T) {
	got, err := DetectLocalPublicIPs()
	if err != nil {
		t.Fatalf("DetectLocalPublicIPs failed: %v", err)
	}
	if got.IPv4 == nil || got.IPv6 == nil {
		t.Fatalf("expected non-nil IPv4/IPv6 slices, got %+v", got)
	}
}

func TestDetectPublicIPsEchoAndNAT(t *testing.T) {
	v4Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("129.150.10.20\n"))
	}))
	defer v4Srv.Close()
	v6Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("2603:c020::1\n"))
	}))
	defer v6Srv.Close()

	var localCalls atomic.Int32
	d := &ipDetector{
		ipv4URLs: []string{v4Srv.URL},
		ipv6URLs: []string{v6Srv.URL},
		timeout:  2 * time.Second,
		cacheTTL: 30 * time.Second,
		nowFn:    time.Now,
		localIPsFn: func() (DetectedIPs, error) {
			localCalls.Add(1)
			return classifyPublicIPs([]netip.Addr{netip.MustParseAddr("10.0.0.15")}), nil
		},
		clientFn: func(network string, _ time.Duration) *http.Client {
			if network == "tcp6" {
				return v6Srv.Client()
			}
			return v4Srv.Client()
		},
	}

	got, err := d.detect(context.Background())
	if err != nil {
		t.Fatalf("detect failed: %v", err)
	}
	if !reflect.DeepEqual(got.IPv4, []string{"129.150.10.20"}) {
		t.Fatalf("IPv4 mismatch: got %v", got.IPv4)
	}
	if !reflect.DeepEqual(got.IPv6, []string{"2603:c020::1"}) {
		t.Fatalf("IPv6 mismatch: got %v", got.IPv6)
	}

	got.IPv4[0] = "mutated"
	got2, err := d.detect(context.Background())
	if err != nil {
		t.Fatalf("cached detect failed: %v", err)
	}
	if !reflect.DeepEqual(got2.IPv4, []string{"129.150.10.20"}) {
		t.Fatalf("expected cached value unaffected by caller mutation, got %v", got2.IPv4)
	}
	if localCalls.Load() != 1 {
		t.Fatalf("expected second detect to hit cache, localCalls=%d", localCalls.Load())
	}
}

func TestDetectPublicIPsProviderAndLocalFallback(t *testing.T) {
	badStatus := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer badStatus.Close()

	v4Good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.42"))
	}))
	defer v4Good.Close()

	v6Fail := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>error</html>"))
	}))
	defer v6Fail.Close()

	d := &ipDetector{
		ipv4URLs: []string{badStatus.URL, v4Good.URL},
		ipv6URLs: []string{v6Fail.URL},
		timeout:  2 * time.Second,
		cacheTTL: 0,
		nowFn:    time.Now,
		localIPsFn: func() (DetectedIPs, error) {
			return DetectedIPs{
				IPv4: []string{"203.0.113.9"},
				IPv6: []string{"2606:4700:4700::1111"},
			}, nil
		},
		clientFn: func(network string, _ time.Duration) *http.Client {
			if network == "tcp6" {
				return v6Fail.Client()
			}
			tr := v4Good.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig.InsecureSkipVerify = true
			return &http.Client{Transport: tr, Timeout: 2 * time.Second}
		},
	}

	got, err := d.detect(context.Background())
	if err != nil {
		t.Fatalf("detect failed: %v", err)
	}
	if !reflect.DeepEqual(got.IPv4, []string{"198.51.100.42"}) {
		t.Fatalf("IPv4 secondary fallback mismatch: got %v", got.IPv4)
	}
	if !reflect.DeepEqual(got.IPv6, []string{"2606:4700:4700::1111"}) {
		t.Fatalf("IPv6 local fallback mismatch: got %v", got.IPv6)
	}

	dAllFail := &ipDetector{
		ipv4URLs: []string{badStatus.URL},
		ipv6URLs: []string{v6Fail.URL},
		timeout:  time.Second,
		nowFn:    time.Now,
		localIPsFn: func() (DetectedIPs, error) {
			return DetectedIPs{}, errors.New("netlink denied")
		},
		clientFn: func(_ string, _ time.Duration) *http.Client {
			return badStatus.Client()
		},
	}
	if _, err := dAllFail.detect(context.Background()); err == nil {
		t.Fatal("expected error when both echo and local interface detection fail")
	}
}

func TestDetectPublicIPsStrictValidation(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		wantV6 bool
	}{
		{"html", "<html><body>1.1.1.1</body></html>", false},
		{"garbage", "not-an-ip", false},
		{"private_v4", "10.0.0.1", false},
		{"cgnat_v4", "100.64.0.1", false},
		{"oversized", strings.Repeat("1", maxEchoBodyBytes+1), false},
		{"wrong_family_v6_for_v4", "2606:4700:4700::1111", false},
		{"wrong_family_v4_for_v6", "1.1.1.1", true},
		{"doc_v6", "2001:db8::1", true},
		{"private_v6", "fd00::1", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			d := &ipDetector{timeout: time.Second}
			if got, err := d.fetchEchoIPFromURL(context.Background(), srv.Client(), srv.URL, tc.wantV6); err == nil {
				t.Fatalf("expected rejection for %s (%q), got %q", tc.name, tc.body, got)
			}
		})
	}

	d := &ipDetector{timeout: time.Second}
	if _, err := d.fetchEchoIPFromURL(context.Background(), http.DefaultClient, "http://127.0.0.1/ip", false); err == nil {
		t.Fatal("expected non-HTTPS echo URL to be rejected")
	}

	client := defaultEchoClient("tcp4", time.Second)
	httpReq := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	if err := client.CheckRedirect(httpReq, []*http.Request{{}}); err == nil {
		t.Fatal("expected redirect to non-HTTPS scheme to be rejected")
	}
	httpsReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "example.com"}}
	if err := client.CheckRedirect(httpsReq, []*http.Request{{}, {}, {}}); err == nil {
		t.Fatal("expected redirect chain >= 3 to be rejected")
	}
}
