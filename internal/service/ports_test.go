package service

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func TestListenAddrsAndIntervalOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.0.0.0", "127.0.0.1", true},
		{"127.0.0.1", "0.0.0.0", true},
		{"::", "127.0.0.1", true},
		{"::", "::1", true},
		{"::", "0.0.0.0", true},
		{"0.0.0.0", "::1", false},
		{"127.0.0.1", "192.0.2.1", false},
		{"::ffff:127.0.0.1", "127.0.0.1", true},
		{"::1", "127.0.0.1", false},
		{"", "0.0.0.0", true},
		{"", "::", true},
		{"", "2001:db8::1", true},
	}
	for _, tc := range cases {
		if got := listenAddrsOverlap(tc.a, tc.b); got != tc.want {
			t.Fatalf("listenAddrsOverlap(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestPortSpecFullRangeUpdateAndSetEnabledConflicts(t *testing.T) {
	ctx := context.Background()
	app, _, _ := newTestInboundApp(t)

	busy := map[int]bool{2005: true}
	app.WithPortChecker(func(_ string, port int, _ string) error {
		if busy[port] {
			return errs.New(errs.CodePortInUse, "busy", "choose another port", nil)
		}
		return nil
	})

	certRec, err := app.GenerateSelfSignedCert(ctx, "ports-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	_, err = app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-mid-busy",
		Protocol: protocol.TypeHysteria2,
		Listen:   "0.0.0.0",
		Port:     2000,
		PortSpec: "2000-2010",
		Enabled:  true,
		CertID:   &certRec.ID,
	})
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodePortInUse {
		t.Fatalf("create: expected CodePortInUse for busy port 2005 inside 2000-2010, got %v", err)
	}

	busy = map[int]bool{}
	created, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-range",
		Protocol: protocol.TypeHysteria2,
		Listen:   "0.0.0.0",
		Port:     2000,
		PortSpec: "2000-2010",
		Enabled:  true,
		CertID:   &certRec.ID,
	})
	if err != nil {
		t.Fatalf("create hy2-range: %v", err)
	}

	busy = map[int]bool{2005: true}
	updated := created
	updated.ConfigJSON = `{"schema_version":2,"security":{"mode":"tls"},"transport":{"type":"quic"},"options":{"ignore_client_bandwidth":true}}`
	if _, err := app.UpdateInbound(ctx, updated); err != nil {
		t.Fatalf("updating non-port field on self-owned range should not conflict, got %v", err)
	}

	expand := updated
	expand.PortSpec = "2000-2015"
	busy = map[int]bool{2013: true}
	if _, err := app.UpdateInbound(ctx, expand); !errors.As(err, &appErr) || appErr.Code != errs.CodePortInUse {
		t.Fatalf("update: expected CodePortInUse on expanded range port 2013, got %v", err)
	}

	busy = map[int]bool{}
	if _, err := app.SetInboundEnabled(ctx, created.ID, false); err != nil {
		t.Fatalf("disable hy2-range: %v", err)
	}
	busy = map[int]bool{2005: true}
	if _, err := app.SetInboundEnabled(ctx, created.ID, true); !errors.As(err, &appErr) || appErr.Code != errs.CodePortInUse {
		t.Fatalf("expected CodePortInUse on SetInboundEnabled(true), got %v", err)
	}
	after, err := app.GetInbound(ctx, created.ID)
	if err != nil || after.Enabled {
		t.Fatalf("expected inbound to stay disabled after failed re-enable, got enabled=%v err=%v", after.Enabled, err)
	}
}

func TestPathologicalPortSpecBoundedProbing(t *testing.T) {
	ctx := context.Background()
	app, _, _ := newTestInboundApp(t)

	probes := 0
	app.WithPortChecker(func(_ string, _ int, _ string) error {
		probes++
		return nil
	})
	certRec, err := app.GenerateSelfSignedCert(ctx, "huge-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-huge",
		Protocol: protocol.TypeHysteria2,
		Listen:   "0.0.0.0",
		Port:     1,
		PortSpec: "1-65535",
		Enabled:  true,
		CertID:   &certRec.ID,
	}); err != nil {
		t.Fatalf("create huge range failed: %v", err)
	}
	if probes > maxOSProbePorts+1 {
		t.Fatalf("expected bounded OS probes <= %d, got %d", maxOSProbePorts+1, probes)
	}
}

func TestDiagnoseSSOTPortConflicts(t *testing.T) {
	ctx := context.Background()
	app, _, st := newTestInboundApp(t)

	insert := func(name, proto, listen string, port int, portSpec string, enabled bool) {
		t.Helper()
		p, _ := protocol.Get(proto)
		def, _ := p.Defaults()
		if _, err := st.CreateInbound(ctx, store.Inbound{
			Name: name, Protocol: proto, Listen: listen, Port: port, PortSpec: portSpec, Enabled: enabled, ConfigJSON: def,
		}); err != nil {
			t.Fatalf("insert %s: %v", name, err)
		}
	}

	insert("vless-443", protocol.TypeVLESS, "0.0.0.0", 443, "", true)
	insert("hy2-443", protocol.TypeHysteria2, "0.0.0.0", 443, "", true)
	insert("vless-lo", protocol.TypeVLESS, "127.0.0.1", 8443, "", true)
	insert("vless-other", protocol.TypeVLESS, "192.0.2.1", 8443, "", true)
	insert("vless-off", protocol.TypeVLESS, "0.0.0.0", 443, "", false)

	report := app.Diagnose(ctx, "", time.Now())
	for _, iss := range report.Issues {
		if iss.Code == "port_conflict" {
			t.Fatalf("unexpected port_conflict: %+v", iss)
		}
	}

	insert("vless-wild", protocol.TypeVLESS, "0.0.0.0", 8443, "", true)
	insert("hy2-range", protocol.TypeHysteria2, "0.0.0.0", 2000, "2000-2010", true)
	insert("tuic-in-range", protocol.TypeTUIC, "0.0.0.0", 2005, "", true)

	report = app.Diagnose(ctx, "", time.Now())
	var conflicts []string
	for _, iss := range report.Issues {
		if iss.Code == "port_conflict" {
			conflicts = append(conflicts, iss.Message)
		}
	}
	if len(conflicts) != 3 {
		t.Fatalf("expected 3 conflicts (vless-wild vs vless-lo, vless-wild vs vless-other, hy2-range vs tuic-in-range), got %d: %v", len(conflicts), conflicts)
	}
	joined := strings.Join(conflicts, "\n")
	for _, want := range []string{"vless-lo", "vless-other", "hy2-range", "tuic-in-range", "2005"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected conflict output to mention %q, got:\n%s", want, joined)
		}
	}
}

func TestSuggestFreePortBitmaskAndExternalListener(t *testing.T) {
	ctx := context.Background()
	app, _, _ := newTestInboundApp(t)

	app.WithPortChecker(DefaultPortChecker)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	busyTCP := tcpLn.Addr().(*net.TCPAddr).Port

	certRec, err := app.GenerateSelfSignedCert(ctx, "suggest-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	app.WithPortChecker(func(_ string, port int, proto string) error {
		if proto == protocol.TypeVLESS && port == 443 {
			return nil
		}
		if port == busyTCP && proto == protocol.TypeVLESS {
			return errs.New(errs.CodePortInUse, "busy", "", nil)
		}
		return DefaultPortChecker("127.0.0.1", port, proto)
	})
	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:       "vless-443-internal",
		Protocol:   protocol.TypeVLESS,
		Listen:     "0.0.0.0",
		Port:       443,
		Enabled:    true,
		ConfigJSON: testVLESSRealityConfigJSON,
	}); err != nil {
		t.Fatalf("create vless-443-internal: %v", err)
	}

	app.WithPortChecker(func(_ string, port int, proto string) error {
		if port == 443 {
			return nil
		}
		return DefaultPortChecker("127.0.0.1", port, proto)
	})

	gotVLESS, err := app.SuggestFreePort(ctx, protocol.TypeVLESS, "127.0.0.1", 0, 0)
	if err != nil {
		t.Fatalf("SuggestFreePort vless: %v", err)
	}
	if gotVLESS == 443 || gotVLESS == busyTCP || gotVLESS < freePortMin || gotVLESS > freePortMax {
		t.Fatalf("expected vless free port avoiding 443 and %d, got %d", busyTCP, gotVLESS)
	}

	gotNext, err := app.SuggestFreePort(ctx, protocol.TypeVLESS, "127.0.0.1", 0, gotVLESS)
	if err != nil {
		t.Fatalf("SuggestFreePort vless exclude_port: %v", err)
	}
	if gotNext == gotVLESS || gotNext < freePortMin || gotNext > freePortMax {
		t.Fatalf("expected exclude_port=%d to return a different port in [%d,%d], got %d", gotVLESS, freePortMin, freePortMax, gotNext)
	}

	for _, proto := range []string{protocol.TypeVLESS, protocol.TypeTrojan, protocol.TypeAnyTLS, protocol.TypeTrustTunnel, protocol.TypeHysteria2} {
		p, err := app.SuggestFreePort(ctx, proto, "127.0.0.1", 0, 0)
		if err != nil {
			t.Fatalf("SuggestFreePort %s: %v", proto, err)
		}
		if p == 443 || p < freePortMin || p > freePortMax {
			t.Fatalf("expected %s to suggest high port in [%d,%d] (never 443), got %d", proto, freePortMin, freePortMax, p)
		}
	}

	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-big-range",
		Protocol: protocol.TypeHysteria2,
		Listen:   "0.0.0.0",
		Port:     10000,
		PortSpec: "10000-59990",
		Enabled:  true,
		CertID:   &certRec.ID,
	}); err != nil {
		t.Fatalf("create hy2-big-range: %v", err)
	}
	gotHy2AfterRange, err := app.SuggestFreePort(ctx, protocol.TypeHysteria2, "127.0.0.1", 0, 0)
	if err != nil {
		t.Fatalf("SuggestFreePort hy2 after range: %v", err)
	}
	if gotHy2AfterRange < 59991 || gotHy2AfterRange > freePortMax {
		t.Fatalf("expected suggested port outside internal range 10000-59990, got %d", gotHy2AfterRange)
	}

	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-manual-443",
		Protocol: protocol.TypeHysteria2,
		Listen:   "0.0.0.0",
		Port:     443,
		Enabled:  true,
		CertID:   &certRec.ID,
	}); err != nil {
		t.Fatalf("expected manual 443 to succeed when free, got %v", err)
	}
	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name:     "hy2-dup-443",
		Protocol: protocol.TypeHysteria2,
		Listen:   "0.0.0.0",
		Port:     443,
		Enabled:  true,
		CertID:   &certRec.ID,
	}); err == nil {
		t.Fatal("expected occupied manual 443 to fail with port_in_use")
	}
}

func TestDefaultPortCheckerAllowsTCPAndUDPCoexistence(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	port := tcpLn.Addr().(*net.TCPAddr).Port

	if err := DefaultPortChecker("127.0.0.1", port, protocol.TypeVLESS); err == nil {
		t.Fatal("expected VLESS (TCP) to report port_in_use when TCP port is busy")
	}
	if err := DefaultPortChecker("127.0.0.1", port, protocol.TypeSS2022); err == nil {
		t.Fatal("expected SS2022 (TCP+UDP) to report port_in_use when TCP port is busy")
	}
	if err := DefaultPortChecker("127.0.0.1", port, protocol.TypeHysteria2); err != nil {
		t.Fatalf("expected Hysteria2 (UDP) to coexist with busy TCP port %d, got %v", port, err)
	}
	if err := DefaultPortChecker("127.0.0.1", port, protocol.TypeTUIC); err != nil {
		t.Fatalf("expected TUIC (UDP) to coexist with busy TCP port %d, got %v", port, err)
	}

	ctx := context.Background()
	app, _, _ := newTestInboundApp(t)
	certRec, err := app.GenerateSelfSignedCert(ctx, "coexist-tls", "example.com", 365)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-443", Protocol: protocol.TypeVLESS, Port: 443, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	}); err != nil {
		t.Fatalf("create vless-443: %v", err)
	}
	if _, err := app.CreateInbound(ctx, store.Inbound{
		Name: "hy2-443", Protocol: protocol.TypeHysteria2, Port: 443, Enabled: true, CertID: &certRec.ID,
	}); err != nil {
		t.Fatalf("create hy2-443 alongside vless-443: %v", err)
	}
}

func TestDefaultListenAddrAndIPv6Fallback(t *testing.T) {
	prev := defaultListenProbe
	t.Cleanup(func() { defaultListenProbe = prev })

	if got := defaultListenAddrWithProbe(func() bool { return true }); got != "::" {
		t.Fatalf("expected :: when IPv6 available, got %q", got)
	}
	if got := defaultListenAddrWithProbe(func() bool { return false }); got != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 when IPv6 unavailable, got %q", got)
	}

	ctx := context.Background()
	app, _, _ := newTestInboundApp(t)

	defaultListenProbe = func() bool { return true }
	stV6, err := app.SystemStatus(ctx)
	if err != nil {
		t.Fatalf("SystemStatus v6: %v", err)
	}
	if stV6.DefaultListen != "::" {
		t.Fatalf("expected SystemStatus.DefaultListen=::, got %q", stV6.DefaultListen)
	}
	createdV6, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-default-v6", Protocol: protocol.TypeVLESS, Port: 24444, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	})
	if err != nil {
		t.Fatalf("CreateInbound default v6: %v", err)
	}
	if createdV6.Listen != "::" {
		t.Fatalf("expected empty listen to default to ::, got %q", createdV6.Listen)
	}

	defaultListenProbe = func() bool { return false }
	stV4, err := app.SystemStatus(ctx)
	if err != nil {
		t.Fatalf("SystemStatus v4: %v", err)
	}
	if stV4.DefaultListen != "0.0.0.0" {
		t.Fatalf("expected SystemStatus.DefaultListen=0.0.0.0, got %q", stV4.DefaultListen)
	}
	createdV4, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-default-v4", Protocol: protocol.TypeVLESS, Port: 24445, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	})
	if err != nil {
		t.Fatalf("CreateInbound default v4: %v", err)
	}
	if createdV4.Listen != "0.0.0.0" {
		t.Fatalf("expected empty listen to fall back to 0.0.0.0, got %q", createdV4.Listen)
	}
}
