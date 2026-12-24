package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func TestGetOverviewAuthAggregationCapsAndNoSecrets(t *testing.T) {
	ctx := context.Background()
	srv, app, st := newSecurityTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rr.Code)
	}

	_, readPlain, err := app.CreateAPIToken(ctx, "ov-reader", service.TokenRoleRead, nil)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	past := time.Now().Add(-24 * time.Hour).Unix()
	expiredUser, err := st.CreateUserWithLimits(ctx, "u-expired", "old", true, nil, &past)
	if err != nil {
		t.Fatalf("CreateUser expired: %v", err)
	}
	quota := int64(100)
	overUser, err := st.CreateUserWithLimits(ctx, "u-over", "heavy", true, &quota, nil)
	if err != nil {
		t.Fatalf("CreateUser over: %v", err)
	}
	if err := st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{overUser.ID: {Up: 80, Down: 50}}); err != nil {
		t.Fatalf("AddUserTrafficBatch: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		Name:       "in-unbound",
		Protocol:   "vless",
		Listen:     "0.0.0.0",
		Port:       14430,
		Enabled:    true,
		ConfigJSON: `{"security":{"reality":{"private_key":"OV_SECRET_PRIVKEY"}}}`,
	}); err != nil {
		t.Fatalf("CreateInbound unbound: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		Name:       "in-disabled",
		Protocol:   "socks5",
		Listen:     "127.0.0.1",
		Port:       14431,
		Enabled:    false,
		ConfigJSON: `{"password":"OV_SECRET_PASSWORD"}`,
	}); err != nil {
		t.Fatalf("CreateInbound disabled: %v", err)
	}
	expSoon := time.Now().Add(10 * 24 * time.Hour).Unix()
	if _, err := st.CreateCertificate(ctx, store.Certificate{
		Name:              "cert-soon",
		Source:            "self_signed",
		CertPEM:           "CERT_PEM",
		KeyPEM:            "OV_SECRET_KEY_PEM",
		FingerprintSHA256: "abc",
		CommonName:        "example.com",
		ExpiresAt:         expSoon,
	}); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	for i := 0; i < 7; i++ {
		app.RecordAudit(ctx, "cli", "", "POST /api/users", "users", "created mui_0123456789abcdef password=AUDIT_SECRET_PW")
	}

	app.WithProcessInfo(func() mihomo.ProcessInfo {
		return mihomo.ProcessInfo{PID: 4242, StartedAt: time.Now().Add(-125 * time.Second)}
	})
	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Memory: 24 * 1024 * 1024,
		Connections: []mihomo.Connection{
			{
				ID:       "conn-1",
				Metadata: mihomo.ConnectionMetadata{SourceIP: "203.0.113.99", Host: "secret-host.example"},
			},
			{
				ID:       "conn-2",
				Metadata: mihomo.ConnectionMetadata{SourceIP: "203.0.113.100", Host: "other-host.example"},
			},
		},
	})

	rr = doBearerReq(srv, http.MethodGet, "/api/overview", readPlain, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for Bearer GET /api/overview, got %d body=%s", rr.Code, rr.Body.String())
	}
	raw := rr.Body.String()

	for _, secret := range []string{
		readPlain,
		expiredUser.SubToken,
		overUser.SubToken,
		"OV_SECRET_PRIVKEY",
		"OV_SECRET_PASSWORD",
		"OV_SECRET_KEY_PEM",
		"mui_0123456789abcdef",
		"AUDIT_SECRET_PW",
		"203.0.113.99",
		"secret-host.example",
		"conn-1",
	} {
		if strings.Contains(raw, secret) {
			t.Fatalf("GET /api/overview leaked secret %q in body:\n%s", secret, raw)
		}
	}

	var env struct {
		OK   bool                     `json:"ok"`
		Data service.OverviewSnapshot `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if !env.OK {
		t.Fatalf("expected ok=true, got %+v", env)
	}
	d := env.Data
	if d.Counts.Users.Total != 2 || d.Counts.Users.Expired != 1 || d.Counts.Users.OverQuota != 1 {
		t.Fatalf("unexpected user counts: %+v", d.Counts.Users)
	}
	if d.Counts.Inbounds.Total != 2 || d.Counts.Inbounds.Enabled != 1 || d.Counts.Inbounds.Unbound != 2 {
		t.Fatalf("unexpected inbound counts: %+v", d.Counts.Inbounds)
	}
	if d.Counts.ActiveTokens != 1 {
		t.Fatalf("expected active_tokens=1, got %d", d.Counts.ActiveTokens)
	}
	if d.Traffic.UploadBytes != 80 || d.Traffic.DownloadBytes != 50 || d.Traffic.TotalBytes != 130 {
		t.Fatalf("unexpected traffic totals: %+v", d.Traffic)
	}
	if d.Runtime.MemoryBytes != 24*1024*1024 || d.Runtime.ActiveConnections != 2 || d.Runtime.UptimeSeconds < 120 {
		t.Fatalf("unexpected runtime metrics: %+v", d.Runtime)
	}
	codes := map[string]bool{}
	for _, ev := range d.Events {
		codes[ev.Code] = true
	}
	for _, want := range []string{"user_expired", "user_quota_exceeded", "cert_expiring", "inbound_unbound"} {
		if !codes[want] {
			t.Fatalf("expected event code %q in %+v", want, d.Events)
		}
	}
}

func TestOverviewBatchBoundInboundIDsAndErrorPropagation(t *testing.T) {
	ctx := context.Background()
	_, app, st := newSecurityTestServer(t)

	u1, err := st.CreateUserWithLimits(ctx, "alice", "", true, nil, nil)
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	u2, err := st.CreateUserWithLimits(ctx, "bob", "", true, nil, nil)
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}
	inBound, err := st.CreateInbound(ctx, store.Inbound{
		Name: "in-bound", Protocol: "socks5", Listen: "127.0.0.1", Port: 15001, Enabled: true, ConfigJSON: `{}`,
	})
	if err != nil {
		t.Fatalf("CreateInbound bound: %v", err)
	}
	inUnbound, err := st.CreateInbound(ctx, store.Inbound{
		Name: "in-unbound", Protocol: "socks5", Listen: "127.0.0.1", Port: 15002, Enabled: true, ConfigJSON: `{}`,
	})
	if err != nil {
		t.Fatalf("CreateInbound unbound: %v", err)
	}

	if err := st.UpsertInboundUser(ctx, inBound.ID, u1.ID, "alice", `{}`); err != nil {
		t.Fatalf("UpsertInboundUser u1: %v", err)
	}
	if err := st.UpsertInboundUser(ctx, inBound.ID, u2.ID, "bob", `{}`); err != nil {
		t.Fatalf("UpsertInboundUser u2: %v", err)
	}

	bound, err := st.ListBoundInboundIDs(ctx)
	if err != nil {
		t.Fatalf("ListBoundInboundIDs: %v", err)
	}
	if len(bound) != 1 || !bound[inBound.ID] || bound[inUnbound.ID] {
		t.Fatalf("unexpected bound inbound set: %+v (want only %d)", bound, inBound.ID)
	}

	ov, err := app.GetOverview(ctx, time.Now())
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	if ov.Counts.Inbounds.Total != 2 || ov.Counts.Inbounds.Unbound != 1 {
		t.Fatalf("expected total=2 unbound=1, got %+v", ov.Counts.Inbounds)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.ListBoundInboundIDs(canceledCtx); err == nil {
		t.Fatal("expected ListBoundInboundIDs to fail on canceled context")
	}
	if _, err := app.GetOverview(canceledCtx, time.Now()); err == nil {
		t.Fatal("expected GetOverview to propagate store error on canceled context")
	}
}
