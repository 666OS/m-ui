package service

import (
	"context"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

func TestDeriveOverviewEvents(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	nowUnix := now.Unix()
	certCutoff := now.Add(30 * 24 * time.Hour).Unix()

	t.Run("healthy produces empty non-nil slice", func(t *testing.T) {
		rt := OverviewRuntime{MihomoRunning: true, DoctorOK: true}
		evs := deriveOverviewEvents(rt, OverviewCounts{}, []store.Certificate{
			{Name: "ok-cert", ExpiresAt: now.Add(90 * 24 * time.Hour).Unix()},
		}, nowUnix, certCutoff, "", nil)
		if evs == nil || len(evs) != 0 {
			t.Fatalf("expected empty non-nil slice, got %#v", evs)
		}
	})

	t.Run("stopped, certs, users, doctor sorted error before warn", func(t *testing.T) {
		rt := OverviewRuntime{
			MihomoRunning: false,
			Issues: []OverviewIssue{
				{Severity: "warn", Code: "doctor_certificates", TargetTab: "certificates"},
				{Severity: "error", Code: "doctor_config_yaml", TargetTab: "config"},
			},
		}
		counts := OverviewCounts{
			Users: OverviewUserCounts{OverQuota: 2, Expired: 3},
		}
		certs := []store.Certificate{
			{Name: "old-cert", ExpiresAt: nowUnix - 10},
			{Name: "soon-1", ExpiresAt: now.Add(5 * 24 * time.Hour).Unix()},
			{Name: "soon-2", ExpiresAt: now.Add(10 * 24 * time.Hour).Unix()},
		}
		evs := deriveOverviewEvents(rt, counts, certs, nowUnix, certCutoff, "", nil)
		if len(evs) != 7 {
			t.Fatalf("expected 7 events, got %d: %#v", len(evs), evs)
		}

		if evs[0].Level != "error" || evs[0].Code != "mihomo_stopped" || evs[0].ActionView != "logs" {
			t.Fatalf("unexpected evs[0]: %#v", evs[0])
		}
		if evs[1].Level != "error" || evs[1].Code != "doctor_fail" || evs[1].Target != "config_yaml" || evs[1].ActionView != "config" {
			t.Fatalf("unexpected evs[1]: %#v", evs[1])
		}
		if evs[2].Level != "error" || evs[2].Code != "cert_expired" || evs[2].Count != 1 || evs[2].Target != "old-cert" || evs[2].ActionView != "certs" {
			t.Fatalf("unexpected evs[2]: %#v", evs[2])
		}

		if evs[3].Level != "warn" || evs[3].Code != "doctor_warn" || evs[3].Target != "certificates" || evs[3].ActionView != "certs" {
			t.Fatalf("unexpected evs[3]: %#v", evs[3])
		}
		if evs[4].Level != "warn" || evs[4].Code != "cert_expiring" || evs[4].Count != 2 || evs[4].Target != "" {
			t.Fatalf("unexpected evs[4]: %#v", evs[4])
		}
		if evs[5].Level != "warn" || evs[5].Code != "user_quota_exceeded" || evs[5].Count != 2 || evs[5].ActionView != "users" {
			t.Fatalf("unexpected evs[5]: %#v", evs[5])
		}
		if evs[6].Level != "warn" || evs[6].Code != "user_expired" || evs[6].Count != 3 || evs[6].ActionView != "users" {
			t.Fatalf("unexpected evs[6]: %#v", evs[6])
		}
	})

	t.Run("inbound unbound and disabled emit warn events", func(t *testing.T) {
		rt := OverviewRuntime{MihomoRunning: true, DoctorOK: true}
		counts := OverviewCounts{
			Inbounds: OverviewInboundCounts{Total: 3, Enabled: 2, Unbound: 1},
		}
		evs := deriveOverviewEvents(rt, counts, nil, nowUnix, certCutoff, "snell-2", nil, "alice")
		if len(evs) != 3 {
			t.Fatalf("expected 3 events, got %d: %#v", len(evs), evs)
		}
		if evs[0].Level != "warn" || evs[0].Code != "user_expiring" || evs[0].Count != 1 || evs[0].Target != "alice" || evs[0].ActionView != "users" {
			t.Fatalf("unexpected user_expiring event: %#v", evs[0])
		}
		if evs[1].Level != "warn" || evs[1].Code != "inbound_unbound" || evs[1].Target != "snell-2" || evs[1].ActionView != "inbounds" {
			t.Fatalf("unexpected unbound event: %#v", evs[1])
		}
		if evs[2].Level != "warn" || evs[2].Code != "inbound_disabled" || evs[2].Count != 1 || evs[2].ActionView != "inbounds" {
			t.Fatalf("unexpected disabled event: %#v", evs[2])
		}
	})

	t.Run("caps at 8 events", func(t *testing.T) {
		issues := make([]OverviewIssue, 0, 10)
		for i := 0; i < 10; i++ {
			issues = append(issues, OverviewIssue{Severity: "warn", Code: "doctor_check", TargetTab: "settings"})
		}
		evs := deriveOverviewEvents(OverviewRuntime{MihomoRunning: false, Issues: issues}, OverviewCounts{}, nil, nowUnix, certCutoff, "", nil)
		if len(evs) != 8 {
			t.Fatalf("expected cap at 8, got %d", len(evs))
		}
		if evs[0].Code != "mihomo_stopped" {
			t.Fatalf("expected error event sorted first, got %#v", evs[0])
		}
	})

	t.Run("update_available emits info events sorted after error and warn", func(t *testing.T) {
		rt := OverviewRuntime{
			MihomoRunning: false,
			Issues: []OverviewIssue{
				{Severity: "warn", Code: "doctor_certificates", TargetTab: "certificates"},
			},
		}
		rep := &updater.UpdatesReport{
			MUI:    updater.ComponentUpdateStatus{Latest: "v0.2.0", UpdateAvailable: true},
			Mihomo: updater.ComponentUpdateStatus{Latest: "1.19.36", UpdateAvailable: true},
		}
		evs := deriveOverviewEvents(rt, OverviewCounts{}, nil, nowUnix, certCutoff, "", rep)
		if len(evs) != 4 {
			t.Fatalf("expected 4 events, got %d: %#v", len(evs), evs)
		}
		if evs[0].Level != "error" || evs[1].Level != "warn" {
			t.Fatalf("expected error/warn before info, got %#v", evs)
		}
		if evs[2].Level != "info" || evs[2].Code != "update_available" || evs[2].Target != "m-ui v0.2.0" || evs[2].ActionView != "settings" {
			t.Fatalf("unexpected evs[2]: %#v", evs[2])
		}
		if evs[3].Level != "info" || evs[3].Code != "update_available" || evs[3].Target != "Mihomo v1.19.36" || evs[3].ActionView != "settings" {
			t.Fatalf("unexpected evs[3]: %#v", evs[3])
		}

		noUpdate := &updater.UpdatesReport{}
		evsNone := deriveOverviewEvents(OverviewRuntime{MihomoRunning: true, DoctorOK: true}, OverviewCounts{}, nil, nowUnix, certCutoff, "", noUpdate)
		if len(evsNone) != 0 {
			t.Fatalf("expected no events when no updates available, got %#v", evsNone)
		}
	})
}

func TestClearMihomoUpdateCache(t *testing.T) {
	app := &App{}
	if app.CachedUpdatesReport() != nil {
		t.Fatal("expected nil cache initially")
	}
	app.SetCachedUpdatesReport(updater.UpdatesReport{
		MUI:    updater.ComponentUpdateStatus{Latest: "v0.2.0", UpdateAvailable: true, Command: "sudo m-ui update --version v0.2.0"},
		Mihomo: updater.ComponentUpdateStatus{Latest: "v1.19.36", UpdateAvailable: true, Command: "sudo m-ui core update --version v1.19.36"},
	})
	rep := app.CachedUpdatesReport()
	if rep == nil || !rep.MUI.UpdateAvailable || !rep.Mihomo.UpdateAvailable {
		t.Fatalf("unexpected cached report: %+v", rep)
	}
	app.ClearMihomoUpdateCache()
	after := app.CachedUpdatesReport()
	if after == nil {
		t.Fatal("expected cached report to remain for m-ui notice")
	}
	if after.Mihomo.UpdateAvailable || after.Mihomo.Command != "" {
		t.Fatalf("expected mihomo update cleared, got %+v", after.Mihomo)
	}
	if !after.MUI.UpdateAvailable {
		t.Fatalf("expected m-ui update preserved, got %+v", after.MUI)
	}
}

func TestOverviewDailyTopAndRecentActivity(t *testing.T) {
	now := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	dailyMap := map[string]store.TrafficDelta{
		"2026-12-24": {Up: 10, Down: 20},
		"2026-12-18": {Up: 5, Down: 15},
		"2026-11-25": {Up: 1, Down: 2},
		"2026-11-01": {Up: 99, Down: 99},
	}
	series := buildOverviewDailyTraffic(now, dailyMap, 30)
	if len(series) != 30 {
		t.Fatalf("expected 30 days, got %d", len(series))
	}
	if series[0].Date != "2026-11-25" || series[0].UpBytes != 1 || series[0].DownBytes != 2 {
		t.Fatalf("unexpected first day: %+v", series[0])
	}
	if series[29].Date != "2026-12-24" || series[29].UpBytes != 10 || series[29].DownBytes != 20 {
		t.Fatalf("unexpected last day: %+v", series[29])
	}
	if series[1].Date != "2026-11-26" || series[1].UpBytes != 0 || series[1].DownBytes != 0 {
		t.Fatalf("expected missing day zero-filled, got %+v", series[1])
	}

	q := int64(100)
	users := []store.User{
		{ID: 1, Username: "zero", TrafficUp: 0, TrafficDown: 0},
		{ID: 2, Username: "u2", TrafficUp: 20, TrafficDown: 10},
		{ID: 3, Username: "u3", TrafficUp: 50, TrafficDown: 40, QuotaBytes: &q},
		{ID: 4, Username: "u4", TrafficUp: 30, TrafficDown: 0},
		{ID: 5, Username: "u5", TrafficUp: 15, TrafficDown: 0},
		{ID: 6, Username: "u6", TrafficUp: 10, TrafficDown: 0},
		{ID: 7, Username: "u7", TrafficUp: 5, TrafficDown: 0},
	}
	topU := deriveTopUsers(users, 5)
	if len(topU) != 5 {
		t.Fatalf("expected 5 top users, got %d: %+v", len(topU), topU)
	}
	if topU[0].Username != "u3" || topU[0].TotalBytes != 90 || topU[0].QuotaBytes == nil || *topU[0].QuotaBytes != 100 {
		t.Fatalf("unexpected top user[0]: %+v", topU[0])
	}
	if topU[1].Username != "u2" || topU[2].Username != "u4" || topU[4].Username != "u6" {
		t.Fatalf("unexpected top users order: %+v", topU)
	}
	if emptyU := deriveTopUsers([]store.User{{ID: 1, Username: "idle"}}, 5); emptyU == nil || len(emptyU) != 0 {
		t.Fatalf("expected empty non-nil top_users, got %#v", emptyU)
	}

	inbs := []store.Inbound{
		{ID: 1, Name: "idle", Protocol: "vless", TrafficUp: 0, TrafficDown: 0},
		{ID: 2, Name: "hy2-1", Protocol: "hysteria2", TrafficUp: 10, TrafficDown: 90},
		{ID: 3, Name: "vless-1", Protocol: "vless", TrafficUp: 20, TrafficDown: 30},
		{ID: 4, Name: "tuic-1", Protocol: "tuic", TrafficUp: 5, TrafficDown: 5},
		{ID: 5, Name: "snell-1", Protocol: "snell", TrafficUp: 1, TrafficDown: 3},
		{ID: 6, Name: "anytls-1", Protocol: "anytls", TrafficUp: 1, TrafficDown: 1},
		{ID: 7, Name: "trojan-1", Protocol: "trojan", TrafficUp: 1, TrafficDown: 0},
	}
	topI := deriveTopInbounds(inbs, 5)
	if len(topI) != 5 || topI[0].Name != "hy2-1" || topI[0].TotalBytes != 100 || topI[4].Name != "anytls-1" {
		t.Fatalf("unexpected top inbounds: %+v", topI)
	}
	if emptyI := deriveTopInbounds(nil, 5); emptyI == nil || len(emptyI) != 0 {
		t.Fatalf("expected empty non-nil top_inbounds, got %#v", emptyI)
	}

	act := deriveRecentActivity([]store.AuditLog{
		{Source: "mcp", Action: "POST /api/users password=TOPSECRET", Target: "/sub/RAWTOK", CreatedAt: 123},
	})
	if len(act) != 1 || act[0].Source != "mcp" || act[0].CreatedAt != 123 {
		t.Fatalf("unexpected activity: %+v", act)
	}
	if act[0].Action == "POST /api/users password=TOPSECRET" || act[0].Target == "/sub/RAWTOK" {
		t.Fatalf("expected secrets redacted in recent_activity: %+v", act[0])
	}
}

func TestGetOverviewOutboundBreakdown(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	fresh, err := app.GetOverview(ctx, time.Now())
	if err != nil {
		t.Fatalf("GetOverview fresh: %v", err)
	}
	if fresh.Counts.Outbounds != (OverviewOutboundCounts{Total: 2, Enabled: 2, Builtin: 2, Proxy: 0}) {
		t.Fatalf("unexpected fresh outbound breakdown: %+v", fresh.Counts.Outbounds)
	}

	ob, err := st.CreateOutbound(ctx, store.Outbound{Name: "p1", Type: "shadowsocks", Enabled: true, ConfigJSON: `{"server":"1.1.1.1","port":443,"cipher":"aes-128-gcm","password":"pw"}`})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}
	withEnabled, err := app.GetOverview(ctx, time.Now())
	if err != nil {
		t.Fatalf("GetOverview enabled: %v", err)
	}
	if withEnabled.Counts.Outbounds != (OverviewOutboundCounts{Total: 3, Enabled: 3, Builtin: 2, Proxy: 1}) {
		t.Fatalf("unexpected enabled outbound breakdown: %+v", withEnabled.Counts.Outbounds)
	}

	ob.Enabled = false
	if _, err := st.UpdateOutbound(ctx, ob); err != nil {
		t.Fatalf("disable outbound: %v", err)
	}
	withDisabled, err := app.GetOverview(ctx, time.Now())
	if err != nil {
		t.Fatalf("GetOverview disabled: %v", err)
	}
	if withDisabled.Counts.Outbounds != (OverviewOutboundCounts{Total: 3, Enabled: 2, Builtin: 2, Proxy: 1}) {
		t.Fatalf("unexpected disabled outbound breakdown: %+v", withDisabled.Counts.Outbounds)
	}
}
