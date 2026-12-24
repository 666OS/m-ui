package service

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/redact"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

type OverviewIssue struct {
	Severity  string `json:"severity"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	TargetTab string `json:"target_tab"`
}

type OverviewRuntime struct {
	MihomoRunning      bool            `json:"mihomo_running"`
	Status             string          `json:"status"`
	Version            string          `json:"version,omitempty"`
	Meta               bool            `json:"meta"`
	PID                int             `json:"pid,omitempty"`
	UptimeSeconds      int64           `json:"uptime_seconds"`
	MemoryBytes       int64           `json:"memory_bytes"`
	ActiveConnections int             `json:"active_connections"`
	UploadRateBps     int64           `json:"upload_rate_bps"`
	DownloadRateBps   int64           `json:"download_rate_bps"`
	DoctorOK          bool            `json:"doctor_ok"`
	Issues            []OverviewIssue `json:"issues"`
}

type OverviewInboundCounts struct {
	Enabled int `json:"enabled"`
	Total   int `json:"total"`
	Unbound int `json:"unbound"`
}

type OverviewOutboundCounts struct {
	Enabled int `json:"enabled"`
	Total   int `json:"total"`
	Builtin int `json:"builtin"`
	Proxy   int `json:"proxy"`
}

type OverviewUserCounts struct {
	Active    int `json:"active"`
	Total     int `json:"total"`
	Disabled  int `json:"disabled"`
	Expired   int `json:"expired"`
	OverQuota int `json:"over_quota"`
}

type OverviewCounts struct {
	Inbounds      OverviewInboundCounts  `json:"inbounds"`
	Outbounds     OverviewOutboundCounts `json:"outbounds"`
	Users         OverviewUserCounts     `json:"users"`
	ProxyGroups   int                    `json:"proxy_groups"`
	Rules         int                    `json:"rules"`
	MatchOutbound string                 `json:"match_outbound,omitempty"`
	ActiveTokens  int                    `json:"active_tokens"`
}

type OverviewTraffic struct {
	UploadBytes   int64 `json:"upload_bytes"`
	DownloadBytes int64 `json:"download_bytes"`
	TotalBytes    int64 `json:"total_bytes"`
}

type OverviewAgentInfo struct {
	MCPStdioReady  bool   `json:"mcp_stdio_ready"`
	MCPHTTPDefault string `json:"mcp_http_default"`
	ActiveTokens   int    `json:"active_tokens"`
}

type OverviewEvent struct {
	Level      string `json:"level"`
	Code       string `json:"code"`
	Target     string `json:"target,omitempty"`
	Count      int    `json:"count,omitempty"`
	ActionView string `json:"action_view,omitempty"`
}

type OverviewTrafficSummary struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type OverviewDailyTraffic struct {
	Date      string `json:"date"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

type OverviewTopUser struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	TotalBytes int64  `json:"total_bytes"`
	QuotaBytes *int64 `json:"quota_bytes,omitempty"`
}

type OverviewTopInbound struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	TotalBytes int64  `json:"total_bytes"`
}

type OverviewActivityItem struct {
	Source    string `json:"source"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	CreatedAt int64  `json:"created_at"`
}

type OverviewSnapshot struct {
	Runtime        OverviewRuntime        `json:"runtime"`
	Counts         OverviewCounts         `json:"counts"`
	Traffic        OverviewTraffic        `json:"traffic"`
	TodayTraffic   OverviewTrafficSummary `json:"today_traffic"`
	MonthTraffic   OverviewTrafficSummary `json:"month_traffic"`
	TrafficDaily   []OverviewDailyTraffic `json:"traffic_daily"`
	TopUsers       []OverviewTopUser      `json:"top_users"`
	TopInbounds    []OverviewTopInbound   `json:"top_inbounds"`
	RecentActivity []OverviewActivityItem `json:"recent_activity"`
	RateHistory    []RatePoint            `json:"rate_history"`
	Events         []OverviewEvent        `json:"events"`
	Agent          OverviewAgentInfo      `json:"agent"`
	GeneratedAt    int64                  `json:"generated_at"`
}

func buildOverviewDailyTraffic(nowUTC time.Time, byDate map[string]store.TrafficDelta, days int) []OverviewDailyTraffic {
	if days <= 0 {
		return []OverviewDailyTraffic{}
	}
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	out := make([]OverviewDailyTraffic, days)
	for i := 0; i < days; i++ {
		date := today.AddDate(0, 0, -(days - 1 - i)).Format("2006-01-02")
		d := byDate[date]
		out[i] = OverviewDailyTraffic{
			Date:      date,
			UpBytes:   d.Up,
			DownBytes: d.Down,
		}
	}
	return out
}

func deriveTopUsers(users []store.User, limit int) []OverviewTopUser {
	if limit <= 0 {
		return []OverviewTopUser{}
	}
	out := make([]OverviewTopUser, 0, len(users))
	for _, u := range users {
		total := u.TrafficUp + u.TrafficDown
		if total <= 0 {
			continue
		}
		var quota *int64
		if u.QuotaBytes != nil && *u.QuotaBytes > 0 {
			v := *u.QuotaBytes
			quota = &v
		}
		out = append(out, OverviewTopUser{
			ID:         u.ID,
			Username:   u.Username,
			TotalBytes: total,
			QuotaBytes: quota,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].TotalBytes != out[j].TotalBytes {
			return out[i].TotalBytes > out[j].TotalBytes
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func deriveTopInbounds(inbounds []store.Inbound, limit int) []OverviewTopInbound {
	if limit <= 0 {
		return []OverviewTopInbound{}
	}
	out := make([]OverviewTopInbound, 0, len(inbounds))
	for _, in := range inbounds {
		total := in.TrafficUp + in.TrafficDown
		if total <= 0 {
			continue
		}
		out = append(out, OverviewTopInbound{
			ID:         in.ID,
			Name:       in.Name,
			Protocol:   in.Protocol,
			TotalBytes: total,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].TotalBytes != out[j].TotalBytes {
			return out[i].TotalBytes > out[j].TotalBytes
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func deriveRecentActivity(logs []store.AuditLog) []OverviewActivityItem {
	out := make([]OverviewActivityItem, 0, len(logs))
	for _, l := range logs {
		out = append(out, OverviewActivityItem{
			Source:    l.Source,
			Action:    redact.Summary(l.Action),
			Target:    redact.Summary(l.Target),
			CreatedAt: l.CreatedAt,
		})
	}
	return out
}

func overviewActionView(targetTab string) string {
	switch targetTab {
	case "certificates", "certs":
		return "certs"
	case "config":
		return "config"
	case "inbounds":
		return "inbounds"
	case "logs":
		return "logs"
	case "users":
		return "users"
	default:
		return "settings"
	}
}

func eventSeverityRank(level string) int {
	switch level {
	case "error":
		return 0
	case "warn":
		return 1
	default:
		return 2
	}
}

func deriveOverviewEvents(
	runtime OverviewRuntime,
	counts OverviewCounts,
	certs []store.Certificate,
	nowUnix int64,
	certWarnCutoff int64,
	singleUnboundInbound string,
	updates *updater.UpdatesReport,
	expiringUsers ...string,
) []OverviewEvent {
	const maxEvents = 8
	events := []OverviewEvent{}

	if !runtime.MihomoRunning {
		events = append(events, OverviewEvent{
			Level:      "error",
			Code:       "mihomo_stopped",
			ActionView: "logs",
		})
	}
	for _, iss := range runtime.Issues {
		if iss.Severity == "error" {
			events = append(events, OverviewEvent{
				Level:      "error",
				Code:       "doctor_fail",
				Target:     strings.TrimPrefix(iss.Code, "doctor_"),
				ActionView: overviewActionView(iss.TargetTab),
			})
		} else if iss.Severity == "warn" {
			events = append(events, OverviewEvent{
				Level:      "warn",
				Code:       "doctor_warn",
				Target:     strings.TrimPrefix(iss.Code, "doctor_"),
				ActionView: overviewActionView(iss.TargetTab),
			})
		}
	}

	var expiredCertCount, expiringCertCount int
	var singleExpiredCert, singleExpiringCert string
	for _, c := range certs {
		if c.ExpiresAt <= nowUnix {
			expiredCertCount++
			singleExpiredCert = c.Name
		} else if c.ExpiresAt <= certWarnCutoff {
			expiringCertCount++
			singleExpiringCert = c.Name
		}
	}
	if expiredCertCount > 0 {
		ev := OverviewEvent{
			Level:      "error",
			Code:       "cert_expired",
			Count:      expiredCertCount,
			ActionView: "certs",
		}
		if expiredCertCount == 1 {
			ev.Target = singleExpiredCert
		}
		events = append(events, ev)
	}
	if expiringCertCount > 0 {
		ev := OverviewEvent{
			Level:      "warn",
			Code:       "cert_expiring",
			Count:      expiringCertCount,
			ActionView: "certs",
		}
		if expiringCertCount == 1 {
			ev.Target = singleExpiringCert
		}
		events = append(events, ev)
	}

	if counts.Users.OverQuota > 0 {
		events = append(events, OverviewEvent{
			Level:      "warn",
			Code:       "user_quota_exceeded",
			Count:      counts.Users.OverQuota,
			ActionView: "users",
		})
	}
	if counts.Users.Expired > 0 {
		events = append(events, OverviewEvent{
			Level:      "warn",
			Code:       "user_expired",
			Count:      counts.Users.Expired,
			ActionView: "users",
		})
	}
	if len(expiringUsers) > 0 {
		ev := OverviewEvent{
			Level:      "warn",
			Code:       "user_expiring",
			Count:      len(expiringUsers),
			ActionView: "users",
		}
		if len(expiringUsers) == 1 && expiringUsers[0] != "" {
			ev.Target = expiringUsers[0]
		}
		events = append(events, ev)
	}
	if counts.Inbounds.Unbound > 0 {
		ev := OverviewEvent{
			Level:      "warn",
			Code:       "inbound_unbound",
			Count:      counts.Inbounds.Unbound,
			ActionView: "inbounds",
		}
		if counts.Inbounds.Unbound == 1 && singleUnboundInbound != "" {
			ev.Target = singleUnboundInbound
		}
		events = append(events, ev)
	}
	if disabledInbounds := counts.Inbounds.Total - counts.Inbounds.Enabled; disabledInbounds > 0 {
		events = append(events, OverviewEvent{
			Level:      "warn",
			Code:       "inbound_disabled",
			Count:      disabledInbounds,
			ActionView: "inbounds",
		})
	}
	if updates != nil {
		if updates.MUI.UpdateAvailable {
			events = append(events, OverviewEvent{
				Level:      "info",
				Code:       "update_available",
				Target:     formatUpdateTarget("m-ui", updates.MUI.Latest),
				ActionView: "settings",
			})
		}
		if updates.Mihomo.UpdateAvailable {
			events = append(events, OverviewEvent{
				Level:      "info",
				Code:       "update_available",
				Target:     formatUpdateTarget("Mihomo", updates.Mihomo.Latest),
				ActionView: "settings",
			})
		}
	}

	sort.SliceStable(events, func(i, j int) bool {
		return eventSeverityRank(events[i].Level) < eventSeverityRank(events[j].Level)
	})
	if len(events) > maxEvents {
		events = events[:maxEvents]
	}
	return events
}

func doctorCheckTargetTab(name string) string {
	switch name {
	case "certificates":
		return "certificates"
	case "config_yaml", "security_boundaries":
		return "config"
	default:
		return "settings"
	}
}

const (
	doctorHealthyInterval   = 60 * time.Second
	doctorUnhealthyInterval = 5 * time.Second
)

func nextDoctorInterval(doc DoctorReport) time.Duration {
	if doc.OK && doc.Warnings == 0 {
		return doctorHealthyInterval
	}
	return doctorUnhealthyInterval
}

func (a *App) StartBackgroundDoctor(ctx context.Context) {
	a.doctorMu.Lock()
	a.doctorAsync = true
	a.doctorMu.Unlock()

	refresh := func() DoctorReport {
		dCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var validator mihomo.Validator
		if a.paths.MihomoBin != "" {
			validator = mihomo.NewExecValidator(a.paths.MihomoBin)
		}
		a.doctorMu.Lock()
		cache := a.doctorMeta
		a.doctorMu.Unlock()
		doc := RunDoctorReuse(dCtx, a.paths, a.store, validator, a.controller, &cache, time.Now())
		if dCtx.Err() == nil {
			a.doctorMu.Lock()
			a.doctorMeta = cache
			a.doctorCached = doc
			a.doctorHasCached = true
			a.doctorCacheUntil = time.Now().Add(nextDoctorInterval(doc))
			a.doctorMu.Unlock()
		}
		return doc
	}

	doc := refresh()
	for {
		timer := time.NewTimer(nextDoctorInterval(doc))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			doc = refresh()
		}
	}
}

func (a *App) GetOverview(ctx context.Context, now time.Time) (OverviewSnapshot, error) {
	nowUnix := now.Unix()
	const (
		userWarnWindow = 7 * 24 * time.Hour
		certWarnWindow = 30 * 24 * time.Hour
	)
	userWarnCutoff := now.Add(userWarnWindow).Unix()
	certWarnCutoff := now.Add(certWarnWindow).Unix()

	runtime := OverviewRuntime{
		Status:   "Stopped",
		DoctorOK: true,
		Issues:   []OverviewIssue{},
	}
	if a.controller != nil {
		if ver, err := a.controller.Version(ctx); err == nil {
			runtime.MihomoRunning = true
			runtime.Status = "Running"
			runtime.Version = ver.Version
			runtime.Meta = ver.Meta
		}
	}
	if a.procInfoFn != nil {
		pi := a.procInfoFn()
		runtime.PID = pi.PID
		if !pi.StartedAt.IsZero() && runtime.MihomoRunning {
			up := int64(now.Sub(pi.StartedAt).Seconds())
			if up < 0 {
				up = 0
			}
			runtime.UptimeSeconds = up
		}
	}
	if runtime.MihomoRunning && a.collector != nil {
		mem, conns := a.collector.RuntimeStats()
		upRate, downRate := a.collector.RuntimeRates()
		runtime.MemoryBytes = mem
		runtime.ActiveConnections = conns
		runtime.UploadRateBps = upRate
		runtime.DownloadRateBps = downRate
	}
	if runtime.MihomoRunning && runtime.MemoryBytes == 0 && runtime.PID > 0 {
		runtime.MemoryBytes = readProcessRSSBytes(runtime.PID)
	}

	const overviewDoctorCacheTTL = 30 * time.Second
	var doc DoctorReport
	a.doctorMu.Lock()
	if a.doctorAsync {
		if a.doctorHasCached {
			doc = a.doctorCached
		} else {
			doc = DoctorReport{OK: true}
		}
		a.doctorMu.Unlock()
	} else if !a.doctorCacheUntil.IsZero() && now.Before(a.doctorCacheUntil) {
		doc = a.doctorCached
		a.doctorMu.Unlock()
	} else {
		cache := a.doctorMeta
		a.doctorMu.Unlock()
		var validator mihomo.Validator
		if a.paths.MihomoBin != "" {
			validator = mihomo.NewExecValidator(a.paths.MihomoBin)
		}
		doc = RunDoctorReuse(ctx, a.paths, a.store, validator, a.controller, &cache, now)
		if ctx.Err() == nil {
			ttl := overviewDoctorCacheTTL
			if !doc.OK || doc.Warnings > 0 {
				ttl = doctorUnhealthyInterval
			}
			a.doctorMu.Lock()
			a.doctorMeta = cache
			a.doctorCached = doc
			a.doctorHasCached = true
			a.doctorCacheUntil = now.Add(ttl)
			a.doctorMu.Unlock()
		}
	}
	runtime.DoctorOK = doc.OK
	for _, c := range doc.Checks {
		if c.Status == DoctorFail {
			runtime.Issues = append(runtime.Issues, OverviewIssue{
				Severity:  "error",
				Code:      "doctor_" + c.Name,
				Message:   c.Message,
				TargetTab: doctorCheckTargetTab(c.Name),
			})
		} else if c.Status == DoctorWarn {
			runtime.Issues = append(runtime.Issues, OverviewIssue{
				Severity:  "warn",
				Code:      "doctor_" + c.Name,
				Message:   c.Message,
				TargetTab: doctorCheckTargetTab(c.Name),
			})
		}
	}

	counts := OverviewCounts{}
	traffic := OverviewTraffic{}

	snap, err := a.loadStateSnapshot(ctx)
	if err != nil {
		return OverviewSnapshot{}, err
	}
	inbounds := snap.inbounds
	users := snap.users
	boundInboundIDs := snap.boundInboundIDs

	var expiringUsers []string
	for _, u := range users {
		counts.Users.Total++
		traffic.UploadBytes += u.TrafficUp
		traffic.DownloadBytes += u.TrafficDown

		isExpired := u.ExpiresAt != nil && *u.ExpiresAt <= nowUnix
		isOverQuota := u.QuotaBytes != nil && *u.QuotaBytes > 0 && (u.TrafficUp+u.TrafficDown) >= *u.QuotaBytes
		if isExpired {
			counts.Users.Expired++
		} else if u.ExpiresAt != nil && *u.ExpiresAt <= userWarnCutoff {
			expiringUsers = append(expiringUsers, u.Username)
		}
		if isOverQuota {
			counts.Users.OverQuota++
		}
		if !u.Enabled {
			counts.Users.Disabled++
		} else if !isExpired && !isOverQuota {
			counts.Users.Active++
		}
	}
	traffic.TotalBytes = traffic.UploadBytes + traffic.DownloadBytes

	var singleUnboundInbound string
	for _, in := range inbounds {
		counts.Inbounds.Total++
		if in.Enabled {
			counts.Inbounds.Enabled++
		}
		if !boundInboundIDs[in.ID] {
			counts.Inbounds.Unbound++
			singleUnboundInbound = in.Name
		}
	}

	const builtinOutbounds = 2
	counts.Outbounds.Builtin = builtinOutbounds
	counts.Outbounds.Proxy = snap.outboundsTotal
	counts.Outbounds.Total = builtinOutbounds + snap.outboundsTotal
	counts.Outbounds.Enabled = builtinOutbounds + snap.outboundsEnabled
	counts.ProxyGroups = snap.proxyGroupCount
	counts.Rules = snap.rulesCount
	counts.MatchOutbound = snap.matchOutbound

	certs := snap.certMeta

	tokSnap, err := a.loadTokenSnapshot(ctx)
	if err != nil {
		return OverviewSnapshot{}, err
	}
	for _, t := range tokSnap.list {
		if t.RevokedAt != nil {
			continue
		}
		if t.ExpiresAt != nil && *t.ExpiresAt <= nowUnix {
			continue
		}
		counts.ActiveTokens++
	}

	rateHistory := []RatePoint{}
	if a.collector != nil {
		rateHistory = a.collector.RateHistory()
	}

	events := deriveOverviewEvents(runtime, counts, certs, nowUnix, certWarnCutoff, singleUnboundInbound, a.CachedUpdatesReport(), expiringUsers...)

	const (
		dailyWindowDays = 30
		topRankLimit    = 5
		recentActLimit  = 5
	)
	nowUTC := now.UTC()
	endDate := nowUTC.Format("2006-01-02")
	startDate := nowUTC.AddDate(0, 0, -(dailyWindowDays - 1)).Format("2006-01-02")
	dailyMap, err := a.store.GetTrafficDailyRange(ctx, startDate, endDate)
	if err != nil {
		return OverviewSnapshot{}, err
	}
	dailySeries := buildOverviewDailyTraffic(nowUTC, dailyMap, dailyWindowDays)
	todayDelta := dailyMap[endDate]

	monthDelta, err := a.store.GetTrafficMonthly(ctx, nowUTC.Format("2006-01"))
	if err != nil {
		return OverviewSnapshot{}, err
	}

	recentLogs, err := a.store.ListRecentAuditLogs(ctx, recentActLimit)
	if err != nil {
		return OverviewSnapshot{}, err
	}

	return OverviewSnapshot{
		Runtime:        runtime,
		Counts:         counts,
		Traffic:        traffic,
		TodayTraffic:   OverviewTrafficSummary{Up: todayDelta.Up, Down: todayDelta.Down},
		MonthTraffic:   OverviewTrafficSummary{Up: monthDelta.Up, Down: monthDelta.Down},
		TrafficDaily:   dailySeries,
		TopUsers:       deriveTopUsers(users, topRankLimit),
		TopInbounds:    deriveTopInbounds(inbounds, topRankLimit),
		RecentActivity: deriveRecentActivity(recentLogs),
		RateHistory:    rateHistory,
		Events:         events,
		Agent: OverviewAgentInfo{
			MCPStdioReady:  true,
			MCPHTTPDefault: "127.0.0.1:26661",
			ActiveTokens:   counts.ActiveTokens,
		},
		GeneratedAt: nowUnix,
	}, nil
}
