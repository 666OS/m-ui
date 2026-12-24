package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type DiagnoseIssue struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	Command  string `json:"command,omitempty"`
}

type DiagnoseReport struct {
	OK        bool            `json:"ok"`
	User      string          `json:"user,omitempty"`
	Issues    []DiagnoseIssue `json:"issues"`
	Health    DoctorReport    `json:"health"`
	CheckedAt int64           `json:"checked_at"`
}

func (r *DiagnoseReport) add(issue DiagnoseIssue) {
	r.Issues = append(r.Issues, issue)
	if issue.Severity == "error" {
		r.OK = false
	}
}

func (a *App) Diagnose(ctx context.Context, username string, now time.Time) DiagnoseReport {
	var validator mihomo.Validator
	if a.paths.MihomoBin != "" {
		validator = mihomo.NewExecValidator(a.paths.MihomoBin)
	}
	health := RunDoctor(ctx, a.paths, validator, a.controller, now)
	report := DiagnoseReport{
		OK:        true,
		User:      strings.TrimSpace(username),
		Issues:    []DiagnoseIssue{},
		Health:    health,
		CheckedAt: now.Unix(),
	}

	for _, c := range health.Checks {
		if c.Status == DoctorFail {
			report.add(DiagnoseIssue{
				Severity: "error",
				Code:     "doctor_" + c.Name,
				Message:  c.Message,
				Hint:     c.Hint,
				Command:  "m-ui doctor --json",
			})
		} else if c.Status == DoctorWarn {
			report.add(DiagnoseIssue{
				Severity: "warn",
				Code:     "doctor_" + c.Name,
				Message:  c.Message,
				Hint:     c.Hint,
				Command:  "m-ui doctor --json",
			})
		}
	}

	inbounds, err := a.store.ListInbounds(ctx, false)
	if err == nil {
		for _, c := range findInboundPortConflicts(inbounds) {
			report.add(DiagnoseIssue{
				Severity: "error",
				Code:     "port_conflict",
				Message:  fmt.Sprintf("port %d conflicts between enabled inbounds %s (%s %s:%s) and %s (%s %s:%s)", c.Port, c.First.Name, c.First.Protocol, c.First.Listen, effectivePortExpr(c.First), c.Second.Name, c.Second.Protocol, c.Second.Listen, effectivePortExpr(c.Second)),
				Hint:     "assign distinct ports or disable conflicting inbounds",
				Command:  "m-ui inbound list --json",
			})
		}
	}

	outbounds, obErr := a.store.ListOutbounds(ctx, true)
	groups, grpErr := a.store.ListProxyGroups(ctx)
	if obErr == nil && grpErr == nil {
		validTargets := map[string]struct{}{
			protocol.TargetDirect: {},
			protocol.TargetReject: {},
		}
		for _, ob := range outbounds {
			validTargets[ob.Name] = struct{}{}
		}
		for _, g := range groups {
			validTargets[g.Name] = struct{}{}
		}
		if rs, err := loadRuleSet(ctx, a.store); err == nil {
			for idx, rule := range rs.Rules {
				if !rule.Enabled {
					continue
				}
				if _, ok := validTargets[rule.Outbound]; !ok {
					report.add(DiagnoseIssue{
						Severity: "error",
						Code:     "broken_rule_target",
						Message:  fmt.Sprintf("rule #%d (%s %s) references unknown or disabled target %q", idx+1, rule.Type, rule.Payload, rule.Outbound),
						Hint:     "enable the target outbound/group or update the rule",
						Command:  "m-ui rule list --json",
					})
				}
			}
			if _, ok := validTargets[rs.MatchOutbound]; !ok {
				report.add(DiagnoseIssue{
					Severity: "error",
					Code:     "broken_match_target",
					Message:  fmt.Sprintf("MATCH fallback references unknown or disabled target %q", rs.MatchOutbound),
					Hint:     "point MATCH to DIRECT, REJECT, or an enabled outbound/group",
					Command:  "m-ui rule list --json",
				})
			}
		}
	}

	if report.User == "" {
		return report
	}

	users, err := a.store.ListUsers(ctx)
	if err != nil {
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "store_error",
			Message:  "failed to query users",
			Hint:     "run 'm-ui doctor --json'",
		})
		return report
	}
	var target *store.User
	for i := range users {
		if users[i].Username == report.User {
			target = &users[i]
			break
		}
	}
	if target == nil {
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "user_not_found",
			Message:  fmt.Sprintf("user %q does not exist", report.User),
			Hint:     "check username spelling or create the user",
			Command:  fmt.Sprintf("m-ui user add --username %s --json", report.User),
		})
		return report
	}

	if !target.Enabled {
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "user_disabled",
			Message:  fmt.Sprintf("user %q is disabled", target.Username),
			Hint:     "re-enable the user after resolving any quota or expiry issues",
			Command:  fmt.Sprintf("m-ui user update %s --enabled=true --json", target.Username),
		})
	}
	if target.ExpiresAt != nil && *target.ExpiresAt <= now.Unix() {
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "user_expired",
			Message:  fmt.Sprintf("user %q expired at unix %d", target.Username, *target.ExpiresAt),
			Hint:     "extend or clear expires_at before re-enabling",
			Command:  fmt.Sprintf("m-ui user update %s --clear-expires --enabled=true --json", target.Username),
		})
	}
	if target.QuotaBytes != nil && *target.QuotaBytes > 0 {
		used := target.TrafficUp + target.TrafficDown
		if used >= *target.QuotaBytes {
			report.add(DiagnoseIssue{
				Severity: "error",
				Code:     "quota_exceeded",
				Message:  fmt.Sprintf("user %q exceeded traffic quota (%d / %d bytes)", target.Username, used, *target.QuotaBytes),
				Hint:     "increase quota_bytes or reset traffic counters",
				Command:  fmt.Sprintf("m-ui user reset-traffic %s --json", target.Username),
			})
		}
	}

	bindings, err := a.store.ListUserInboundBindings(ctx, target.ID)
	if err != nil {
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "store_error",
			Message:  "failed to inspect user inbound bindings",
		})
		return report
	}
	if len(bindings) == 0 {
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "no_inbound_binding",
			Message:  fmt.Sprintf("user %q is not bound to any inbound", target.Username),
			Hint:     "bind the user to at least one enabled inbound",
			Command:  fmt.Sprintf("m-ui user update %s --inbounds all --json", target.Username),
		})
		return report
	}

	inByID := make(map[int64]store.Inbound, len(inbounds))
	for _, in := range inbounds {
		inByID[in.ID] = in
	}
	enabledCount := 0
	disabledNames := []string{}
	for _, b := range bindings {
		in, ok := inByID[b.InboundID]
		if !ok {
			continue
		}
		if in.Enabled {
			enabledCount++
		} else {
			disabledNames = append(disabledNames, in.Name)
		}
	}
	if enabledCount == 0 {
		cmd := "m-ui inbound list --json"
		if len(disabledNames) > 0 {
			cmd = fmt.Sprintf("m-ui inbound enable %s --json", disabledNames[0])
		}
		report.add(DiagnoseIssue{
			Severity: "error",
			Code:     "all_bound_inbounds_disabled",
			Message:  fmt.Sprintf("user %q is only bound to disabled inbound(s): %s", target.Username, strings.Join(disabledNames, ", ")),
			Hint:     "enable at least one bound inbound or bind to an active inbound",
			Command:  cmd,
		})
	}
	return report
}
