package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/store"
)

func TestMonthlyResetBoundaryAndEnforcement(t *testing.T) {
	if _, ok := monthlyResetBoundary(time.Date(2026, 2, 28, 12, 0, 0, 0, time.UTC), 0); ok {
		t.Fatal("expected reset_day=0 to return false")
	}

	bFeb, ok := monthlyResetBoundary(time.Date(2026, 2, 28, 0, 0, 0, 0, time.UTC), 31)
	if !ok || !bFeb.Equal(time.Date(2026, 2, 28, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected Feb 28 boundary for reset_day=31 in non-leap year, got %v ok=%v", bFeb, ok)
	}
	bLeap, ok := monthlyResetBoundary(time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC), 31)
	if !ok || !bLeap.Equal(time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected Feb 29 boundary for reset_day=31 in leap year, got %v ok=%v", bLeap, ok)
	}

	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	uNone, err := app.CreateUserWithLimits(ctx, "u-none", "", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetUserResetDay(ctx, uNone.ID, 32); err == nil {
		t.Fatal("expected error for reset_day=32")
	} else {
		var appErr *errs.AppError
		if !errors.As(err, &appErr) || appErr.Code != errs.CodeValidationError {
			t.Fatalf("expected validation_error, got %v", err)
		}
	}

	quota := int64(100)
	uQuota, err := app.CreateUserWithLimits(ctx, "u-quota", "", true, &quota, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetUserResetDay(ctx, uQuota.ID, 1); err != nil {
		t.Fatal(err)
	}

	uManual, err := app.CreateUserWithLimits(ctx, "u-manual", "", true, &quota, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetUserResetDay(ctx, uManual.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetUserEnabled(ctx, uManual.ID, false); err != nil {
		t.Fatal(err)
	}

	if err := st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{
		uNone.ID:   {Up: 50, Down: 50},
		uQuota.ID:  {Up: 80, Down: 80},
		uManual.ID: {Up: 40, Down: 40},
	}); err != nil {
		t.Fatal(err)
	}

	tBefore := time.Now().UTC()
	disabled, err := app.enforceLimitsWithTime(ctx, false, tBefore)
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 1 || disabled[0] != uQuota.ID {
		t.Fatalf("expected uQuota disabled without premature reset, got %v", disabled)
	}
	gotImmediate, _ := st.GetUser(ctx, uNone.ID)
	if gotImmediate.TrafficUp != 50 || gotImmediate.TrafficDown != 50 {
		t.Fatalf("expected uNone untouched, got %+v", gotImmediate)
	}
	gotQuotaDisabled, _ := st.GetUser(ctx, uQuota.ID)
	if gotQuotaDisabled.Enabled || gotQuotaDisabled.DisabledReason != "quota" || gotQuotaDisabled.TrafficUp != 80 {
		t.Fatalf("expected disabled_reason=quota with traffic preserved, got %+v", gotQuotaDisabled)
	}

	tNextMonth := time.Date(tBefore.Year(), tBefore.Month()+1, 1, 0, 5, 0, 0, time.UTC)
	if _, err := app.enforceLimitsWithTime(ctx, false, tNextMonth); err != nil {
		t.Fatal(err)
	}

	gotNone, _ := st.GetUser(ctx, uNone.ID)
	if gotNone.TrafficUp != 50 || gotNone.TrafficDown != 50 {
		t.Fatalf("expected reset_day=0 user untouched, got %+v", gotNone)
	}

	gotQuota, _ := st.GetUser(ctx, uQuota.ID)
	if gotQuota.TrafficUp != 0 || gotQuota.TrafficDown != 0 || !gotQuota.Enabled || gotQuota.DisabledReason != "" {
		t.Fatalf("expected quota-disabled user reset and re-enabled, got %+v", gotQuota)
	}

	gotManual, _ := st.GetUser(ctx, uManual.ID)
	if gotManual.TrafficUp != 0 || gotManual.TrafficDown != 0 || gotManual.Enabled || gotManual.DisabledReason != "manual" {
		t.Fatalf("expected manual-disabled user traffic reset but stayed disabled, got %+v", gotManual)
	}

	if err := st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{
		uQuota.ID: {Up: 10, Down: 10},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.enforceLimitsWithTime(ctx, false, tNextMonth.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	gotQuotaAgain, _ := st.GetUser(ctx, uQuota.ID)
	if gotQuotaAgain.TrafficUp != 10 || gotQuotaAgain.TrafficDown != 10 {
		t.Fatalf("expected monthly reset idempotent within same cycle, got %+v", gotQuotaAgain)
	}
}

func TestFirstTimeResetDayDoesNotWipeExistingTraffic(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, _ := newTestApp(t)

	u, err := app.CreateUserWithLimits(ctx, "existing-heavy", "", true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const fiveGB = int64(5 * 1024 * 1024 * 1024)
	if err := st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{
		u.ID: {Up: fiveGB, Down: 0},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetUserResetDay(ctx, u.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := app.EnforceLimits(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.TrafficUp != fiveGB {
		t.Fatalf("expected existing 5GB traffic preserved after enabling reset_day, got %d", after.TrafficUp)
	}
	if after.LastResetAt <= 0 {
		t.Fatalf("expected last_reset_at initialized > 0, got %d", after.LastResetAt)
	}

	nextMonth := time.Now().UTC().AddDate(0, 1, 0)
	nextCycle := time.Date(nextMonth.Year(), nextMonth.Month(), 1, 0, 5, 0, 0, time.UTC)
	if _, err := app.enforceLimitsWithTime(ctx, false, nextCycle); err != nil {
		t.Fatal(err)
	}
	resetAfter, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resetAfter.TrafficUp != 0 {
		t.Fatalf("expected traffic reset on next monthly boundary, got %d", resetAfter.TrafficUp)
	}
}
