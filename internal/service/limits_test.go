package service

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func TestValidateUserLimitsAndSubscriptionUserInfo(t *testing.T) {
	neg := int64(-1)
	zero := int64(0)
	pos := int64(1024)

	if _, _, err := validateUserLimits(&neg, nil); err == nil {
		t.Fatal("expected error for negative quota_bytes")
	}
	if _, _, err := validateUserLimits(nil, &neg); err == nil {
		t.Fatal("expected error for negative expires_at")
	}
	q, e, err := validateUserLimits(&zero, &zero)
	if err != nil || q != nil || e != nil {
		t.Fatalf("expected 0 to normalize to nil, got q=%v e=%v err=%v", q, e, err)
	}
	q, e, err = validateUserLimits(&pos, &pos)
	if err != nil || q == nil || *q != 1024 || e == nil || *e != 1024 {
		t.Fatalf("expected 1024/1024, got q=%v e=%v err=%v", q, e, err)
	}

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "sub.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	app := NewApp(st, config.DefaultPaths(dir, dir, "mihomo"), nil, &fakeController{})

	unlimited, err := app.CreateUserWithLimits(ctx, "free", "", true, nil, nil)
	if err != nil {
		t.Fatalf("CreateUserWithLimits unlimited: %v", err)
	}
	info, ok, err := app.SubscriptionUserInfo(ctx, unlimited.SubToken)
	if err != nil || !ok || info != "upload=0; download=0; total=0; expire=0" {
		t.Fatalf("unexpected unlimited header: ok=%v info=%q err=%v", ok, info, err)
	}

	quota := int64(5000)
	exp := time.Now().Add(time.Hour).Unix()
	bounded, err := app.CreateUserWithLimits(ctx, "pro", "", true, &quota, &exp)
	if err != nil {
		t.Fatalf("CreateUserWithLimits bounded: %v", err)
	}
	_ = st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{bounded.ID: {Up: 100, Down: 200}})
	info, ok, err = app.SubscriptionUserInfo(ctx, bounded.SubToken)
	if err != nil || !ok || info != "upload=100; download=200; total=5000; expire="+formatInt64(exp) {
		t.Fatalf("unexpected bounded header: ok=%v info=%q err=%v", ok, info, err)
	}
}

func formatInt64(v int64) string {
	b := make([]byte, 0, 20)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}

func TestEnforceLimitsReenableGuardAndManualKicks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "limits.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	paths := config.DefaultPaths(filepath.Join(dir, "data"), filepath.Join(dir, "run"), "mihomo")
	ctrl := &fakeController{}
	pipeline := mihomo.NewPipeline(paths, &fakeValidator{}, ctrl)
	app := NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })

	inb, err := app.CreateInbound(ctx, store.Inbound{
		Name: "vless-1", Protocol: protocol.TypeVLESS, Port: 443, Enabled: true, ConfigJSON: testVLESSRealityConfigJSON,
	})
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	quota := int64(1000)
	past := time.Now().Add(-10 * time.Second).Unix()
	future := time.Now().Add(time.Hour).Unix()

	overUser, err := app.CreateUserWithLimits(ctx, "over", "", true, &quota, &future)
	if err != nil {
		t.Fatalf("create over: %v", err)
	}
	expUser, err := app.CreateUserWithLimits(ctx, "exp", "", true, nil, &past)
	if err != nil {
		t.Fatalf("create exp: %v", err)
	}
	okUser, err := app.CreateUserWithLimits(ctx, "ok", "", true, &quota, &future)
	if err != nil {
		t.Fatalf("create ok: %v", err)
	}
	for _, uid := range []int64{overUser.ID, expUser.ID, okUser.ID} {
		if _, err := app.ReplaceUserInbounds(ctx, uid, []int64{inb.ID}); err != nil {
			t.Fatalf("ReplaceUserInbounds(%d): %v", uid, err)
		}
	}

	if err := st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{overUser.ID: {Up: 400, Down: 600}}); err != nil {
		t.Fatalf("AddUserTrafficBatch: %v", err)
	}
	if body, err := app.RenderSubscription(ctx, overUser.SubToken, "raw", "example.com"); err != nil || body != "" {
		t.Fatalf("expected immediate subscription guard for over-quota user, got %q err=%v", body, err)
	}
	if _, ok, err := app.SubscriptionUserInfo(ctx, expUser.SubToken); err != nil || ok {
		t.Fatalf("expected immediate SubscriptionUserInfo block for expired user, got ok=%v err=%v", ok, err)
	}

	app.Collector().SetIndex(map[string]map[string]int64{
		"vless-1": {"over": overUser.ID, "exp": expUser.ID, "ok": okUser.ID},
	})
	app.Collector().ProcessSnapshot(mihomo.ConnectionSnapshot{
		Connections: []mihomo.Connection{
			{ID: "conn-over", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "over"}},
			{ID: "conn-exp", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "exp"}},
			{ID: "conn-ok", Metadata: mihomo.ConnectionMetadata{InboundName: "vless-1", InboundUser: "ok"}},
		},
	})

	reloadsBefore := ctrl.reloads.Load()
	ctrl.failReload.Store(true)
	if _, err := app.EnforceLimits(ctx); err == nil {
		t.Fatal("expected EnforceLimits to fail when ReloadConfig fails")
	}
	if ctrl.reloads.Load() <= reloadsBefore {
		t.Fatal("expected EnforceLimits to attempt ReloadConfig")
	}
	if uOverAfterFail, _, _ := app.GetUser(ctx, overUser.ID); !uOverAfterFail.Enabled {
		t.Fatalf("expected overUser rolled back to enabled=true after reload failure")
	}
	if uExpAfterFail, _, _ := app.GetUser(ctx, expUser.ID); !uExpAfterFail.Enabled {
		t.Fatalf("expected expUser rolled back to enabled=true after reload failure")
	}
	if len(ctrl.Deleted()) != 0 {
		t.Fatalf("expected no connections kicked on failed EnforceLimits, got %v", ctrl.Deleted())
	}

	reloadsBefore = ctrl.reloads.Load()
	disabled, err := app.EnforceLimits(ctx)
	if err != nil {
		t.Fatalf("EnforceLimits: %v", err)
	}
	if ctrl.reloads.Load() != reloadsBefore+1 {
		t.Fatalf("expected EnforceLimits to trigger 1 ReloadConfig, got delta=%d", ctrl.reloads.Load()-reloadsBefore)
	}
	slices.Sort(disabled)
	wantDisabled := []int64{overUser.ID, expUser.ID}
	slices.Sort(wantDisabled)
	if !slices.Equal(disabled, wantDisabled) {
		t.Fatalf("EnforceLimits disabled=%v, want %v", disabled, wantDisabled)
	}
	deleted := ctrl.Deleted()
	slices.Sort(deleted)
	if !slices.Equal(deleted, []string{"conn-exp", "conn-over"}) {
		t.Fatalf("expected [conn-exp conn-over] kicked, got %v", deleted)
	}

	_, err = app.SetUserEnabled(ctx, overUser.ID, true)
	var appErr *errs.AppError
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeQuotaExceeded {
		t.Fatalf("expected quota_exceeded error, got %v", err)
	}
	if strings.Contains(appErr.Hint, "quota_bytes") || strings.Contains(appErr.Hint, "expires_at") {
		t.Fatalf("hint must not expose internal field names: %q", appErr.Hint)
	}
	_, err = app.SetUserEnabled(ctx, expUser.ID, true)
	if !errors.As(err, &appErr) || appErr.Code != errs.CodeUserExpired {
		t.Fatalf("expected user_expired error, got %v", err)
	}
	if strings.Contains(appErr.Hint, "quota_bytes") || strings.Contains(appErr.Hint, "expires_at") {
		t.Fatalf("hint must not expose internal field names: %q", appErr.Hint)
	}

	if _, err := app.ResetUserTraffic(ctx, overUser.ID); err != nil {
		t.Fatalf("ResetUserTraffic: %v", err)
	}
	if _, err := app.SetUserEnabled(ctx, overUser.ID, true); err != nil {
		t.Fatalf("SetUserEnabled after reset: %v", err)
	}

	if _, err := app.UpdateUserWithLimits(ctx, expUser.ID, expUser.Username, "", true, false, nil, true, nil); err != nil {
		t.Fatalf("UpdateUserWithLimits clear expiry: %v", err)
	}

	if _, err := app.SetUserEnabled(ctx, okUser.ID, false); err != nil {
		t.Fatalf("manual disable okUser: %v", err)
	}
	if !slices.Contains(ctrl.Deleted(), "conn-ok") {
		t.Fatalf("expected conn-ok to be kicked on manual disable, got %v", ctrl.Deleted())
	}
}

func TestRollbackAndRestoreFidelity(t *testing.T) {
	ctx := context.Background()
	app, _, st, _, ctrl := newTestApp(t)

	inb, err := app.CreateInbound(ctx, store.Inbound{
		Name: "in-rb", Protocol: protocol.TypeSS2022, Listen: "127.0.0.1", Port: 25111, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FlushTrafficBatch(ctx, nil, map[string]store.TrafficDelta{
		inb.Name: {Up: 123456, Down: 654321},
	}, "", store.TrafficDelta{}); err != nil {
		t.Fatal(err)
	}

	past := time.Now().Add(-time.Hour).Unix()
	quota := int64(100)
	uExp, err := app.CreateUserWithLimits(ctx, "exp-rb", "", true, &quota, &past)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, uExp.ID, []int64{inb.ID}); err != nil {
		t.Fatal(err)
	}
	uExp.ResetDay = 15
	uExp.LastResetAt = 1700000000
	uExp.DisabledReason = "quota"
	if _, err := st.UpdateUser(ctx, uExp); err != nil {
		t.Fatal(err)
	}
	ctrl.failReload.Store(true)
	if err := app.DeleteUser(ctx, uExp.ID); err == nil {
		t.Fatal("expected DeleteUser to fail on reload error")
	}
	restoredUser, err := st.GetUser(ctx, uExp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restoredUser.ResetDay != 15 || restoredUser.LastResetAt != 1700000000 || restoredUser.DisabledReason != "quota" {
		t.Fatalf("RestoreUser lost fields: %+v", restoredUser)
	}

	ctrl.failReload.Store(true)
	if err := app.DeleteInbound(ctx, inb.ID); err == nil {
		t.Fatal("expected DeleteInbound to fail on reload error")
	}
	restoredInb, err := st.GetInbound(ctx, inb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restoredInb.TrafficUp != 123456 || restoredInb.TrafficDown != 654321 {
		t.Fatalf("RestoreInbound lost traffic counters: up=%d down=%d", restoredInb.TrafficUp, restoredInb.TrafficDown)
	}

	uReset, err := app.CreateUserWithLimits(ctx, "reset-rb", "", true, &quota, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, uReset.ID, []int64{inb.ID}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddUserTrafficBatch(ctx, map[int64]store.TrafficDelta{
		uReset.ID: {Up: 200, Down: 300},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.SetUserResetDay(ctx, uReset.ID, 1); err != nil {
		t.Fatal(err)
	}
	app.Collector().RestorePending(map[int64]store.TrafficDelta{
		uReset.ID: {Up: 77, Down: 88},
	})
	uExpClear, err := st.GetUser(ctx, uExp.ID)
	if err != nil {
		t.Fatal(err)
	}
	uExpClear.ResetDay = 0
	uExpClear.Enabled = true
	uExpClear.DisabledReason = ""
	if _, err := st.UpdateUser(ctx, uExpClear); err != nil {
		t.Fatal(err)
	}

	nextMonth := time.Now().UTC().AddDate(0, 1, 0)
	nextCycle := time.Date(nextMonth.Year(), nextMonth.Month(), 1, 0, 5, 0, 0, time.UTC)
	ctrl.failReload.Store(true)
	if _, err := app.enforceLimitsWithTime(ctx, true, nextCycle); err == nil {
		t.Fatal("expected enforceLimitsWithTime to fail on reload error")
	}

	afterExp, err := st.GetUser(ctx, uExp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !afterExp.Enabled || afterExp.DisabledReason != "" {
		t.Fatalf("expected rolled-back disabled user enabled with empty reason, got %+v", afterExp)
	}

	afterReset, err := st.GetUser(ctx, uReset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterReset.TrafficUp != 200 || afterReset.TrafficDown != 300 {
		t.Fatalf("expected monthly reset rolled back on reload failure, got up=%d down=%d", afterReset.TrafficUp, afterReset.TrafficDown)
	}
	pending := app.Collector().DrainPending()
	if pending[uReset.ID].Up != 77 || pending[uReset.ID].Down != 88 {
		t.Fatalf("expected pending traffic preserved on reload failure, got %+v", pending[uReset.ID])
	}
}

func TestUpdateUserAtomicSingleApplyAndRollback(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, ctrl := newTestApp(t)

	in1, err := app.CreateInbound(ctx, store.Inbound{
		Name: "ss-1", Protocol: protocol.TypeSS2022, Port: 21001, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create in1: %v", err)
	}
	in2, err := app.CreateInbound(ctx, store.Inbound{
		Name: "ss-2", Protocol: protocol.TypeSS2022, Port: 21002, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create in2: %v", err)
	}
	snellIn, err := app.CreateInbound(ctx, store.Inbound{
		Name: "snell-1", Protocol: protocol.TypeSnell, Port: 21003, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create snell: %v", err)
	}

	u1, err := app.CreateUser(ctx, "alice", "orig-note", true)
	if err != nil {
		t.Fatalf("create u1: %v", err)
	}
	u2, err := app.CreateUser(ctx, "bob", "", true)
	if err != nil {
		t.Fatalf("create u2: %v", err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, u1.ID, []int64{in1.ID}); err != nil {
		t.Fatalf("bind u1: %v", err)
	}
	if _, err := app.ReplaceUserInbounds(ctx, u2.ID, []int64{snellIn.ID}); err != nil {
		t.Fatalf("bind u2 snell: %v", err)
	}

	// Single atomic update (note + quota + reset_day + swap inbound binding) -> exactly 1 reload
	beforeReloads := ctrl.reloads.Load()
	quota := int64(5 << 30)
	resetDay := 15
	updated, err := app.UpdateUserAtomic(ctx, UserUpdateInput{
		ID:          u1.ID,
		Username:    u1.Username,
		Note:        "new-note",
		Enabled:     true,
		SetQuota:    true,
		QuotaBytes:  &quota,
		ResetDay:    &resetDay,
		SetInbounds: true,
		InboundIDs:  []int64{in2.ID},
	})
	if err != nil {
		t.Fatalf("UpdateUserAtomic: %v", err)
	}
	if delta := ctrl.reloads.Load() - beforeReloads; delta != 1 {
		t.Fatalf("expected exactly 1 reload for atomic update, got %d", delta)
	}
	if updated.Note != "new-note" || updated.QuotaBytes == nil || *updated.QuotaBytes != quota || updated.ResetDay != 15 {
		t.Fatalf("unexpected updated user: %+v", updated)
	}
	_, bAfter, err := app.GetUser(ctx, u1.ID)
	if err != nil || len(bAfter) != 1 || bAfter[0].InboundID != in2.ID {
		t.Fatalf("expected binding swapped to in2, got %+v err=%v", bAfter, err)
	}

	// Conflict (Snell already bound to bob) -> NO partial update to note/reset_day/bindings
	badDay := 20
	if _, err := app.UpdateUserAtomic(ctx, UserUpdateInput{
		ID:          u1.ID,
		Username:    u1.Username,
		Note:        "should-not-stick",
		Enabled:     true,
		ResetDay:    &badDay,
		SetInbounds: true,
		InboundIDs:  []int64{snellIn.ID},
	}); err == nil {
		t.Fatal("expected Snell conflict error")
	}
	uCheck, bCheck, _ := app.GetUser(ctx, u1.ID)
	if uCheck.Note != "new-note" || uCheck.ResetDay != 15 || len(bCheck) != 1 || bCheck[0].InboundID != in2.ID {
		t.Fatalf("expected full rollback on Snell conflict, got user=%+v bindings=%+v", uCheck, bCheck)
	}

	// Reload failure -> DB fields AND bindings BOTH rolled back
	ctrl.failReload.Store(true)
	rbDay := 25
	if _, err := app.UpdateUserAtomic(ctx, UserUpdateInput{
		ID:          u1.ID,
		Username:    u1.Username,
		Note:        "reload-fail-note",
		Enabled:     true,
		ResetDay:    &rbDay,
		SetInbounds: true,
		InboundIDs:  []int64{in1.ID},
	}); err == nil {
		t.Fatal("expected reload failure error")
	}
	uAfterRB, bAfterRB, _ := app.GetUser(ctx, u1.ID)
	if uAfterRB.Note != "new-note" || uAfterRB.ResetDay != 15 || len(bAfterRB) != 1 || bAfterRB[0].InboundID != in2.ID {
		t.Fatalf("expected full DB rollback on reload fail, got user=%+v bindings=%+v", uAfterRB, bAfterRB)
	}

	// Note-only change (SetInbounds=false) preserves bindings AND skips reload
	beforeNote := ctrl.reloads.Load()
	uNoteOnly, err := app.UpdateUserAtomic(ctx, UserUpdateInput{
		ID:       u1.ID,
		Username: u1.Username,
		Note:     "only-note-change",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("note-only UpdateUserAtomic: %v", err)
	}
	if delta := ctrl.reloads.Load() - beforeNote; delta != 0 {
		t.Fatalf("expected note-only update to skip reload via hash match, got %d reloads", delta)
	}
	if _, bNote, _ := app.GetUser(ctx, u1.ID); uNoteOnly.Note != "only-note-change" || len(bNote) != 1 || bNote[0].InboundID != in2.ID {
		t.Fatalf("expected bindings preserved on omitted inbound_ids, got user=%+v bindings=%+v", uNoteOnly, bNote)
	}
}
