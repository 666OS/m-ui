package service

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

func TestUpdateUserAtomicSingleApplyAndRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	paths := config.DefaultPaths(filepath.Join(dir, "data"), filepath.Join(dir, "run"), "mihomo")
	ctrl := &recordingController{}
	pipeline := mihomo.NewPipeline(paths, noopValidatorLimits{}, ctrl)
	app := NewApp(st, paths, pipeline, ctrl).WithPortChecker(func(string, int, string) error { return nil })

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
	beforeReloads := ctrl.reloadCalls.Load()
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
	if delta := ctrl.reloadCalls.Load() - beforeReloads; delta != 1 {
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
	ctrl.failNext.Store(true)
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
	beforeNote := ctrl.reloadCalls.Load()
	uNoteOnly, err := app.UpdateUserAtomic(ctx, UserUpdateInput{
		ID:       u1.ID,
		Username: u1.Username,
		Note:     "only-note-change",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("note-only UpdateUserAtomic: %v", err)
	}
	if delta := ctrl.reloadCalls.Load() - beforeNote; delta != 0 {
		t.Fatalf("expected note-only update to skip reload via hash match, got %d reloads", delta)
	}
	if _, bNote, _ := app.GetUser(ctx, u1.ID); uNoteOnly.Note != "only-note-change" || len(bNote) != 1 || bNote[0].InboundID != in2.ID {
		t.Fatalf("expected bindings preserved on omitted inbound_ids, got user=%+v bindings=%+v", uNoteOnly, bNote)
	}
}
