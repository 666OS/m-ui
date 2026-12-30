package main

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/store"
)

func TestResetAdminPassword(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "m-ui.db")

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	oldHash, _ := auth.HashPassword("OldPassword!123")
	_ = st.SetSetting(ctx, store.SettingAdminPasswordHash, oldHash)
	_ = st.SetSetting(ctx, store.SettingMustChangePassword, "false")
	_ = st.Close()

	newPW, err := resetAdminPassword(ctx, dbPath)
	if err != nil {
		t.Fatalf("resetAdminPassword: %v", err)
	}
	if len(newPW) < 8 {
		t.Fatalf("expected strong generated password, got %q", newPW)
	}

	st2, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })

	hash, ok, err := st2.GetSetting(ctx, store.SettingAdminPasswordHash)
	if err != nil || !ok {
		t.Fatalf("read password hash: ok=%v err=%v", ok, err)
	}
	if auth.VerifyPassword(hash, "OldPassword!123") {
		t.Fatal("old password must no longer be valid after reset-admin")
	}
	if !auth.VerifyPassword(hash, newPW) {
		t.Fatal("new password must match stored bcrypt hash")
	}
	mustChange, _, _ := st2.GetSetting(ctx, store.SettingMustChangePassword)
	if mustChange != "true" {
		t.Fatalf("expected must_change_password=true, got %q", mustChange)
	}
}

func TestResetAdminCreatesMissingDir(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nested", "missing", "m-ui.db")
	pw, err := resetAdminPassword(context.Background(), dbPath)
	if err != nil || len(pw) < 8 {
		t.Fatalf("expected resetAdminPassword to create missing parent dir, got pw=%q err=%v", pw, err)
	}
}

func TestRunTrafficFlusherWaitsForStreamDoneBeforeFinalFlush(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	streamDone := make(chan struct{})
	var snapshotRecorded atomic.Bool
	var sawSnapshotOnFlush atomic.Bool
	flushDone := make(chan struct{})

	go func() {
		defer close(flushDone)
		runTrafficFlusher(ctx, streamDone, time.Hour, func(context.Context) error {
			sawSnapshotOnFlush.Store(snapshotRecorded.Load())
			return nil
		}, nil, nil)
	}()

	cancel()
	time.Sleep(25 * time.Millisecond)
	snapshotRecorded.Store(true)
	close(streamDone)

	select {
	case <-flushDone:
	case <-time.After(time.Second):
		t.Fatal("flusher did not exit after streamDone closed")
	}
	if !sawSnapshotOnFlush.Load() {
		t.Fatal("final flush ran before streamDone closed")
	}
}
