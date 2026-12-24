package service

import (
	"context"
	"fmt"
	"testing"
)

func TestSubCacheSkipsUntrustedFallbackHost(t *testing.T) {
	ctx := context.Background()
	app, _, _, _, _ := newTestApp(t)

	u, err := app.CreateUser(ctx, "sub-cache-u", "", true)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Without public_host configured, rotating fallbackHost must not populate subCache.
	for i := 0; i < 10; i++ {
		if _, err := app.RenderSubscriptionCached(ctx, u.SubToken, "base64", fmt.Sprintf("evil-%d.example", i), "ipv4"); err != nil {
			t.Fatalf("RenderSubscriptionCached %d: %v", i, err)
		}
	}
	snap, err := app.loadStateSnapshot(ctx)
	if err != nil {
		t.Fatalf("loadStateSnapshot: %v", err)
	}
	snap.subMu.Lock()
	count := len(snap.subCache)
	snap.subMu.Unlock()
	if count != 0 {
		t.Fatalf("expected subCache to stay empty without public_host, got %d entries", count)
	}

	// With public_host configured, subscription response is cached under that host.
	if _, err := app.SetPublicHost(ctx, "panel.example.com"); err != nil {
		t.Fatalf("SetPublicHost: %v", err)
	}
	if _, err := app.RenderSubscriptionCached(ctx, u.SubToken, "base64", "evil-a.example", "ipv4"); err != nil {
		t.Fatalf("RenderSubscriptionCached with public_host: %v", err)
	}
	if _, err := app.RenderSubscriptionCached(ctx, u.SubToken, "base64", "evil-b.example", "ipv4"); err != nil {
		t.Fatalf("RenderSubscriptionCached with public_host #2: %v", err)
	}
	snap, err = app.loadStateSnapshot(ctx)
	if err != nil {
		t.Fatalf("loadStateSnapshot after public_host: %v", err)
	}
	snap.subMu.Lock()
	count = len(snap.subCache)
	snap.subMu.Unlock()
	if count != 1 {
		t.Fatalf("expected 1 cached entry with public_host configured, got %d", count)
	}
}
