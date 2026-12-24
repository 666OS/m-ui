package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestRestoreFromSnapshotRestoresRuleProviders(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	snapPath := filepath.Join(dir, "snap.db")

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if _, err := st.CreateRuleProvider(ctx, RuleProvider{
		Name:            "cn_domain",
		Type:            "http",
		Behavior:        "domain",
		Format:          "yaml",
		URL:             "https://example.com/cn.yaml",
		Path:            "rule_providers/cn_domain.yaml",
		IntervalSeconds: 86400,
		SizeLimit:       16 * 1024 * 1024,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("CreateRuleProvider: %v", err)
	}
	if err := st.FlushTrafficBatch(ctx, nil, nil, "2026-12-22", TrafficDelta{Up: 100, Down: 200}); err != nil {
		t.Fatalf("FlushTrafficBatch: %v", err)
	}
	if err := st.VacuumInto(ctx, snapPath); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}

	if _, err := st.db.ExecContext(ctx, "DELETE FROM rule_providers;"); err != nil {
		t.Fatalf("delete rule_providers: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, "DELETE FROM traffic_daily;"); err != nil {
		t.Fatalf("delete traffic_daily: %v", err)
	}
	if _, err := st.CreateRuleProvider(ctx, RuleProvider{
		Name:            "extra_only",
		Type:            "inline",
		Behavior:        "domain",
		Format:          "yaml",
		Payload:         ".example.com",
		Enabled:         true,
	}); err != nil {
		t.Fatalf("CreateRuleProvider extra: %v", err)
	}

	if err := st.RestoreFromSnapshot(ctx, snapPath); err != nil {
		t.Fatalf("RestoreFromSnapshot: %v", err)
	}

	got, err := st.ListRuleProviders(ctx, false)
	if err != nil {
		t.Fatalf("ListRuleProviders: %v", err)
	}
	if len(got) != 1 || got[0].Name != "cn_domain" || got[0].URL != "https://example.com/cn.yaml" {
		t.Fatalf("expected restored rule_provider cn_domain, got %+v", got)
	}
	daily, err := st.GetTrafficDaily(ctx, "2026-12-22")
	if err != nil || daily.Up != 100 || daily.Down != 200 {
		t.Fatalf("expected restored traffic_daily {100,200}, got %+v err=%v", daily, err)
	}
}
