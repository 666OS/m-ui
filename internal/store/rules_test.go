package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "rules.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func columnNames(t *testing.T, s *Store, table string) []string {
	t.Helper()
	rows, err := s.DB().Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatalf("table_info: %v", err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan: %v", err)
		}
		cols = append(cols, c)
	}
	return cols
}

func TestMigrationDropsSubRulesAndInboundRouting(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	var n int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'sub_rules'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("sub_rules must be dropped, count=%d err=%v", n, err)
	}
	if slices.Contains(columnNames(t, s, "inbounds"), "routing_json") {
		t.Fatal("inbounds.routing_json must be dropped")
	}
	if !slices.Contains(columnNames(t, s, "rules"), "payload") {
		t.Fatal("rules table missing")
	}
}

func TestReplaceRulesOrderAndMatchPersistence(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	match, err := s.GetMatchOutbound(ctx)
	if err != nil || match != DefaultMatchOutbound {
		t.Fatalf("default match = %q err=%v", match, err)
	}
	if rules, err := s.ListRules(ctx); err != nil || len(rules) != 0 {
		t.Fatalf("expected empty rules, got %+v err=%v", rules, err)
	}

	in := []Rule{
		{Enabled: true, Type: "DOMAIN", Payload: "b.example.com", Outbound: "DIRECT"},
		{Enabled: false, Type: "IP-CIDR", Payload: "10.0.0.0/8", Outbound: "REJECT", NoResolve: true},
		{Enabled: true, Type: "DOMAIN", Payload: "a.example.com", Outbound: "DIRECT"},
	}
	if err := s.ReplaceRules(ctx, in, "REJECT"); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}
	got, err := s.ListRules(ctx)
	if err != nil || !slices.Equal(got, in) {
		t.Fatalf("order not preserved: %+v err=%v", got, err)
	}
	if match, _ := s.GetMatchOutbound(ctx); match != "REJECT" {
		t.Fatalf("match = %q", match)
	}

	next := []Rule{in[2], in[0]}
	if err := s.ReplaceRules(ctx, next, "REJECT"); err != nil {
		t.Fatalf("ReplaceRules 2: %v", err)
	}
	if got, _ := s.ListRules(ctx); !slices.Equal(got, next) {
		t.Fatalf("got %+v", got)
	}
	if c, _ := s.CountRules(ctx); c != 2 {
		t.Fatalf("count = %d", c)
	}

	bad := []Rule{{Enabled: true, Type: "GEOIP", Payload: "CN", Outbound: "DIRECT"}}
	if err := s.ReplaceRules(ctx, bad, "DIRECT"); err == nil {
		t.Fatal("expected CHECK failure for unsupported type")
	}
	if got, _ := s.ListRules(ctx); !slices.Equal(got, next) {
		t.Fatalf("failed replace must roll back, got %+v", got)
	}
	if match, _ := s.GetMatchOutbound(ctx); match != "REJECT" {
		t.Fatalf("failed replace must keep MATCH, got %q", match)
	}
}
