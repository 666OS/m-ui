package plan

import (
	"bytes"
	"testing"

	"github.com/666OS/m-ui/internal/protocol"
)

func TestExportDeterminismAndRedaction(t *testing.T) {
	docA := StateDocument{
		SchemaVersion: SchemaVersion,
		Users: []UserEntry{
			{Username: "bob", Enabled: true, SubToken: "tok-bob", Inbounds: []string{"z-in", "a-in"}},
			{Username: "alice", Enabled: true, SubToken: "tok-alice", Inbounds: []string{"a-in"}},
		},
		Inbounds: []InboundEntry{
			{Name: "z-in", Protocol: "vless", Listen: "0.0.0.0", Port: 443, Enabled: true, Config: map[string]any{"private_key": "PRIV_KEY"}},
			{Name: "a-in", Protocol: "socks5", Listen: "127.0.0.1", Port: 1080, Enabled: true},
		},
		Outbounds: []OutboundEntry{
			{Name: "out-b", Type: "socks5", Server: "203.0.113.20", Port: 1080, Enabled: true, Config: map[string]any{"password": "SECRET_PW"}},
			{Name: "out-a", Type: "direct", Enabled: true},
		},
		Rules: RuleSetEntry{
			Items:         []protocol.RuleSpec{{Enabled: true, Type: "DOMAIN-SUFFIX", Payload: "example.com", Outbound: "DIRECT"}},
			MatchOutbound: "DIRECT",
		},
		SystemConfig: SystemConfigEntry{
			LogLevel: "warning",
			DNS:      protocol.DefaultDNSConfig(),
			Sniffer:  protocol.DefaultSnifferConfig(),
		},
	}

	docB := StateDocument{
		SchemaVersion: SchemaVersion,
		Users:         []UserEntry{docA.Users[1], docA.Users[0]},
		Inbounds:      []InboundEntry{docA.Inbounds[1], docA.Inbounds[0]},
		Outbounds:     []OutboundEntry{docA.Outbounds[1], docA.Outbounds[0]},
		Rules:         docA.Rules,
		SystemConfig:  docA.SystemConfig,
	}
	docB.Users[1].Inbounds = []string{"a-in", "z-in"}

	yA, err := MarshalYAML(docA)
	if err != nil {
		t.Fatalf("MarshalYAML(docA): %v", err)
	}
	yB, err := MarshalYAML(docB)
	if err != nil {
		t.Fatalf("MarshalYAML(docB): %v", err)
	}
	if !bytes.Equal(yA, yB) {
		t.Fatalf("expected deterministic YAML:\n--- A ---\n%s\n--- B ---\n%s", yA, yB)
	}

	redacted := RedactDocument(docA)
	paths := ContainsRedacted(redacted)
	if len(paths) < 3 {
		t.Fatalf("expected redacted paths for sub_token, private_key, password, got %v", paths)
	}
	if len(ContainsRedacted(docA)) != 0 {
		t.Fatalf("expected no redacted paths in plaintext doc, got %v", ContainsRedacted(docA))
	}
}

func TestDiff(t *testing.T) {
	base := Normalize(StateDocument{
		SchemaVersion: SchemaVersion,
		Users: []UserEntry{
			{Username: "alice", Enabled: true, Note: "a"},
			{Username: "bob", Enabled: true, Note: "b"},
		},
		Rules: RuleSetEntry{MatchOutbound: "DIRECT"},
		SystemConfig: SystemConfigEntry{
			LogLevel: "warning",
			DNS:      protocol.DefaultDNSConfig(),
			Sniffer:  protocol.DefaultSnifferConfig(),
		},
	})
	target := Normalize(StateDocument{
		SchemaVersion: SchemaVersion,
		Users: []UserEntry{
			{Username: "alice", Enabled: true, Note: "a-updated"},
			{Username: "carol", Enabled: true, Note: "c"},
		},
		Rules: RuleSetEntry{
			Items:         []protocol.RuleSpec{{Enabled: true, Type: "DOMAIN-SUFFIX", Payload: "example.com", Outbound: "DIRECT"}},
			MatchOutbound: "DIRECT",
		},
		SystemConfig: base.SystemConfig,
	})

	d := Diff(base, target)
	if len(d.Users.Add) != 1 || d.Users.Add[0] != "carol" {
		t.Fatalf("unexpected user adds: %#v", d.Users.Add)
	}
	if len(d.Users.Update) != 1 || d.Users.Update[0] != "alice" {
		t.Fatalf("unexpected user updates: %#v", d.Users.Update)
	}
	if len(d.Users.Delete) != 1 || d.Users.Delete[0] != "bob" {
		t.Fatalf("unexpected user deletes: %#v", d.Users.Delete)
	}
	if !d.RulesChanged || d.SystemChanged {
		t.Fatalf("unexpected rule/system flags: %#v", d)
	}
	if d.TotalChanges != 4 || d.TotalDeletes != 1 {
		t.Fatalf("unexpected totals: %#v", d)
	}
}

func TestParseYAMLRejectsUnknownFields(t *testing.T) {
	bad := []byte("schema_version: 1\nunknown_field: boom\n")
	if _, err := ParseYAML(bad); err == nil {
		t.Fatal("expected ParseYAML to reject unknown field")
	}
}
