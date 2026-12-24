package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/redact"
)

const (
	SchemaVersion = 1
	RedactedValue = redact.Placeholder
)

type StateDocument struct {
	SchemaVersion int                 `yaml:"schema_version" json:"schema_version"`
	Users         []UserEntry         `yaml:"users" json:"users"`
	Inbounds      []InboundEntry      `yaml:"inbounds" json:"inbounds"`
	Outbounds     []OutboundEntry     `yaml:"outbounds" json:"outbounds"`
	ProxyGroups   []ProxyGroupEntry   `yaml:"proxy_groups" json:"proxy_groups"`
	Rules         RuleSetEntry        `yaml:"rules" json:"rules"`
	SystemConfig  SystemConfigEntry   `yaml:"system_config" json:"system_config"`
}

type UserEntry struct {
	Username   string   `yaml:"username" json:"username"`
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	Note       string   `yaml:"note,omitempty" json:"note,omitempty"`
	SubToken   string   `yaml:"sub_token,omitempty" json:"sub_token,omitempty"`
	QuotaBytes *int64   `yaml:"quota_bytes,omitempty" json:"quota_bytes,omitempty"`
	ExpiresAt  *int64   `yaml:"expires_at,omitempty" json:"expires_at,omitempty"`
	Inbounds   []string `yaml:"inbounds,omitempty" json:"inbounds,omitempty"`
}

type InboundEntry struct {
	Name     string         `yaml:"name" json:"name"`
	Protocol string         `yaml:"protocol" json:"protocol"`
	Listen   string         `yaml:"listen" json:"listen"`
	Port     int            `yaml:"port" json:"port"`
	PortSpec string         `yaml:"port_spec,omitempty" json:"port_spec,omitempty"`
	Enabled  bool           `yaml:"enabled" json:"enabled"`
	CertID   *int64         `yaml:"cert_id,omitempty" json:"cert_id,omitempty"`
	Config   map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

type OutboundEntry struct {
	Name    string         `yaml:"name" json:"name"`
	Type    string         `yaml:"type" json:"type"`
	Server  string         `yaml:"server,omitempty" json:"server,omitempty"`
	Port    int            `yaml:"port,omitempty" json:"port,omitempty"`
	Enabled bool           `yaml:"enabled" json:"enabled"`
	Note    string         `yaml:"note,omitempty" json:"note,omitempty"`
	Config  map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

type ProxyGroupEntry struct {
	Name                       string   `yaml:"name" json:"name"`
	Type                       string   `yaml:"type" json:"type"`
	Proxies                    []string `yaml:"proxies" json:"proxies"`
	protocol.ProxyGroupOptions `yaml:",inline" json:",inline"`
}

type RuleSetEntry struct {
	Items         []protocol.RuleSpec `yaml:"items" json:"items"`
	MatchOutbound string              `yaml:"match_outbound" json:"match_outbound"`
}

type SystemConfigEntry struct {
	PublicHost string                 `yaml:"public_host,omitempty" json:"public_host,omitempty"`
	LogLevel   string                 `yaml:"log_level" json:"log_level"`
	IPv6       bool                   `yaml:"ipv6" json:"ipv6"`
	DNS        protocol.DNSConfig     `yaml:"dns" json:"dns"`
	Sniffer    protocol.SnifferConfig `yaml:"sniffer" json:"sniffer"`
}

func Normalize(doc StateDocument) StateDocument {
	if doc.SchemaVersion == 0 {
		doc.SchemaVersion = SchemaVersion
	}
	if doc.Users == nil {
		doc.Users = []UserEntry{}
	}
	for i := range doc.Users {
		if doc.Users[i].Inbounds != nil {
			doc.Users[i].Inbounds = slices.Clone(doc.Users[i].Inbounds)
			sort.Strings(doc.Users[i].Inbounds)
		}
	}
	sort.Slice(doc.Users, func(i, j int) bool {
		return doc.Users[i].Username < doc.Users[j].Username
	})

	if doc.Inbounds == nil {
		doc.Inbounds = []InboundEntry{}
	}
	sort.Slice(doc.Inbounds, func(i, j int) bool {
		return doc.Inbounds[i].Name < doc.Inbounds[j].Name
	})

	if doc.Outbounds == nil {
		doc.Outbounds = []OutboundEntry{}
	}
	sort.Slice(doc.Outbounds, func(i, j int) bool {
		return doc.Outbounds[i].Name < doc.Outbounds[j].Name
	})

	if doc.ProxyGroups == nil {
		doc.ProxyGroups = []ProxyGroupEntry{}
	}
	sort.Slice(doc.ProxyGroups, func(i, j int) bool {
		return doc.ProxyGroups[i].Name < doc.ProxyGroups[j].Name
	})

	if doc.Rules.Items == nil {
		doc.Rules.Items = []protocol.RuleSpec{}
	}
	return doc
}

func RedactDocument(doc StateDocument) StateDocument {
	doc = Normalize(doc)
	b, err := json.Marshal(doc)
	if err != nil {
		return doc
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return doc
	}
	scrubbed := redact.Value(generic)
	sb, err := json.Marshal(scrubbed)
	if err != nil {
		return doc
	}
	var out StateDocument
	if err := json.Unmarshal(sb, &out); err != nil {
		return doc
	}
	return Normalize(out)
}

func ContainsRedacted(doc StateDocument) []string {
	b, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return nil
	}
	return redact.FindRedacted(generic)
}

func MarshalYAML(doc StateDocument) ([]byte, error) {
	return yaml.Marshal(Normalize(doc))
}

func ParseYAML(data []byte) (StateDocument, error) {
	var doc StateDocument
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return StateDocument{}, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid state YAML: %v", err), "verify YAML syntax and field names match 'm-ui export --reveal'", err)
	}
	if doc.SchemaVersion != SchemaVersion {
		return StateDocument{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("unsupported schema_version %d (expected %d)", doc.SchemaVersion, SchemaVersion),
			"generate a base file using 'm-ui export --reveal'",
			nil,
		)
	}
	return Normalize(doc), nil
}

type ObjectDiff struct {
	Add    []string `json:"add,omitempty"`
	Update []string `json:"update,omitempty"`
	Delete []string `json:"delete,omitempty"`
}

func (d ObjectDiff) total() int   { return len(d.Add) + len(d.Update) + len(d.Delete) }
func (d ObjectDiff) deletes() int { return len(d.Delete) }

type DiffSummary struct {
	Users         ObjectDiff `json:"users"`
	Inbounds      ObjectDiff `json:"inbounds"`
	Outbounds     ObjectDiff `json:"outbounds"`
	ProxyGroups   ObjectDiff `json:"proxy_groups"`
	RulesChanged  bool       `json:"rules_changed"`
	SystemChanged bool       `json:"system_config_changed"`
	TotalChanges  int        `json:"total_changes"`
	TotalDeletes  int        `json:"total_deletes"`
}

func diffByKey[T any](cur, tgt []T, key func(T) string) ObjectDiff {
	cm := make(map[string]T, len(cur))
	for _, x := range cur {
		cm[key(x)] = x
	}
	tm := make(map[string]T, len(tgt))
	for _, x := range tgt {
		tm[key(x)] = x
	}
	var d ObjectDiff
	for k, tv := range tm {
		cv, ok := cm[k]
		if !ok {
			d.Add = append(d.Add, k)
		} else if !canonicalEqual(cv, tv) {
			d.Update = append(d.Update, k)
		}
	}
	for k := range cm {
		if _, ok := tm[k]; !ok {
			d.Delete = append(d.Delete, k)
		}
	}
	sort.Strings(d.Add)
	sort.Strings(d.Update)
	sort.Strings(d.Delete)
	return d
}

func canonicalEqual(a, b any) bool {
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return reflect.DeepEqual(a, b)
	}
	var av, bv any
	if json.Unmarshal(ab, &av) != nil || json.Unmarshal(bb, &bv) != nil {
		return string(ab) == string(bb)
	}
	return reflect.DeepEqual(av, bv)
}

func Diff(current, target StateDocument) DiffSummary {
	current = Normalize(current)
	target = Normalize(target)

	var s DiffSummary
	s.Users = diffByKey(current.Users, target.Users, func(u UserEntry) string { return u.Username })
	s.Inbounds = diffByKey(current.Inbounds, target.Inbounds, func(i InboundEntry) string { return i.Name })
	s.Outbounds = diffByKey(current.Outbounds, target.Outbounds, func(o OutboundEntry) string { return o.Name })
	s.ProxyGroups = diffByKey(current.ProxyGroups, target.ProxyGroups, func(g ProxyGroupEntry) string { return g.Name })
	s.RulesChanged = !canonicalEqual(current.Rules, target.Rules)
	s.SystemChanged = !canonicalEqual(current.SystemConfig, target.SystemConfig)

	s.TotalChanges = s.Users.total() + s.Inbounds.total() + s.Outbounds.total() + s.ProxyGroups.total()
	if s.RulesChanged {
		s.TotalChanges++
	}
	if s.SystemChanged {
		s.TotalChanges++
	}
	s.TotalDeletes = s.Users.deletes() + s.Inbounds.deletes() + s.Outbounds.deletes() + s.ProxyGroups.deletes()
	return s
}
