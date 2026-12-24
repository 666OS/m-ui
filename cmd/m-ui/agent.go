package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

const (
	exitOK          = 0
	exitBusinessErr = 1
	exitUsageErr    = 2
)

var Version = "dev"

type exitError struct {
	code    int
	err     error
	printed bool
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" || a == "--json=true" {
			return true
		}
	}
	return false
}

func writeJSONOK(w io.Writer, data any) error {
	return json.NewEncoder(w).Encode(map[string]any{
		"ok":   true,
		"data": data,
	})
}

func writeJSONErr(w io.Writer, code, message, hint string, data any) {
	payload := map[string]any{
		"ok":      false,
		"error":   code,
		"message": message,
	}
	if hint != "" {
		payload["hint"] = hint
	}
	if data != nil {
		payload["data"] = data
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func emitUsageErr(wOut, wErr io.Writer, asJSON bool, message, hint string) error {
	if asJSON {
		writeJSONErr(wOut, "usage_error", message, hint, nil)
	} else {
		fmt.Fprintf(wErr, "error: %s\n", message)
		if hint != "" {
			fmt.Fprintf(wErr, "hint: %s\n", hint)
		}
	}
	return &exitError{code: exitUsageErr, err: errors.New(message), printed: true}
}

func executeRoot(args []string, stdout, stderr io.Writer) int {
	root := newRootCmdWithIO(stdout, stderr)
	root.SetArgs(args)

	asJSON := hasJSONFlag(args)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return emitUsageErr(stdout, stderr, asJSON, err.Error(), "run 'm-ui' to list available commands and flags")
	})

	err := root.Execute()
	if err == nil {
		return exitOK
	}

	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}

	msg := err.Error()
	if isUsageErrorMessage(msg) {
		_ = emitUsageErr(stdout, stderr, asJSON, msg, "run 'm-ui' to list available commands and examples")
		return exitUsageErr
	}

	if asJSON {
		var appErr *errs.AppError
		if errors.As(err, &appErr) {
			writeJSONErr(stdout, appErr.Code, appErr.Message, appErr.Hint, nil)
		} else {
			writeJSONErr(stdout, "internal_error", msg, "", nil)
		}
	} else {
		fmt.Fprintf(stderr, "error: %s\n", msg)
	}
	return exitBusinessErr
}

func isUsageErrorMessage(msg string) bool {
	return strings.Contains(msg, "unknown command") ||
		strings.Contains(msg, "unknown flag") ||
		strings.Contains(msg, "unknown shorthand flag") ||
		strings.Contains(msg, "accepts ") ||
		strings.Contains(msg, "requires at least") ||
		strings.Contains(msg, "invalid argument") ||
		strings.Contains(msg, "flag needs an argument")
}

type CapabilityOverview struct {
	Name        string              `json:"name"`
	Version     string              `json:"version"`
	Description string              `json:"description"`
	Commands    []CapabilityCommand `json:"commands"`
	Examples    []string            `json:"examples"`
	ExitCodes   map[string]string   `json:"exit_codes"`
}

type CapabilityCommand struct {
	Name     string `json:"name"`
	ReadOnly bool   `json:"read_only"`
	Summary  string `json:"summary"`
}

func buildCapabilityOverview() CapabilityOverview {
	return CapabilityOverview{
		Name:        "m-ui",
		Version:     Version,
		Description: "Lightweight self-hosted Mihomo server control panel",
		Commands: []CapabilityCommand{
			{Name: "context", ReadOnly: true, Summary: "Inspect version, runtime state, protocol scale, resource counts, listening ports, and health summary"},
			{Name: "schema <object|list|all>", ReadOnly: true, Summary: "Export SSOT field schemas and examples (inbound, outbound, proxy-group, rule, user, system-config)"},
			{Name: "user <list|get|add|update|del|reset-traffic>", ReadOnly: false, Summary: "Manage panel users, quotas, bindings, and traffic (redacted unless --reveal)"},
			{Name: "inbound <list|get|add|update|del|enable|disable>", ReadOnly: false, Summary: "Manage Mihomo inbound listeners (redacted unless --reveal)"},
			{Name: "outbound <list|get|add|update|del|enable|disable>", ReadOnly: false, Summary: "Manage Mihomo outbound proxies (redacted unless --reveal)"},
			{Name: "rule <list|add|update|del>", ReadOnly: false, Summary: "Manage ordered Mihomo top-level routing rules"},
			{Name: "sub get <id|username>", ReadOnly: true, Summary: "Fetch subscription URL and links (redacted unless --reveal)"},
			{Name: "logs [--lines N] [--level L] [--search Q]", ReadOnly: true, Summary: "Read and filter Mihomo runtime logs"},
			{Name: "export [--reveal] [--out <file>]", ReadOnly: true, Summary: "Export deterministic logical state as YAML (redacted unless --reveal)"},
			{Name: "apply -f <file> [--dry-run] [--yes]", ReadOnly: false, Summary: "Validate, diff, preflight with mihomo -t, snapshot, and apply YAML state"},
			{Name: "undo --yes", ReadOnly: false, Summary: "Roll back to the last automatic pre-apply snapshot and reload Mihomo"},
			{Name: "token <add|list|revoke>", ReadOnly: false, Summary: "Manage tiered API tokens (read, write, admin); plaintext shown once on creation"},
			{Name: "audit [--limit N] [--source S]", ReadOnly: true, Summary: "Inspect recent redacted audit log entries"},
			{Name: "diagnose [--user <name>]", ReadOnly: true, Summary: "Run global and optional per-user root-cause diagnosis"},
			{Name: "mcp [--stdio | --http <addr>]", ReadOnly: false, Summary: "Run thin MCP server exposing 12 whitelisted tools (Bearer token required for HTTP)"},
			{Name: "status", ReadOnly: true, Summary: "Check Mihomo runtime health over the local Unix control socket"},
			{Name: "doctor", ReadOnly: true, Summary: "Run read-only health and security boundary checks"},
			{Name: "backup --out <file>", ReadOnly: false, Summary: "Create an atomic consistent SQLite backup using VACUUM INTO"},
			{Name: "restore --file <file>", ReadOnly: false, Summary: "Offline validate and atomically restore SQLite database from a backup"},
			{Name: "serve", ReadOnly: false, Summary: "Initialize SQLite and run panel HTTP API with Mihomo subprocess"},
			{Name: "reset-admin", ReadOnly: false, Summary: "Offline reset admin password and require change on next login"},
			{Name: "start|stop|restart", ReadOnly: false, Summary: "Control m-ui.service via systemctl"},
		},
		Examples: []string{
			"m-ui context --json",
			"m-ui schema list --json",
			"m-ui schema inbound --json",
			"m-ui status --json",
			"m-ui doctor --json",
		},
		ExitCodes: map[string]string{
			"0": "success",
			"1": "business or runtime error",
			"2": "argument or usage error",
		},
	}
}

func printCapabilityOverview(w io.Writer, asJSON bool) error {
	ov := buildCapabilityOverview()
	if asJSON {
		return writeJSONOK(w, ov)
	}
	fmt.Fprintf(w, "%s (%s) — %s\n\nCommands:\n", ov.Name, ov.Version, ov.Description)
	for _, c := range ov.Commands {
		mode := "write"
		if c.ReadOnly {
			mode = "read "
		}
		fmt.Fprintf(w, "  %-26s [%s] %s\n", c.Name, mode, c.Summary)
	}
	fmt.Fprintln(w, "\nExamples:")
	for _, ex := range ov.Examples {
		fmt.Fprintf(w, "  %s\n", ex)
	}
	fmt.Fprintln(w, "\nExit codes: 0 success, 1 business error, 2 argument/usage error")
	fmt.Fprintln(w, "Global flags: --json, --data-dir, --socket-dir, --mihomo-bin, --listen")
	return nil
}

type ContextSnapshot struct {
	Version        string               `json:"version"`
	Active         bool                 `json:"active"`
	Mihomo         ContextMihomo        `json:"mihomo"`
	Protocols      ContextProtocols     `json:"protocols"`
	Counts         ContextCounts        `json:"counts"`
	ListeningPorts []ContextPort        `json:"listening_ports"`
	Health         service.DoctorReport `json:"health"`
}

type ContextMihomo struct {
	Reachable  bool   `json:"reachable"`
	Status     string `json:"status"`
	Version    string `json:"version,omitempty"`
	Meta       bool   `json:"meta"`
	Socket     string `json:"socket"`
	ConfigPath string `json:"config_path"`
}

type ContextProtocols struct {
	Inbounds      int      `json:"inbounds"`
	Outbounds     int      `json:"outbounds"`
	InboundNames  []string `json:"inbound_names"`
	OutboundNames []string `json:"outbound_names"`
}

type ContextCounts struct {
	Users        int `json:"users"`
	Inbounds     int `json:"inbounds"`
	Outbounds    int `json:"outbounds"`
	ProxyGroups  int `json:"proxy_groups"`
	Rules        int `json:"rules"`
	Certificates int `json:"certificates"`
}

type ContextPort struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	Port     int    `json:"port"`
	PortSpec string `json:"port_spec,omitempty"`
	Enabled  bool   `json:"enabled"`
}

func buildContext(ctx context.Context, paths config.Paths, validator mihomo.Validator, controller mihomo.Controller, now time.Time) ContextSnapshot {
	inAll := protocol.All()
	inNames := make([]string, 0, len(inAll))
	for _, p := range inAll {
		inNames = append(inNames, p.Name())
	}

	outSchema := protocol.OutboundSchemas()
	outNames := make([]string, 0, len(outSchema.Types))
	for _, t := range outSchema.Types {
		outNames = append(outNames, t.Type)
	}

	mh := ContextMihomo{
		Status:     "Stopped",
		Socket:     paths.SocketPath,
		ConfigPath: paths.ConfigPath,
	}
	if controller != nil {
		if ver, err := controller.Version(ctx); err == nil {
			mh.Reachable = true
			mh.Status = "Running"
			mh.Version = ver.Version
			mh.Meta = ver.Meta
		}
	}

	report := service.RunDoctor(ctx, paths, validator, controller, now)

	counts := ContextCounts{}
	ports := []ContextPort{}
	if st, err := store.OpenReadOnly(ctx, paths.DBPath); err == nil {
		defer st.Close()
		if users, err := st.ListUsers(ctx); err == nil {
			counts.Users = len(users)
		}
		if inbounds, err := st.ListInbounds(ctx, false); err == nil {
			counts.Inbounds = len(inbounds)
			for _, in := range inbounds {
				ports = append(ports, ContextPort{
					Name:     in.Name,
					Protocol: in.Protocol,
					Listen:   in.Listen,
					Port:     in.Port,
					PortSpec: in.PortSpec,
					Enabled:  in.Enabled,
				})
			}
			sort.Slice(ports, func(i, j int) bool {
				if ports[i].Port != ports[j].Port {
					return ports[i].Port < ports[j].Port
				}
				return ports[i].Name < ports[j].Name
			})
		}
		if outbounds, err := st.ListOutbounds(ctx, false); err == nil {
			counts.Outbounds = len(outbounds)
		}
		if groups, err := st.ListProxyGroups(ctx); err == nil {
			counts.ProxyGroups = len(groups)
		}
		if rules, err := st.ListRules(ctx); err == nil {
			counts.Rules = len(rules)
		}
		if certs, err := st.ListCertificates(ctx); err == nil {
			counts.Certificates = len(certs)
		}
	}

	return ContextSnapshot{
		Version: Version,
		Active:  mh.Reachable,
		Mihomo:  mh,
		Protocols: ContextProtocols{
			Inbounds:      len(inNames),
			Outbounds:     len(outNames),
			InboundNames:  inNames,
			OutboundNames: outNames,
		},
		Counts:         counts,
		ListeningPorts: ports,
		Health:         report,
	}
}

func newContextCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "context",
		Short: "Print read-only system context without exposing secrets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := resolvedPaths(cmd, opts)
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()

			validator := mihomo.NewExecValidator(paths.MihomoBin)
			client := mihomo.NewClient(paths.SocketPath)
			snap := buildContext(ctx, paths, validator, client, time.Now())

			if opts.asJSON {
				return writeJSONOK(stdout, snap)
			}
			fmt.Fprintf(stdout, "Version: %s\n", snap.Version)
			if snap.Active {
				fmt.Fprintf(stdout, "Mihomo: Running (%s, meta=%t)\n", snap.Mihomo.Version, snap.Mihomo.Meta)
			} else {
				fmt.Fprintf(stdout, "Mihomo: Stopped (%s)\n", snap.Mihomo.Socket)
			}
			fmt.Fprintf(stdout, "Protocols: %d inbounds, %d outbounds\n", snap.Protocols.Inbounds, snap.Protocols.Outbounds)
			fmt.Fprintf(stdout, "Counts: users=%d inbounds=%d outbounds=%d proxy_groups=%d rules=%d certificates=%d\n",
				snap.Counts.Users, snap.Counts.Inbounds, snap.Counts.Outbounds,
				snap.Counts.ProxyGroups, snap.Counts.Rules, snap.Counts.Certificates)
			if len(snap.ListeningPorts) > 0 {
				fmt.Fprintln(stdout, "Listening ports:")
				for _, p := range snap.ListeningPorts {
					state := "enabled"
					if !p.Enabled {
						state = "disabled"
					}
					spec := fmt.Sprintf("%d", p.Port)
					if p.PortSpec != "" {
						spec = p.PortSpec
					}
					fmt.Fprintf(stdout, "  %s:%s (%s, %s, %s)\n", p.Listen, spec, p.Protocol, p.Name, state)
				}
			}
			fmt.Fprintf(stdout, "Health: ok=%t (%d passed, %d warning(s), %d failed)\n",
				snap.Health.OK, snap.Health.Passed, snap.Health.Warnings, snap.Health.Failed)
			_ = stderr
			return nil
		},
	}
}

type SchemaSpec struct {
	Object      string         `json:"object"`
	Description string         `json:"description"`
	Source      string         `json:"source"`
	Fields      any            `json:"fields,omitempty"`
	Meta        map[string]any `json:"meta,omitempty"`
	Example     any            `json:"example,omitempty"`
}

var schemaOrder = []string{
	"inbound",
	"outbound",
	"proxy-group",
	"rule",
	"user",
	"system-config",
}

func buildInboundSchema() SchemaSpec {
	all := protocol.All()
	items := make([]map[string]any, 0, len(all))
	for _, p := range all {
		def, _ := p.Defaults()
		items = append(items, map[string]any{
			"name":         p.Name(),
			"label":        p.Label(),
			"capabilities": p.Capabilities(),
			"schema":       p.Schema(),
			"defaults":     json.RawMessage(def),
		})
	}
	return SchemaSpec{
		Object:      "inbound",
		Description: "Mihomo inbound listener definitions derived from protocol registry SSOT",
		Source:      "internal/protocol.All()",
		Fields:      items,
		Meta: map[string]any{
			"count": len(items),
		},
		Example: map[string]any{
			"name":     "vless-main",
			"protocol": protocol.TypeVLESS,
			"listen":   "::",
			"port":     443,
			"enabled":  true,
		},
	}
}

func buildOutboundSchema() SchemaSpec {
	out := protocol.OutboundSchemas()
	return SchemaSpec{
		Object:      "outbound",
		Description: "Mihomo outbound proxy definitions derived from outbound schema SSOT",
		Source:      "internal/protocol.OutboundSchemas()",
		Fields:      out,
		Meta: map[string]any{
			"count": len(out.Types),
		},
		Example: map[string]any{
			"name":     "relay-hk",
			"type":     protocol.OutboundSocks5,
			"server":   "203.0.113.10",
			"port":     1080,
			"enabled":  true,
			"udp":      true,
		},
	}
}

func buildProxyGroupSchema() SchemaSpec {
	return SchemaSpec{
		Object:      "proxy-group",
		Description: "Mihomo proxy group policy and health-check fields",
		Source:      "internal/protocol/proxy_group.go",
		Fields: []protocol.FieldSchema{
			{Name: "name", Type: "string", Label: "Name", Required: true, Description: "Unique route name; cannot match reserved built-ins or contain '/', '\\', ',' or control characters."},
			{Name: "type", Type: "select", Label: "Type", Required: true, Options: protocol.SupportedProxyGroupTypes(), Description: "Proxy group strategy type."},
			{Name: "proxies", Type: "string_list", Label: "Members", Required: true, Description: fmt.Sprintf("Ordered list (1..%d) of DIRECT, REJECT, enabled outbounds, or other groups (exact case, acyclic).", protocol.MaxProxyGroupMembers)},
			{Name: "default_selected", Type: "string", Label: "Default Selected", Required: false, Description: "Only valid for select groups; must be a member."},
			{Name: "tolerance", Type: "int", Label: "Tolerance (ms)", Required: false, Description: "Only valid for url-test groups; >= 0."},
			{Name: "strategy", Type: "select", Label: "Load Balance Strategy", Required: false, Options: protocol.SupportedLoadBalanceStrategies(), Description: "Only valid for load-balance groups."},
			{Name: "hash_key", Type: "string", Label: "Hash Key", Required: false, Options: []string{protocol.HashKeyInUser}, Description: "Optional for consistent-hashing or sticky-sessions."},
			{Name: "url", Type: "string", Label: "Probe URL", Required: false, Default: protocol.DefaultProbeURL, Description: "Health-check URL for probing groups."},
			{Name: "interval", Type: "int", Label: "Probe Interval (s)", Required: false, Default: protocol.DefaultProbeInterval, Description: "Health-check interval in seconds."},
			{Name: "lazy", Type: "bool", Label: "Lazy", Required: false, Description: "Probe only when selected."},
			{Name: "timeout", Type: "int", Label: "Timeout (ms)", Required: false, Description: "Optional probe timeout in milliseconds."},
			{Name: "max_failed_times", Type: "int", Label: "Max Failed Times", Required: false, Description: "Optional probe failure threshold."},
			{Name: "expected_status", Type: "string", Label: "Expected Status", Required: false, Description: "HTTP status pattern such as 204 or 200-299 or *."},
			{Name: "disable_udp", Type: "bool", Label: "Disable UDP", Required: false},
		},
		Meta: map[string]any{
			"types":            protocol.SupportedProxyGroupTypes(),
			"strategies":       protocol.SupportedLoadBalanceStrategies(),
			"max_members":      protocol.MaxProxyGroupMembers,
			"default_url":      protocol.DefaultProbeURL,
			"default_interval": protocol.DefaultProbeInterval,
		},
		Example: map[string]any{
			"name":     "auto-hk",
			"type":     protocol.GroupURLTest,
			"proxies":  []string{protocol.TargetDirect},
			"url":      protocol.DefaultProbeURL,
			"interval": protocol.DefaultProbeInterval,
		},
	}
}

func buildRuleSchema() SchemaSpec {
	return SchemaSpec{
		Object:      "rule",
		Description: "Ordered Mihomo top-level routing rule",
		Source:      "internal/protocol/rule.go",
		Fields: []protocol.FieldSchema{
			{Name: "enabled", Type: "bool", Label: "Enabled", Required: false, Default: true, Description: "Omitted enabled defaults to true."},
			{Name: "type", Type: "select", Label: "Type", Required: true, Options: protocol.SupportedRuleTypes(), Description: "User-editable rule type (MATCH is a fixed bottom row)."},
			{Name: "payload", Type: "string", Label: "Payload", Required: true, Description: "Match value; no commas or control characters."},
			{Name: "outbound", Type: "string", Label: "Outbound", Required: true, Description: "DIRECT, REJECT, enabled outbound, or proxy group (exact case)."},
			{Name: "no_resolve", Type: "bool", Label: "No Resolve", Required: false, Default: false, Description: "Skip DNS resolution for IP-CIDR rules."},
		},
		Meta: map[string]any{
			"types":           protocol.SupportedRuleTypes(),
			"match_rule":      protocol.RuleMatch,
			"builtin_targets": []string{protocol.TargetDirect, protocol.TargetReject},
			"max_rules":       protocol.MaxRules,
		},
		Example: map[string]any{
			"enabled":  true,
			"type":     protocol.RuleDomainSuffix,
			"payload":  "example.com",
			"outbound": protocol.TargetDirect,
		},
	}
}

func buildUserSchema() SchemaSpec {
	return SchemaSpec{
		Object:      "user",
		Description: "Panel user account, quota, expiry, and subscription metadata",
		Source:      "internal/store/users_settings.go",
		Fields: []protocol.FieldSchema{
			{Name: "id", Type: "int", Label: "ID", Required: false, Description: "Auto-assigned primary key (read-only)."},
			{Name: "username", Type: "string", Label: "Username", Required: true, Description: "Unique 1..64 chars; no '/', whitespace, or control characters."},
			{Name: "enabled", Type: "bool", Label: "Enabled", Required: false, Default: true},
			{Name: "note", Type: "string", Label: "Note", Required: false},
			{Name: "sub_token", Type: "string", Label: "Subscription Token", Required: false, Description: "Sensitive token (never exposed by m-ui context)."},
			{Name: "bound_count", Type: "int", Label: "Bound Inbound Count", Required: false, Description: "Read-only count of bound inbounds."},
			{Name: "quota_bytes", Type: "int", Label: "Quota (bytes)", Required: false, Description: "Optional total traffic quota in bytes."},
			{Name: "expires_at", Type: "int", Label: "Expires At (Unix)", Required: false, Description: "Optional expiration Unix timestamp."},
			{Name: "traffic_up", Type: "int", Label: "Traffic Up (bytes)", Required: false, Description: "Read-only cumulative upload bytes."},
			{Name: "traffic_down", Type: "int", Label: "Traffic Down (bytes)", Required: false, Description: "Read-only cumulative download bytes."},
		},
		Meta: map[string]any{
			"sensitive_fields": []string{"sub_token"},
			"username_rules":   "1..64 chars; no '/', whitespace, or control characters",
		},
		Example: map[string]any{
			"username":    "alice",
			"enabled":     true,
			"note":        "laptop",
			"quota_bytes": 107374182400,
		},
	}
}

func buildSystemConfigSchema() SchemaSpec {
	return SchemaSpec{
		Object:      "system-config",
		Description: "Mihomo DNS and Sniffer configuration defaults and validation structure",
		Source:      "internal/protocol/system_config.go",
		Fields: []protocol.FieldSchema{
			{Name: "dns.enable", Type: "bool", Label: "DNS Enable", Required: false, Default: true},
			{Name: "dns.ipv6", Type: "bool", Label: "DNS IPv6", Required: false, Default: false},
			{Name: "dns.cache-algorithm", Type: "select", Label: "DNS Cache Algorithm", Required: false, Default: protocol.DNSCacheARC, Options: []string{protocol.DNSCacheLRU, protocol.DNSCacheARC}},
			{Name: "dns.prefer-h3", Type: "bool", Label: "DNS Prefer H3", Required: false, Default: false},
			{Name: "dns.respect-rules", Type: "bool", Label: "DNS Respect Rules", Required: false, Default: false},
			{Name: "dns.default-nameserver", Type: "string_list", Label: "Default Nameserver", Required: false, Description: "Plain IPv4/IPv6 addresses."},
			{Name: "dns.nameserver", Type: "string_list", Label: "Nameserver", Required: false, Description: "system, plain IP, or udp/tcp/tls/https URL."},
			{Name: "dns.proxy-server-nameserver", Type: "string_list", Label: "Proxy Server Nameserver", Required: false},
			{Name: "dns.direct-nameserver", Type: "string_list", Label: "Direct Nameserver", Required: false},
			{Name: "sniffer.enable", Type: "bool", Label: "Sniffer Enable", Required: false, Default: false},
			{Name: "sniffer.force-dns-mapping", Type: "bool", Label: "Force DNS Mapping", Required: false, Default: true},
			{Name: "sniffer.parse-pure-ip", Type: "bool", Label: "Parse Pure IP", Required: false, Default: true},
			{Name: "sniffer.override-destination", Type: "bool", Label: "Override Destination", Required: false, Default: false},
		},
		Example: map[string]any{
			"dns":     protocol.DefaultDNSConfig(),
			"sniffer": protocol.DefaultSnifferConfig(),
		},
	}
}

func getSchema(name string) (SchemaSpec, bool) {
	switch name {
	case "inbound":
		return buildInboundSchema(), true
	case "outbound":
		return buildOutboundSchema(), true
	case "proxy-group":
		return buildProxyGroupSchema(), true
	case "rule":
		return buildRuleSchema(), true
	case "user":
		return buildUserSchema(), true
	case "system-config":
		return buildSystemConfigSchema(), true
	default:
		return SchemaSpec{}, false
	}
}

func allSchemas() []SchemaSpec {
	out := make([]SchemaSpec, 0, len(schemaOrder))
	for _, name := range schemaOrder {
		if s, ok := getSchema(name); ok {
			out = append(out, s)
		}
	}
	return out
}

func newSchemaCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "schema <object|list|all>",
		Short: "Export SSOT field schemas and examples for m-ui objects",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return emitUsageErr(stdout, stderr, opts.asJSON,
					fmt.Sprintf("schema accepts at most 1 argument, got %d", len(args)),
					"use: m-ui schema <"+strings.Join(schemaOrder, "|")+"|list|all>")
			}
			target := "list"
			if len(args) == 1 {
				target = strings.ToLower(strings.TrimSpace(args[0]))
			}

			switch target {
			case "list":
				payload := map[string]any{
					"objects": slices.Clone(schemaOrder),
					"usage":   "m-ui schema <object> --json",
				}
				if opts.asJSON {
					return writeJSONOK(stdout, payload)
				}
				fmt.Fprintln(stdout, "Available schema objects:")
				for _, name := range schemaOrder {
					fmt.Fprintf(stdout, "  %s\n", name)
				}
				fmt.Fprintln(stdout, "\nUse 'm-ui schema <object> --json' or 'm-ui schema all --json'.")
				return nil

			case "all":
				schemas := allSchemas()
				if opts.asJSON {
					return writeJSONOK(stdout, map[string]any{
						"objects": slices.Clone(schemaOrder),
						"schemas": schemas,
					})
				}
				for _, s := range schemas {
					fmt.Fprintf(stdout, "%s — %s (%s)\n", s.Object, s.Description, s.Source)
				}
				fmt.Fprintln(stdout, "\nUse --json for full field definitions and examples.")
				return nil

			default:
				spec, ok := getSchema(target)
				if !ok {
					return emitUsageErr(stdout, stderr, opts.asJSON,
						fmt.Sprintf("unknown schema object %q", target),
						"use one of: "+strings.Join(schemaOrder, ", ")+", list, all")
				}
				if opts.asJSON {
					return writeJSONOK(stdout, spec)
				}
				fmt.Fprintf(stdout, "Object: %s\nDescription: %s\nSource: %s\n", spec.Object, spec.Description, spec.Source)
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(spec)
			}
		},
	}
}
