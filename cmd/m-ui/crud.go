package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
)

type resolveFunc func(ctx context.Context, c *localClient, ref string) (map[string]any, int64, error)

func clientFromOpts(opts *cliOpts) *localClient {
	paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
	return newLocalClient(paths.AdminSocketPath, opts.listen)
}

func emitData(stdout io.Writer, opts *cliOpts, data any) error {
	clean := redactValue(data, opts.reveal)
	if opts.asJSON {
		return writeJSONOK(stdout, clean)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(clean)
}

func readJSONArg(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, "@") {
		b, err := os.ReadFile(strings.TrimPrefix(raw, "@"))
		if err != nil {
			return "", errs.New(errs.CodeValidationError, fmt.Sprintf("failed to read JSON file %s", strings.TrimPrefix(raw, "@")), "verify the file path exists and is readable", err)
		}
		raw = strings.TrimSpace(string(b))
	}
	if !json.Valid([]byte(raw)) {
		return "", errs.New(errs.CodeValidationError, "invalid JSON in --config", "pass a valid JSON object string or @/path/to/file.json", nil)
	}
	return raw, nil
}

func requireYes(stdout, stderr io.Writer, opts *cliOpts, action string) error {
	if opts.yes || opts.dryRun {
		return nil
	}
	return emitUsageErr(stdout, stderr, opts.asJSON,
		fmt.Sprintf("%s requires explicit confirmation with --yes", action),
		"re-run with --yes to confirm, or --dry-run to preview")
}

func runCallJSON(ctx context.Context, opts *cliOpts, stdout, stderr io.Writer, c *localClient, method, path string, body any) error {
	raw, err := c.doJSON(ctx, method, path, body)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, err)
	}
	v, err := decodeAny(raw)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, err)
	}
	return emitData(stdout, opts, v)
}

func newListCmd(opts *cliOpts, stdout, stderr io.Writer, short, apiPath string) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			return runCallJSON(ctx, opts, stdout, stderr, clientFromOpts(opts), http.MethodGet, apiPath, nil)
		},
	}
}

func newGetCmd(opts *cliOpts, stdout, stderr io.Writer, use, short string, resolve resolveFunc) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			item, _, err := resolve(ctx, clientFromOpts(opts), args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			return emitData(stdout, opts, item)
		},
	}
}

func newToggleCmd(opts *cliOpts, stdout, stderr io.Writer, kind, endpointPrefix string, enable bool, resolve resolveFunc) *cobra.Command {
	verb := "disable"
	desc := "Disable"
	if enable {
		verb = "enable"
		desc = "Enable"
	}
	return &cobra.Command{
		Use:   verb + " <id|name>",
		Short: fmt.Sprintf("%s a %s", desc, kind),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			_, id, err := resolve(ctx, c, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			payload := map[string]any{"enabled": enable}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": kind + "." + verb, "id": id, "request": payload})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPatch, fmt.Sprintf("%s/%d/enabled", endpointPrefix, id), payload)
		},
	}
}

func newDelCmd(opts *cliOpts, stdout, stderr io.Writer, kind, refLabel, endpointPrefix string, resolve resolveFunc) *cobra.Command {
	return &cobra.Command{
		Use:   "del " + refLabel,
		Short: fmt.Sprintf("Delete a %s (requires --yes)", kind),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireYes(stdout, stderr, opts, "m-ui "+kind+" del"); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			_, id, err := resolve(ctx, c, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": kind + ".del", "id": id, "target": args[0]})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodDelete, fmt.Sprintf("%s/%d", endpointPrefix, id), nil)
		},
	}
}

func resolveUserFn(ctx context.Context, c *localClient, ref string) (map[string]any, int64, error) {
	return c.resolveUser(ctx, ref)
}
func resolveInboundFn(ctx context.Context, c *localClient, ref string) (map[string]any, int64, error) {
	return c.resolveInbound(ctx, ref)
}
func resolveOutboundFn(ctx context.Context, c *localClient, ref string) (map[string]any, int64, error) {
	return c.resolveOutbound(ctx, ref)
}

func copyFields(src map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		out[k] = src[k]
	}
	return out
}


func newUserCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "user",
		Short: "Manage panel users, quotas, bindings, and traffic",
	}
	cmd.AddCommand(
		newListCmd(opts, stdout, stderr, "List users (sensitive fields redacted unless --reveal)", "/api/users"),
		newGetCmd(opts, stdout, stderr, "get <id|username>", "Get one user and inbound bindings", resolveUserFn),
		newUserAddCmd(opts, stdout, stderr),
		newUserUpdateCmd(opts, stdout, stderr),
		newDelCmd(opts, stdout, stderr, "user", "<id|username>", "/api/users", resolveUserFn),
		newUserResetTrafficCmd(opts, stdout, stderr),
	)
	return cmd
}

func resolveInboundIDs(ctx context.Context, c *localClient, spec string) ([]int64, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/inbounds", nil)
	if err != nil {
		return nil, err
	}
	var all []map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, err
	}
	if strings.EqualFold(spec, "all") {
		ids := make([]int64, 0, len(all))
		for _, item := range all {
			ids = append(ids, int64FromAny(item["id"]))
		}
		return ids, nil
	}
	byName := make(map[string]int64, len(all))
	for _, item := range all {
		name, _ := item["name"].(string)
		byName[name] = int64FromAny(item["id"])
	}
	parts := strings.Split(spec, ",")
	ids := make([]int64, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if id, err := strconv.ParseInt(p, 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
			continue
		}
		id, ok := byName[p]
		if !ok {
			return nil, errs.New(errs.CodeNotFound, fmt.Sprintf("inbound %q not found", p), "run 'm-ui inbound list --json' to check names/ids", nil)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func newUserAddCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var username, note, inbounds string
	var enabled bool
	var quotaBytes, expiresAt int64
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Create a new user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(username) == "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--username is required", "example: m-ui user add --username alice --json")
			}
			payload := map[string]any{"username": username, "note": note, "enabled": enabled}
			if cmd.Flags().Changed("quota-bytes") {
				payload["quota_bytes"] = quotaBytes
			}
			if cmd.Flags().Changed("expires-at") {
				payload["expires_at"] = expiresAt
			}
			if opts.dryRun {
				out := map[string]any{"dry_run": true, "action": "user.add", "request": payload}
				if strings.TrimSpace(inbounds) != "" {
					out["inbounds"] = inbounds
				}
				return emitData(stdout, opts, out)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			raw, err := c.doJSON(ctx, http.MethodPost, "/api/users", payload)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			userMap, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if strings.TrimSpace(inbounds) != "" {
				ids, err := resolveInboundIDs(ctx, c, inbounds)
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
				uid := int64FromAny(userMap.(map[string]any)["id"])
				if _, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/users/%d/inbounds", uid), map[string]any{"inbound_ids": ids}); err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
				if detail, _, err := c.resolveUser(ctx, strconv.FormatInt(uid, 10)); err == nil {
					return emitData(stdout, opts, detail)
				}
			}
			return emitData(stdout, opts, userMap)
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "unique username (1..64 chars, no '/')")
	cmd.Flags().StringVar(&note, "note", "", "optional note")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "whether the user is enabled")
	cmd.Flags().Int64Var(&quotaBytes, "quota-bytes", 0, "optional total traffic quota in bytes")
	cmd.Flags().Int64Var(&expiresAt, "expires-at", 0, "optional Unix expiration timestamp")
	cmd.Flags().StringVar(&inbounds, "inbounds", "", "optional comma-separated inbound IDs/names or 'all'")
	return cmd
}

func newUserUpdateCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var username, note, inbounds string
	var enabled, clearQuota, clearExpires bool
	var quotaBytes, expiresAt int64
	cmd := &cobra.Command{
		Use:   "update <id|username>",
		Short: "Update user fields, limits, or inbound bindings",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			detail, id, err := c.resolveUser(ctx, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			cur, _ := detail["user"].(map[string]any)
			payload := copyFields(cur, "username", "note", "enabled")
			if cmd.Flags().Changed("username") {
				payload["username"] = username
			}
			if cmd.Flags().Changed("note") {
				payload["note"] = note
			}
			if cmd.Flags().Changed("enabled") {
				payload["enabled"] = enabled
			}
			if clearQuota {
				payload["quota_bytes"] = nil
			} else if cmd.Flags().Changed("quota-bytes") {
				payload["quota_bytes"] = quotaBytes
			}
			if clearExpires {
				payload["expires_at"] = nil
			} else if cmd.Flags().Changed("expires-at") {
				payload["expires_at"] = expiresAt
			}
			if opts.dryRun {
				out := map[string]any{"dry_run": true, "action": "user.update", "id": id, "request": payload}
				if cmd.Flags().Changed("inbounds") {
					out["inbounds"] = inbounds
				}
				return emitData(stdout, opts, out)
			}
			raw, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/users/%d", id), payload)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if cmd.Flags().Changed("inbounds") {
				ids, err := resolveInboundIDs(ctx, c, inbounds)
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
				if _, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/users/%d/inbounds", id), map[string]any{"inbound_ids": ids}); err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
			}
			v, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			return emitData(stdout, opts, v)
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "new username")
	cmd.Flags().StringVar(&note, "note", "", "new note")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "enabled state")
	cmd.Flags().Int64Var(&quotaBytes, "quota-bytes", 0, "new total traffic quota in bytes")
	cmd.Flags().BoolVar(&clearQuota, "clear-quota", false, "remove traffic quota limit")
	cmd.Flags().Int64Var(&expiresAt, "expires-at", 0, "new Unix expiration timestamp")
	cmd.Flags().BoolVar(&clearExpires, "clear-expires", false, "remove expiration limit")
	cmd.Flags().StringVar(&inbounds, "inbounds", "", "replace bound inbounds (comma-separated IDs/names or 'all')")
	return cmd
}

func newUserResetTrafficCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "reset-traffic <id|username>",
		Short: "Reset a user's cumulative traffic counters",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			_, id, err := c.resolveUser(ctx, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "user.reset-traffic", "id": id})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPost, fmt.Sprintf("/api/users/%d/reset-traffic", id), nil)
		},
	}
}


func newInboundCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inbound",
		Short: "Manage Mihomo inbound listeners",
	}
	cmd.AddCommand(
		newListCmd(opts, stdout, stderr, "List inbounds (secrets redacted unless --reveal)", "/api/inbounds"),
		newGetCmd(opts, stdout, stderr, "get <id|name>", "Get one inbound listener", resolveInboundFn),
		newInboundAddCmd(opts, stdout, stderr),
		newInboundUpdateCmd(opts, stdout, stderr),
		newDelCmd(opts, stdout, stderr, "inbound", "<id|name>", "/api/inbounds", resolveInboundFn),
		newToggleCmd(opts, stdout, stderr, "inbound", "/api/inbounds", true, resolveInboundFn),
		newToggleCmd(opts, stdout, stderr, "inbound", "/api/inbounds", false, resolveInboundFn),
	)
	return cmd
}

func newInboundAddCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var name, proto, listen, portSpec, cfgRaw string
	var port int
	var certID int64
	var enabled bool
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Create a new inbound listener",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(name) == "" || strings.TrimSpace(proto) == "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--name and --protocol are required", "run 'm-ui schema inbound --json' to inspect protocols and fields")
			}
			cfg, err := readJSONArg(cfgRaw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			payload := map[string]any{
				"name": name, "protocol": proto, "listen": listen,
				"port": port, "port_spec": portSpec, "enabled": enabled, "config_json": cfg,
			}
			if cmd.Flags().Changed("cert-id") {
				payload["cert_id"] = certID
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "inbound.add", "request": payload})
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			return runCallJSON(ctx, opts, stdout, stderr, clientFromOpts(opts), http.MethodPost, "/api/inbounds", payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "unique inbound name")
	cmd.Flags().StringVar(&proto, "protocol", "", "inbound protocol (see 'm-ui schema inbound --json')")
	cmd.Flags().StringVar(&listen, "listen", "", "listen address (defaults to ::, or 0.0.0.0 if IPv6 is unavailable)")
	cmd.Flags().IntVar(&port, "port", 0, "listen port (1..65535)")
	cmd.Flags().StringVar(&portSpec, "port-spec", "", "optional port spec for multi-port protocols")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "whether the inbound is enabled")
	cmd.Flags().Int64Var(&certID, "cert-id", 0, "certificate ID for TLS protocols")
	cmd.Flags().StringVar(&cfgRaw, "config", "", "protocol config JSON string or @file.json")
	return cmd
}

func newInboundUpdateCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var name, proto, listen, portSpec, cfgRaw string
	var port int
	var certID int64
	var enabled, clearCert bool
	cmd := &cobra.Command{
		Use:   "update <id|name>",
		Short: "Update an existing inbound listener",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			cur, id, err := c.resolveInbound(ctx, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			payload := copyFields(cur, "name", "protocol", "listen", "port", "port_spec", "enabled", "cert_id", "config_json")
			if cmd.Flags().Changed("name") {
				payload["name"] = name
			}
			if cmd.Flags().Changed("protocol") {
				payload["protocol"] = proto
			}
			if cmd.Flags().Changed("listen") {
				payload["listen"] = listen
			}
			if cmd.Flags().Changed("port") {
				payload["port"] = port
			}
			if cmd.Flags().Changed("port-spec") {
				payload["port_spec"] = portSpec
			}
			if cmd.Flags().Changed("enabled") {
				payload["enabled"] = enabled
			}
			if clearCert {
				payload["cert_id"] = nil
			} else if cmd.Flags().Changed("cert-id") {
				payload["cert_id"] = certID
			}
			if cmd.Flags().Changed("config") {
				cfg, err := readJSONArg(cfgRaw)
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
				payload["config_json"] = cfg
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "inbound.update", "id": id, "request": payload})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPut, fmt.Sprintf("/api/inbounds/%d", id), payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "new inbound name")
	cmd.Flags().StringVar(&proto, "protocol", "", "new protocol")
	cmd.Flags().StringVar(&listen, "listen", "", "new listen address")
	cmd.Flags().IntVar(&port, "port", 0, "new listen port")
	cmd.Flags().StringVar(&portSpec, "port-spec", "", "new port spec")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "enabled state")
	cmd.Flags().Int64Var(&certID, "cert-id", 0, "new certificate ID")
	cmd.Flags().BoolVar(&clearCert, "clear-cert", false, "detach certificate")
	cmd.Flags().StringVar(&cfgRaw, "config", "", "new protocol config JSON string or @file.json")
	return cmd
}


func newOutboundCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "outbound",
		Short: "Manage Mihomo outbound proxies",
	}
	cmd.AddCommand(
		newListCmd(opts, stdout, stderr, "List outbounds (secrets redacted unless --reveal)", "/api/outbounds"),
		newGetCmd(opts, stdout, stderr, "get <id|name>", "Get one outbound proxy", resolveOutboundFn),
		newOutboundAddCmd(opts, stdout, stderr),
		newOutboundUpdateCmd(opts, stdout, stderr),
		newDelCmd(opts, stdout, stderr, "outbound", "<id|name>", "/api/outbounds", resolveOutboundFn),
		newToggleCmd(opts, stdout, stderr, "outbound", "/api/outbounds", true, resolveOutboundFn),
		newToggleCmd(opts, stdout, stderr, "outbound", "/api/outbounds", false, resolveOutboundFn),
	)
	return cmd
}

func newOutboundAddCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var name, obType, server, note, cfgRaw string
	var port int
	var enabled bool
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Create a new outbound proxy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(name) == "" || strings.TrimSpace(obType) == "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--name and --type are required", "run 'm-ui schema outbound --json' to inspect types and fields")
			}
			cfg, err := readJSONArg(cfgRaw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			payload := map[string]any{
				"name": name, "type": obType, "server": server,
				"port": port, "enabled": enabled, "note": note, "config_json": cfg,
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "outbound.add", "request": payload})
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			return runCallJSON(ctx, opts, stdout, stderr, clientFromOpts(opts), http.MethodPost, "/api/outbounds", payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "unique outbound name")
	cmd.Flags().StringVar(&obType, "type", "", "outbound type (see 'm-ui schema outbound --json')")
	cmd.Flags().StringVar(&server, "server", "", "remote server address")
	cmd.Flags().IntVar(&port, "port", 0, "remote server port")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "whether the outbound is enabled")
	cmd.Flags().StringVar(&note, "note", "", "optional note")
	cmd.Flags().StringVar(&cfgRaw, "config", "", "type config JSON string or @file.json")
	return cmd
}

func newOutboundUpdateCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var name, obType, server, note, cfgRaw string
	var port int
	var enabled bool
	cmd := &cobra.Command{
		Use:   "update <id|name>",
		Short: "Update an existing outbound proxy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			cur, id, err := c.resolveOutbound(ctx, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			payload := copyFields(cur, "name", "type", "server", "port", "enabled", "note", "config_json")
			if cmd.Flags().Changed("name") {
				payload["name"] = name
			}
			if cmd.Flags().Changed("type") {
				payload["type"] = obType
			}
			if cmd.Flags().Changed("server") {
				payload["server"] = server
			}
			if cmd.Flags().Changed("port") {
				payload["port"] = port
			}
			if cmd.Flags().Changed("enabled") {
				payload["enabled"] = enabled
			}
			if cmd.Flags().Changed("note") {
				payload["note"] = note
			}
			if cmd.Flags().Changed("config") {
				cfg, err := readJSONArg(cfgRaw)
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
				payload["config_json"] = cfg
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "outbound.update", "id": id, "request": payload})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPut, fmt.Sprintf("/api/outbounds/%d", id), payload)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "new outbound name")
	cmd.Flags().StringVar(&obType, "type", "", "new outbound type")
	cmd.Flags().StringVar(&server, "server", "", "new server address")
	cmd.Flags().IntVar(&port, "port", 0, "new server port")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "enabled state")
	cmd.Flags().StringVar(&note, "note", "", "new note")
	cmd.Flags().StringVar(&cfgRaw, "config", "", "new config JSON string or @file.json")
	return cmd
}


type ruleSetPayload struct {
	Rules         []map[string]any `json:"rules"`
	MatchOutbound string           `json:"match_outbound"`
}

func fetchRuleSet(ctx context.Context, c *localClient) (ruleSetPayload, error) {
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/rules", nil)
	if err != nil {
		return ruleSetPayload{}, err
	}
	var rs ruleSetPayload
	if err := json.Unmarshal(raw, &rs); err != nil {
		return ruleSetPayload{}, err
	}
	if rs.Rules == nil {
		rs.Rules = []map[string]any{}
	}
	return rs, nil
}

func newRuleCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rule",
		Short: "Manage ordered Mihomo top-level routing rules",
	}
	cmd.AddCommand(
		newListCmd(opts, stdout, stderr, "List ordered routing rules and MATCH fallback", "/api/rules"),
		newRuleAddCmd(opts, stdout, stderr),
		newRuleUpdateCmd(opts, stdout, stderr),
		newRuleDelCmd(opts, stdout, stderr),
	)
	return cmd
}

func newRuleAddCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var rType, payloadStr, outbound, filePath string
	var enabled, noResolve bool
	var index int
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add one routing rule (or batch-replace with --file)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)

			if strings.TrimSpace(filePath) != "" {
				b, err := os.ReadFile(filePath)
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, "failed to read rule file", "check --file path", err))
				}
				var rs ruleSetPayload
				if err := json.Unmarshal(b, &rs); err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, "invalid rule set JSON", "provide {\"rules\":[...],\"match_outbound\":\"DIRECT\"}", err))
				}
				if len(rs.Rules) > maxBatchWithoutYes && !opts.yes && !opts.dryRun {
					return emitUsageErr(stdout, stderr, opts.asJSON,
						fmt.Sprintf("batch rule write exceeds %d items (%d)", maxBatchWithoutYes, len(rs.Rules)),
						"re-run with --yes to confirm or --dry-run to preview")
				}
				if opts.dryRun {
					return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "rule.batch-replace", "request": rs})
				}
				return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPut, "/api/rules", rs)
			}

			if strings.TrimSpace(rType) == "" || strings.TrimSpace(payloadStr) == "" || strings.TrimSpace(outbound) == "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--type, --payload, and --outbound are required", "run 'm-ui schema rule --json' to inspect allowed rule types")
			}
			rs, err := fetchRuleSet(ctx, c)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			entry := map[string]any{
				"enabled": enabled, "type": rType, "payload": payloadStr,
				"outbound": outbound, "no_resolve": noResolve,
			}
			if index > 0 && index <= len(rs.Rules) {
				pos := index - 1
				rs.Rules = append(rs.Rules[:pos], append([]map[string]any{entry}, rs.Rules[pos:]...)...)
			} else {
				rs.Rules = append(rs.Rules, entry)
			}
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "rule.add", "request": rs})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPut, "/api/rules", rs)
		},
	}
	cmd.Flags().StringVar(&rType, "type", "", "rule type (e.g. DOMAIN-SUFFIX, IP-CIDR)")
	cmd.Flags().StringVar(&payloadStr, "payload", "", "rule match payload")
	cmd.Flags().StringVar(&outbound, "outbound", "", "target outbound/group/DIRECT/REJECT")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "whether the rule is enabled")
	cmd.Flags().BoolVar(&noResolve, "no-resolve", false, "skip DNS resolution for IP-CIDR")
	cmd.Flags().IntVar(&index, "index", 0, "optional 1-based insertion index (default append)")
	cmd.Flags().StringVar(&filePath, "file", "", "optional JSON file for batch rule replacement")
	return cmd
}

func newRuleUpdateCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var rType, payloadStr, outbound string
	var enabled, noResolve bool
	cmd := &cobra.Command{
		Use:   "update <index>",
		Short: "Update a routing rule by 1-based index",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			idx, err := strconv.Atoi(args[0])
			if err != nil || idx < 1 {
				return emitUsageErr(stdout, stderr, opts.asJSON, "invalid rule index", "provide a 1-based integer index from 'm-ui rule list --json'")
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			rs, err := fetchRuleSet(ctx, c)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if idx > len(rs.Rules) {
				return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeNotFound, fmt.Sprintf("rule index %d out of range (1..%d)", idx, len(rs.Rules)), "run 'm-ui rule list --json'", nil))
			}
			entry := rs.Rules[idx-1]
			if cmd.Flags().Changed("type") {
				entry["type"] = rType
			}
			if cmd.Flags().Changed("payload") {
				entry["payload"] = payloadStr
			}
			if cmd.Flags().Changed("outbound") {
				entry["outbound"] = outbound
			}
			if cmd.Flags().Changed("enabled") {
				entry["enabled"] = enabled
			}
			if cmd.Flags().Changed("no-resolve") {
				entry["no_resolve"] = noResolve
			}
			rs.Rules[idx-1] = entry
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "rule.update", "index": idx, "request": rs})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPut, "/api/rules", rs)
		},
	}
	cmd.Flags().StringVar(&rType, "type", "", "new rule type")
	cmd.Flags().StringVar(&payloadStr, "payload", "", "new rule payload")
	cmd.Flags().StringVar(&outbound, "outbound", "", "new target outbound")
	cmd.Flags().BoolVar(&enabled, "enabled", true, "enabled state")
	cmd.Flags().BoolVar(&noResolve, "no-resolve", false, "no-resolve flag")
	return cmd
}

func newRuleDelCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "del <index>",
		Short: "Delete a routing rule by 1-based index (requires --yes)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireYes(stdout, stderr, opts, "m-ui rule del"); err != nil {
				return err
			}
			idx, err := strconv.Atoi(args[0])
			if err != nil || idx < 1 {
				return emitUsageErr(stdout, stderr, opts.asJSON, "invalid rule index", "provide a 1-based integer index from 'm-ui rule list --json'")
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			rs, err := fetchRuleSet(ctx, c)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if idx > len(rs.Rules) {
				return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeNotFound, fmt.Sprintf("rule index %d out of range (1..%d)", idx, len(rs.Rules)), "run 'm-ui rule list --json'", nil))
			}
			rs.Rules = append(rs.Rules[:idx-1], rs.Rules[idx:]...)
			if opts.dryRun {
				return emitData(stdout, opts, map[string]any{"dry_run": true, "action": "rule.del", "index": idx, "request": rs})
			}
			return runCallJSON(ctx, opts, stdout, stderr, c, http.MethodPut, "/api/rules", rs)
		},
	}
}


func newSubCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sub",
		Short: "Fetch user subscription metadata or rendered content",
	}
	var target string
	getCmd := &cobra.Command{
		Use:   "get <id|username>",
		Short: "Get subscription URL/links for a user (redacted unless --reveal)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			c := clientFromOpts(opts)
			detail, id, err := c.resolveUser(ctx, args[0])
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			user, _ := detail["user"].(map[string]any)
			username, _ := user["username"].(string)
			tok, _ := user["sub_token"].(string)

			linksRaw, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/users/%d/links", id), nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			var linksData map[string]any
			if err := json.Unmarshal(linksRaw, &linksData); err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			out := map[string]any{"user_id": id, "username": username}
			subURL, _ := linksData["sub_url"].(string)
			if opts.reveal {
				out["sub_token"] = tok
				out["sub_url"] = subURL
				out["links"] = linksData["links"]
				if strings.TrimSpace(target) != "" {
					body, err := c.doText(ctx, "/sub/"+url.PathEscape(tok)+"?target="+url.QueryEscape(target))
					if err != nil {
						return printErrTo(stdout, stderr, opts.asJSON, err)
					}
					out["target"] = target
					out["content"] = body
				}
			} else {
				out["sub_token"] = redactedPlaceholder
				out["sub_url"] = redactSubURL(subURL, tok)
				if rawLinks, ok := linksData["links"].([]any); ok {
					redacted := make([]string, len(rawLinks))
					for i := range rawLinks {
						redacted[i] = redactedPlaceholder
					}
					out["links"] = redacted
				}
				out["redacted"] = true
				out["hint"] = "pass --reveal to print plaintext subscription token, URL, and share links"
			}
			if opts.asJSON {
				return writeJSONOK(stdout, out)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		},
	}
	getCmd.Flags().StringVar(&target, "target", "", "optional subscription target to render (requires --reveal)")
	cmd.AddCommand(getCmd)
	return cmd
}


func newLogsCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var lines int
	var level, search string
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Read and filter Mihomo runtime logs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			q := fmt.Sprintf("/api/system/logs?lines=%d", lines)
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodGet, q, nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			var resp struct {
				Lines  []string `json:"lines"`
				Count  int      `json:"count"`
				Exists bool     `json:"exists"`
				Source string   `json:"source"`
			}
			if err := json.Unmarshal(raw, &resp); err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			levelNeedle := strings.ToLower(strings.TrimSpace(level))
			searchNeedle := strings.ToLower(strings.TrimSpace(search))
			filtered := make([]string, 0, len(resp.Lines))
			for _, line := range resp.Lines {
				lower := strings.ToLower(line)
				if levelNeedle != "" && !strings.Contains(lower, "level="+levelNeedle) && !strings.Contains(lower, "["+levelNeedle+"]") && !strings.Contains(lower, " "+levelNeedle+" ") {
					continue
				}
				if searchNeedle != "" && !strings.Contains(lower, searchNeedle) {
					continue
				}
				filtered = append(filtered, line)
			}
			payload := map[string]any{"lines": filtered, "count": len(filtered), "exists": resp.Exists, "source": resp.Source}
			if opts.asJSON {
				return writeJSONOK(stdout, payload)
			}
			for _, line := range filtered {
				fmt.Fprintln(stdout, line)
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&lines, "lines", 100, "number of tail lines to fetch (1..500)")
	cmd.Flags().StringVar(&level, "level", "", "filter by log level (e.g. info, warn, error)")
	cmd.Flags().StringVar(&search, "search", "", "case-insensitive substring filter")
	return cmd
}
