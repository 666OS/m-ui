package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mcp"
	"github.com/666OS/m-ui/internal/mihomo"
)

func strArg(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func boolArg(args map[string]any, key string, fallback bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return fallback
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return fallback
}

func buildMCPTools(opts *cliOpts) []mcp.Tool {
	c := clientFromOpts(opts)
	c.sourceHeader = "mcp"
	paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)

	return []mcp.Tool{
		{
			Name:        "get_context",
			Description: "Return non-secret system context: version, Mihomo runtime state, protocol scale, resource counts, listening ports, and health summary.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Write:       false,
			Handler: func(ctx context.Context, _ mcp.Principal, _ map[string]any) (any, error) {
				validator := mihomo.NewExecValidator(paths.MihomoBin)
				ctrl := mihomo.NewClient(paths.SocketPath)
				return buildContext(ctx, paths, validator, ctrl, time.Now()), nil
			},
		},
		{
			Name:        "get_schema",
			Description: "Export SSOT schema definitions and examples for m-ui objects (inbound, outbound, proxy-group, rule, user, system-config, list, all).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"object": map[string]any{"type": "string", "description": "Object name, 'list', or 'all'."},
				},
			},
			Write: false,
			Handler: func(_ context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				obj := strings.ToLower(strArg(args, "object"))
				if obj == "" || obj == "list" {
					return map[string]any{"objects": schemaOrder}, nil
				}
				if obj == "all" {
					return map[string]any{"objects": schemaOrder, "schemas": allSchemas()}, nil
				}
				spec, ok := getSchema(obj)
				if !ok {
					return nil, fmt.Errorf("unknown schema object %q (use: %s, list, all)", obj, strings.Join(schemaOrder, ", "))
				}
				return spec, nil
			},
		},
		{
			Name:        "list_users",
			Description: "List panel users (sensitive tokens redacted).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Write:       false,
			Handler: func(ctx context.Context, _ mcp.Principal, _ map[string]any) (any, error) {
				raw, err := c.doJSON(ctx, http.MethodGet, "/api/users", nil)
				if err != nil {
					return nil, err
				}
				return decodeAny(raw)
			},
		},
		{
			Name:        "get_user",
			Description: "Get one user and inbound bindings by username or numeric ID (sensitive fields redacted).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{"type": "string", "description": "Username or numeric user ID."},
				},
				"required": []string{"name"},
			},
			Write: false,
			Handler: func(ctx context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				ref := strArg(args, "name")
				if ref == "" {
					return nil, fmt.Errorf("name is required")
				}
				detail, _, err := c.resolveUser(ctx, ref)
				return detail, err
			},
		},
		{
			Name:        "list_inbounds",
			Description: "List Mihomo inbound listeners (secrets redacted).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Write:       false,
			Handler: func(ctx context.Context, _ mcp.Principal, _ map[string]any) (any, error) {
				raw, err := c.doJSON(ctx, http.MethodGet, "/api/inbounds", nil)
				if err != nil {
					return nil, err
				}
				return decodeAny(raw)
			},
		},
		{
			Name:        "list_outbounds",
			Description: "List Mihomo outbound proxies (secrets redacted).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Write:       false,
			Handler: func(ctx context.Context, _ mcp.Principal, _ map[string]any) (any, error) {
				raw, err := c.doJSON(ctx, http.MethodGet, "/api/outbounds", nil)
				if err != nil {
					return nil, err
				}
				return decodeAny(raw)
			},
		},
		{
			Name:        "get_subscription",
			Description: "Get redacted subscription metadata for a user (never exposes plaintext token or share links).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"user": map[string]any{"type": "string", "description": "Username or numeric user ID."},
				},
				"required": []string{"user"},
			},
			Write: false,
			Handler: func(ctx context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				ref := strArg(args, "user")
				if ref == "" {
					return nil, fmt.Errorf("user is required")
				}
				detail, id, err := c.resolveUser(ctx, ref)
				if err != nil {
					return nil, err
				}
				user, _ := detail["user"].(map[string]any)
				username, _ := user["username"].(string)
				tok, _ := user["sub_token"].(string)
				raw, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/users/%d/links", id), nil)
				if err != nil {
					return nil, err
				}
				var linksData map[string]any
				if err := json.Unmarshal(raw, &linksData); err != nil {
					return nil, err
				}
				subURL, _ := linksData["sub_url"].(string)
				linkCount := 0
				if ls, ok := linksData["links"].([]any); ok {
					linkCount = len(ls)
				}
				return map[string]any{
					"user_id":    id,
					"username":   username,
					"sub_token":  redactedPlaceholder,
					"sub_url":    redactSubURL(subURL, tok),
					"link_count": linkCount,
					"redacted":   true,
				}, nil
			},
		},
		{
			Name:        "diagnose",
			Description: "Run global and optional per-user root-cause diagnosis.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"user": map[string]any{"type": "string", "description": "Optional username to diagnose."},
				},
			},
			Write: false,
			Handler: func(ctx context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				q := "/api/diagnose"
				if user := strArg(args, "user"); user != "" {
					q += "?user=" + url.QueryEscape(user)
				}
				raw, err := c.doJSON(ctx, http.MethodGet, q, nil)
				if err != nil {
					return nil, err
				}
				return decodeAny(raw)
			},
		},

		{
			Name:        "create_user",
			Description: "Create a new user account (requires write/admin role).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"username":    map[string]any{"type": "string"},
					"note":        map[string]any{"type": "string"},
					"enabled":     map[string]any{"type": "boolean"},
					"quota_bytes": map[string]any{"type": "integer"},
					"expires_at":  map[string]any{"type": "integer"},
					"inbounds":    map[string]any{"type": "string", "description": "Optional comma-separated inbound IDs/names or 'all'."},
				},
				"required": []string{"username"},
			},
			Write: true,
			Handler: func(ctx context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				username := strArg(args, "username")
				if username == "" {
					return nil, fmt.Errorf("username is required")
				}
				payload := map[string]any{
					"username": username,
					"note":     strArg(args, "note"),
					"enabled":  boolArg(args, "enabled", true),
				}
				if v, ok := args["quota_bytes"]; ok && v != nil {
					payload["quota_bytes"] = v
				}
				if v, ok := args["expires_at"]; ok && v != nil {
					payload["expires_at"] = v
				}
				raw, err := c.doJSON(ctx, http.MethodPost, "/api/users", payload)
				if err != nil {
					return nil, err
				}
				uObj, err := decodeAny(raw)
				if err != nil {
					return nil, err
				}
				if inSpec := strArg(args, "inbounds"); inSpec != "" {
					ids, err := resolveInboundIDs(ctx, c, inSpec)
					if err != nil {
						return nil, err
					}
					uid := int64FromAny(uObj.(map[string]any)["id"])
					if _, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/users/%d/inbounds", uid), map[string]any{"inbound_ids": ids}); err != nil {
						return nil, err
					}
					if detail, _, err := c.resolveUser(ctx, strconv.FormatInt(uid, 10)); err == nil {
						return detail, nil
					}
				}
				return uObj, nil
			},
		},
		{
			Name:        "update_user",
			Description: "Update an existing user's fields, limits, or inbound bindings (requires write/admin role).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"user":        map[string]any{"type": "string", "description": "Existing username or numeric ID."},
					"username":    map[string]any{"type": "string"},
					"note":        map[string]any{"type": "string"},
					"enabled":     map[string]any{"type": "boolean"},
					"quota_bytes": map[string]any{"type": "integer"},
					"expires_at":  map[string]any{"type": "integer"},
					"inbounds":    map[string]any{"type": "string"},
				},
				"required": []string{"user"},
			},
			Write: true,
			Handler: func(ctx context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				ref := strArg(args, "user")
				if ref == "" {
					return nil, fmt.Errorf("user is required")
				}
				detail, id, err := c.resolveUser(ctx, ref)
				if err != nil {
					return nil, err
				}
				cur, _ := detail["user"].(map[string]any)
				payload := map[string]any{
					"username": cur["username"],
					"note":     cur["note"],
					"enabled":  cur["enabled"],
				}
				if v := strArg(args, "username"); v != "" {
					payload["username"] = v
				}
				if _, ok := args["note"]; ok {
					payload["note"] = strArg(args, "note")
				}
				if _, ok := args["enabled"]; ok {
					payload["enabled"] = boolArg(args, "enabled", true)
				}
				if v, ok := args["quota_bytes"]; ok {
					payload["quota_bytes"] = v
				}
				if v, ok := args["expires_at"]; ok {
					payload["expires_at"] = v
				}
				raw, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/users/%d", id), payload)
				if err != nil {
					return nil, err
				}
				if inSpec, ok := args["inbounds"]; ok {
					s, _ := inSpec.(string)
					ids, err := resolveInboundIDs(ctx, c, s)
					if err != nil {
						return nil, err
					}
					if _, err := c.doJSON(ctx, http.MethodPut, fmt.Sprintf("/api/users/%d/inbounds", id), map[string]any{"inbound_ids": ids}); err != nil {
						return nil, err
					}
				}
				return decodeAny(raw)
			},
		},
		{
			Name:        "create_inbound",
			Description: "Create a new Mihomo inbound listener (requires write/admin role).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":        map[string]any{"type": "string"},
					"protocol":    map[string]any{"type": "string"},
					"listen":      map[string]any{"type": "string"},
					"port":        map[string]any{"type": "integer"},
					"port_spec":   map[string]any{"type": "string"},
					"enabled":     map[string]any{"type": "boolean"},
					"cert_id":     map[string]any{"type": "integer"},
					"config_json": map[string]any{"type": "string"},
				},
				"required": []string{"name", "protocol", "port"},
			},
			Write: true,
			Handler: func(ctx context.Context, _ mcp.Principal, args map[string]any) (any, error) {
				listen := strArg(args, "listen")
				payload := map[string]any{
					"name":        strArg(args, "name"),
					"protocol":    strArg(args, "protocol"),
					"listen":      listen,
					"port":        int64FromAny(args["port"]),
					"port_spec":   strArg(args, "port_spec"),
					"enabled":     boolArg(args, "enabled", true),
					"config_json": strArg(args, "config_json"),
				}
				if v, ok := args["cert_id"]; ok && v != nil {
					payload["cert_id"] = v
				}
				raw, err := c.doJSON(ctx, http.MethodPost, "/api/inbounds", payload)
				if err != nil {
					return nil, err
				}
				return decodeAny(raw)
			},
		},
		{
			Name:        "plan_apply",
			Description: "Validate, diff, preflight with mihomo -t, and optionally apply declarative YAML state (dry_run defaults to true; deletes/>20 changes require yes=true).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"yaml":    map[string]any{"type": "string"},
					"dry_run": map[string]any{"type": "boolean"},
					"yes":     map[string]any{"type": "boolean"},
				},
				"required": []string{"yaml"},
			},
			Write: true,
			Handler: func(ctx context.Context, p mcp.Principal, args map[string]any) (any, error) {
				y := strArg(args, "yaml")
				if y == "" {
					return nil, fmt.Errorf("yaml is required")
				}
				dryRun := boolArg(args, "dry_run", true)
				yes := boolArg(args, "yes", false)
				if p.Transport == "http" && !dryRun {
					return nil, fmt.Errorf("forbidden: HTTP MCP mode only allows plan_apply with dry_run=true; run live apply via local CLI or m-ui mcp --stdio")
				}
				raw, err := c.doJSON(ctx, http.MethodPost, "/api/plan/apply", map[string]any{
					"yaml":    y,
					"dry_run": dryRun,
					"yes":     yes,
				})
				if err != nil {
					return nil, err
				}
				return decodeAny(raw)
			},
		},
	}
}

func newMCPServerFromOpts(opts *cliOpts) *mcp.Server {
	c := clientFromOpts(opts)
	authFn := func(ctx context.Context, bearer string) (mcp.Principal, error) {
		raw, err := c.doJSON(ctx, http.MethodPost, "/api/tokens/verify", map[string]any{"token": bearer})
		if err != nil {
			return mcp.Principal{}, err
		}
		var tok struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if err := json.Unmarshal(raw, &tok); err != nil {
			return mcp.Principal{}, err
		}
		return mcp.Principal{Role: tok.Role, TokenName: tok.Name}, nil
	}
	auditFn := func(ctx context.Context, tokenName, action, target, summary string) {
		_, _ = c.doJSON(ctx, http.MethodPost, "/api/audit", map[string]any{
			"source":     "mcp",
			"token_name": tokenName,
			"action":     action,
			"target":     target,
			"summary":    summary,
		})
	}
	return mcp.NewServer("m-ui", Version, buildMCPTools(opts), authFn, auditFn)
}

func newMCPCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var useStdio bool
	var httpAddr string
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run thin MCP server over stdio or loopback HTTP (Bearer token required)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			httpSet := cmd.Flags().Changed("http")
			if useStdio && httpSet {
				return emitUsageErr(stdout, stderr, opts.asJSON, "specify either --stdio or --http, not both", "use: m-ui mcp --stdio OR m-ui mcp --http 127.0.0.1:26661")
			}
			if !useStdio && !httpSet {
				useStdio = true
			}
			srv := newMCPServerFromOpts(opts)
			if useStdio {
				if err := srv.ServeStdio(cmd.Context(), os.Stdin, stdout); err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, err)
				}
				return nil
			}
			if strings.TrimSpace(httpAddr) == "" {
				httpAddr = "127.0.0.1:26661"
			}
			if !mcp.IsLoopbackAddr(httpAddr) {
				return emitUsageErr(stdout, stderr, opts.asJSON,
					fmt.Sprintf("refusing to bind MCP HTTP server to non-loopback address %q", httpAddr),
					"bind to 127.0.0.1:26661 or localhost and put a TLS reverse proxy in front if remote access is required")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			httpSrv := &http.Server{
				Addr:              httpAddr,
				Handler:           srv.HTTPHandler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() {
				<-ctx.Done()
				shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shCtx)
			}()
			fmt.Fprintf(stderr, "m-ui: MCP HTTP server listening on http://%s (Bearer token required)\n", httpAddr)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&useStdio, "stdio", false, "serve JSON-RPC 2.0 MCP over stdin/stdout")
	cmd.Flags().StringVar(&httpAddr, "http", "127.0.0.1:26661", "serve MCP over loopback HTTP requiring Bearer token")
	return cmd
}
