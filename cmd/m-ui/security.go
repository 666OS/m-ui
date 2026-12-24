package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/errs"
)

func parseExpiresFlag(raw string) (*int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		v := t.Unix()
		return &v, nil
	}
	if strings.HasSuffix(raw, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(raw, "d"))
		if err == nil && days > 0 {
			v := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
			return &v, nil
		}
	}
	if dur, err := time.ParseDuration(raw); err == nil && dur > 0 {
		v := time.Now().Add(dur).Unix()
		return &v, nil
	}
	return nil, errs.New(errs.CodeValidationError, fmt.Sprintf("invalid --expires value %q", raw), "use a duration like 24h, 30d, or an RFC3339 timestamp", nil)
}

func newTokenCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage tiered API tokens (read, write, admin)",
	}
	cmd.AddCommand(
		newTokenAddCmd(opts, stdout, stderr),
		newTokenListCmd(opts, stdout, stderr),
		newTokenRevokeCmd(opts, stdout, stderr),
	)
	return cmd
}

func newTokenAddCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var name, role, expires string
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Create a new API token (plaintext is printed once only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(name) == "" || strings.TrimSpace(role) == "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--name and --role are required", "example: m-ui token add --name bot-read --role read --expires 30d --json")
			}
			exp, err := parseExpiresFlag(expires)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			payload := map[string]any{
				"name": name,
				"role": role,
			}
			if exp != nil {
				payload["expires_at"] = *exp
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodPost, "/api/tokens", payload)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			v, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, v)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "unique token name")
	cmd.Flags().StringVar(&role, "role", "read", "token role: read, write, or admin")
	cmd.Flags().StringVar(&expires, "expires", "", "optional expiry (e.g. 24h, 30d, or RFC3339)")
	return cmd
}

func newTokenListCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List API tokens (prefixes and metadata only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodGet, "/api/tokens", nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			v, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, v)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		},
	}
}

func newTokenRevokeCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <id|name>",
		Short: "Revoke an API token immediately (requires --yes)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireYes(stdout, stderr, opts, "m-ui token revoke"); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodDelete, "/api/tokens/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			v, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, v)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		},
	}
}

func newAuditCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var limit int
	var source string
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect recent redacted audit log entries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			q := fmt.Sprintf("/api/audit?limit=%d", limit)
			if strings.TrimSpace(source) != "" {
				q += "&source=" + url.QueryEscape(source)
			}
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodGet, q, nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			v, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, v)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum number of audit entries to return (1..500)")
	cmd.Flags().StringVar(&source, "source", "", "filter by source: ui, cli, api, or mcp")
	return cmd
}

func newDiagnoseCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var user string
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "Run global and optional per-user root-cause diagnosis",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			q := "/api/diagnose"
			if strings.TrimSpace(user) != "" {
				q += "?user=" + url.QueryEscape(user)
			}
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodGet, q, nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			v, err := decodeAny(raw)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, v)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "optional username to diagnose end-to-end connectivity")
	return cmd
}
