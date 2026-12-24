package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/errs"
)

func newExportCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export deterministic logical state as YAML (redacted unless --reveal)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			q := "/api/plan/export"
			if opts.reveal {
				q += "?reveal=true"
			}
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodGet, q, nil)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			var resp struct {
				Redacted bool   `json:"redacted"`
				YAML     string `json:"yaml"`
				State    any    `json:"state"`
			}
			if err := json.Unmarshal(raw, &resp); err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if strings.TrimSpace(outPath) != "" {
				if err := os.WriteFile(outPath, []byte(resp.YAML), 0o600); err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to write export file", "check --out path permissions", err))
				}
				if opts.asJSON {
					return writeJSONOK(stdout, map[string]any{
						"path":     outPath,
						"bytes":    len(resp.YAML),
						"redacted": resp.Redacted,
					})
				}
				fmt.Fprintf(stdout, "State exported to %s (%d bytes, redacted=%t)\n", outPath, len(resp.YAML), resp.Redacted)
				return nil
			}
			if opts.asJSON {
				return writeJSONOK(stdout, map[string]any{
					"redacted": resp.Redacted,
					"yaml":     resp.YAML,
					"state":    resp.State,
				})
			}
			fmt.Fprint(stdout, resp.YAML)
			return nil
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "optional file path to write YAML (mode 0600)")
	return cmd
}

func newApplyCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var filePath string
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Validate, diff, and apply a declarative YAML state file (supports --dry-run and --yes)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(filePath) == "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "-f / --file is required", "example: m-ui apply -f state.yaml --dry-run --json")
			}
			b, err := os.ReadFile(filePath)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, fmt.Sprintf("failed to read state file %s", filePath), "check file path and permissions", err))
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
			defer cancel()
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodPost, "/api/plan/apply", map[string]any{
				"yaml":    string(b),
				"dry_run": opts.dryRun,
				"yes":     opts.yes,
			})
			if err != nil {
				if appErr, ok := err.(*errs.AppError); ok && appErr.Code == "confirmation_required" {
					return emitUsageErr(stdout, stderr, opts.asJSON, appErr.Message, appErr.Hint)
				}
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
	cmd.Flags().StringVarP(&filePath, "file", "f", "", "YAML state file produced by 'm-ui export --reveal'")
	return cmd
}

func newUndoCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "undo",
		Short: "Roll back to the last automatic pre-apply snapshot and reload Mihomo (requires --yes)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireYes(stdout, stderr, opts, "m-ui undo"); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
			defer cancel()
			raw, err := clientFromOpts(opts).doJSON(ctx, http.MethodPost, "/api/plan/undo", nil)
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
