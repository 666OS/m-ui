package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
)

func panelURLFromListen(listen, webPath string) (string, string) {
	listen = strings.TrimSpace(listen)
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		host = strings.Trim(listen, "[]")
		port = ""
	}
	note := ""
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "<server-ip>"
		note = "listening on all interfaces; replace <server-ip> with this server's address"
	}
	authority := host
	if port != "" {
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	path := strings.TrimRight(webPath, "/")
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "http://" + authority + path, note
}

func newPathsCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "paths",
		Short: "View or update decoupled web_path, sub_path, and public_url",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPathsShow(cmd, opts, stdout, stderr)
		},
	}
	cmd.AddCommand(
		newPathsShowCmd(opts, stdout, stderr),
		newPathsSetCmd(opts, stdout, stderr),
	)
	return cmd
}

func newPathsShowCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show current web_path, sub_path, and public_url",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPathsShow(cmd, opts, stdout, stderr)
		},
	}
}

func runPathsShow(cmd *cobra.Command, opts *cliOpts, stdout, stderr io.Writer) error {
	paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
	if _, err := os.Stat(paths.DBPath); err != nil {
		if os.IsNotExist(err) {
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(
				errs.CodeNotFound,
				fmt.Sprintf("database not initialized at %s", paths.DBPath),
				"start m-ui serve first (running 'm-ui paths show' will not create the database)",
				nil,
			))
		}
		return printErrTo(stdout, stderr, opts.asJSON, err)
	}
	st, err := store.OpenReadOnly(cmd.Context(), paths.DBPath)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, err)
	}
	defer st.Close()

	app := service.NewApp(st, paths, nil, nil)
	pp, err := app.GetPanelPaths(cmd.Context())
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, err)
	}
	panelURL, panelURLNote := panelURLFromListen(opts.listen, pp.WebPath)
	if opts.asJSON {
		return writeJSONOK(stdout, struct {
			service.PanelPaths
			PanelURL     string `json:"panel_url"`
			PanelURLNote string `json:"panel_url_note,omitempty"`
		}{
			PanelPaths:   pp,
			PanelURL:     panelURL,
			PanelURLNote: panelURLNote,
		})
	}
	fmt.Fprintf(stdout, "panel_url: %s\n", panelURL)
	if panelURLNote != "" {
		fmt.Fprintf(stdout, "panel_url_note: %s\n", panelURLNote)
	}
	fmt.Fprintf(stdout, "web_path: %s\nsub_path: %s\n", pp.WebPath, pp.SubPath)
	if pp.PublicURL != "" {
		fmt.Fprintf(stdout, "public_url: %s\n", pp.PublicURL)
	}
	return nil
}

func newPathsSetCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var (
		webPath   string
		subPath   string
		publicURL string
		rotateWeb bool
		rotateSub bool
	)
	cmd := &cobra.Command{
		Use:   "set",
		Short: "Update web_path, sub_path, or public_url (requires m-ui restart)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rotateWeb && strings.TrimSpace(webPath) != "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--rotate-web and --web-path cannot be used together", "choose either --rotate-web or --web-path")
			}
			if rotateSub && strings.TrimSpace(subPath) != "" {
				return emitUsageErr(stdout, stderr, opts.asJSON, "--rotate-sub and --sub-path cannot be used together", "choose either --rotate-sub or --sub-path")
			}

			paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
			st, err := store.Open(cmd.Context(), paths.DBPath)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			defer st.Close()

			app := service.NewApp(st, paths, nil, nil)
			cur, err := app.EnsurePanelPaths(cmd.Context())
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			next := cur
			if rotateWeb {
				wp, err := service.GenerateRandomWebPath()
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, "failed to rotate web_path", "retry command", err))
				}
				next.WebPath = wp
			} else if cmd.Flags().Changed("web-path") {
				next.WebPath = webPath
			}
			if rotateSub {
				sp, err := service.GenerateRandomSubPath()
				if err != nil {
					return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, "failed to rotate sub_path", "retry command", err))
				}
				next.SubPath = sp
			} else if cmd.Flags().Changed("sub-path") {
				next.SubPath = subPath
			}
			if cmd.Flags().Changed("public-url") {
				next.PublicURL = publicURL
			}

			saved, err := app.SetPanelPaths(cmd.Context(), next)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, map[string]any{
					"web_path":         saved.WebPath,
					"sub_path":         saved.SubPath,
					"public_url":       saved.PublicURL,
					"restart_required": true,
				})
			}
			fmt.Fprintf(stdout, "web_path: %s\nsub_path: %s\n", saved.WebPath, saved.SubPath)
			if saved.PublicURL != "" {
				fmt.Fprintf(stdout, "public_url: %s\n", saved.PublicURL)
			}
			fmt.Fprintln(stdout, "Restart m-ui to apply the updated paths.")
			return nil
		},
	}
	cmd.Flags().StringVar(&webPath, "web-path", "", "panel base path prefix (e.g. /panel/)")
	cmd.Flags().StringVar(&subPath, "sub-path", "", "subscription base path prefix (e.g. /sub/)")
	cmd.Flags().StringVar(&publicURL, "public-url", "", "optional public base URL for subscription links (e.g. https://sub.example.com)")
	cmd.Flags().BoolVar(&rotateWeb, "rotate-web", false, "generate a new random web_path")
	cmd.Flags().BoolVar(&rotateSub, "rotate-sub", false, "generate a new random sub_path")
	return cmd
}
