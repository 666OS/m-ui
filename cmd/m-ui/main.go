package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/api"
	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/web"
)

type cliOpts struct {
	dataDir        string
	socketDir      string
	mihomoBin      string
	mihomoBinSet   bool
	listen         string
	secureCookie   bool
	trustedProxies []string
	asJSON         bool
	dryRun         bool
	yes            bool
	reveal         bool
}

func main() {
	os.Exit(executeRoot(os.Args[1:], os.Stdout, os.Stderr))
}

func newRootCmd() *cobra.Command {
	return newRootCmdWithIO(os.Stdout, os.Stderr)
}

func newRootCmdWithIO(stdout, stderr io.Writer) *cobra.Command {
	opts := &cliOpts{}

	root := &cobra.Command{
		Use:           "m-ui",
		Short:         "Lightweight self-hosted Mihomo server control panel",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return emitUsageErr(stdout, stderr, opts.asJSON,
					fmt.Sprintf("unknown command %q for \"m-ui\"", args[0]),
					"run 'm-ui' to list available commands and examples")
			}
			opts.mihomoBinSet = cmd.Flags().Changed("mihomo-bin")
			if !opts.asJSON && isInteractiveTTY() {
				reader := bufio.NewReader(os.Stdin)
				useColor := shouldUseColor(stdout)
				langState := newMenuLangState(defaultMenuLangPath())
				return runInteractiveMenuWithLang(cmd.Context(), reader, stdout, useColor, shouldUseAltScreen(stdout), langState, defaultMenuActionWithLang(cmd.Context(), opts, reader, stdout, stderr, useColor, langState))
			}
			return printCapabilityOverview(stdout, opts.asJSON)
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().StringVar(&opts.dataDir, "data-dir", config.DefaultDataDir, "data directory for SQLite and Mihomo state")
	root.PersistentFlags().StringVar(&opts.socketDir, "socket-dir", config.DefaultSocketDir, "directory for Mihomo Unix control socket")
	root.PersistentFlags().StringVar(&opts.mihomoBin, "mihomo-bin", config.DefaultMihomoBin, "path to mihomo binary")
	root.PersistentFlags().StringVar(&opts.listen, "listen", "127.0.0.1:26660", "HTTP listen address for panel API")
	root.PersistentFlags().BoolVar(&opts.secureCookie, "secure-cookie", false, "always set Secure attribute on session cookies")
	root.PersistentFlags().StringSliceVar(&opts.trustedProxies, "trusted-proxy", nil, "trusted reverse-proxy CIDRs/IPs for X-Forwarded-For/X-Forwarded-Proto")
	root.PersistentFlags().BoolVar(&opts.asJSON, "json", false, "output structured JSON")
	root.PersistentFlags().BoolVar(&opts.dryRun, "dry-run", false, "preview mutation payload without writing state")
	root.PersistentFlags().BoolVar(&opts.yes, "yes", false, "confirm destructive or large batch operations")
	root.PersistentFlags().BoolVar(&opts.reveal, "reveal", false, "include plaintext secrets (UUIDs, passwords, tokens) in output")

	root.AddCommand(
		newContextCmd(opts, stdout, stderr),
		newSchemaCmd(opts, stdout, stderr),
		newUserCmd(opts, stdout, stderr),
		newInboundCmd(opts, stdout, stderr),
		newOutboundCmd(opts, stdout, stderr),
		newRuleCmd(opts, stdout, stderr),
		newSubCmd(opts, stdout, stderr),
		newLogsCmd(opts, stdout, stderr),
		newExportCmd(opts, stdout, stderr),
		newApplyCmd(opts, stdout, stderr),
		newUndoCmd(opts, stdout, stderr),
		newTokenCmd(opts, stdout, stderr),
		newAuditCmd(opts, stdout, stderr),
		newDiagnoseCmd(opts, stdout, stderr),
		newMCPCmd(opts, stdout, stderr),
		newServeCmd(opts),
		newStatusCmd(opts, stdout, stderr),
		newDoctorCmd(opts, stdout, stderr),
		newBackupCmd(opts, stdout, stderr),
		newRestoreCmd(opts, stdout, stderr),
		newSystemctlCmd("start", opts, stdout, stderr),
		newSystemctlCmd("stop", opts, stdout, stderr),
		newSystemctlCmd("restart", opts, stdout, stderr),
		newResetAdminCmd(opts, stdout, stderr),
		newCoreCmd(opts, stdout, stderr),
		newUpdateCmd(opts, stdout, stderr),
		newUninstallCmd(opts, stdout, stderr),
		newPathsCmd(opts, stdout, stderr),
		newMenuCmd(opts, stdout, stderr),
	)
	return root
}

func newServeCmd(opts *cliOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Initialize SQLite and run Mihomo subprocess with zero-preset safe config",
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := resolvedPaths(cmd, opts)
			if err := paths.EnsureDirs(); err != nil {
				return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to prepare directories", "check permissions for --data-dir and --socket-dir", err))
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			st, err := store.Open(ctx, paths.DBPath)
			if err != nil {
				return printErr(opts.asJSON, err)
			}
			defer st.Close()

			sup := mihomo.NewSupervisor(paths)
			app := service.NewApp(st, paths, sup.Pipeline(), sup.Client()).WithProcessInfo(sup.ProcessInfo).WithRestart(sup.Restart).WithVersion(Version)
			initPW, created, err := app.EnsureAdminInitialized(ctx)
			if err != nil {
				return printErr(opts.asJSON, err)
			}
			if created {
				pwFile := filepath.Join(paths.DataDir, service.InitialAdminPasswordFile)
				if err := os.WriteFile(pwFile, []byte(initPW+"\n"), 0o600); err != nil {
					return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to write initial admin password file", "check permissions for --data-dir", err))
				}
				fmt.Fprintf(os.Stderr, "m-ui: initial admin password written to %s (mode 0600, auto-deleted after first login change)\n", pwFile)
			}

			panelPaths, err := app.EnsurePanelPaths(ctx)
			if err != nil {
				return printErr(opts.asJSON, err)
			}
			staticFS, err := web.DistFS()
			if err != nil {
				return printErr(opts.asJSON, err)
			}
			srv := &http.Server{
				Addr:              opts.listen,
				Handler:           api.NewServer(app, staticFS).WithSecurityConfig(opts.secureCookie, opts.trustedProxies).WithPanelPaths(panelPaths.WebPath, panelPaths.SubPath, panelPaths.PublicURL),
				ReadHeaderTimeout: 10 * time.Second,
			}
			if info, err := os.Lstat(paths.AdminSocketPath); err == nil {
				if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
					return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "refusing to remove non-socket or symlink at "+paths.AdminSocketPath, "inspect and remove the unexpected file manually", nil))
				}
				if err := os.Remove(paths.AdminSocketPath); err != nil && !os.IsNotExist(err) {
					return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to remove stale local admin unix socket", "check permissions for --socket-dir", err))
				}
			} else if !os.IsNotExist(err) {
				return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to inspect local admin unix socket path", "check permissions for --socket-dir", err))
			}
			oldMask := syscall.Umask(0o177)
			adminLn, err := net.Listen("unix", paths.AdminSocketPath)
			syscall.Umask(oldMask)
			if err != nil {
				return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to create local admin unix socket", "check permissions for --socket-dir", err))
			}
			if err := os.Chmod(paths.AdminSocketPath, 0o600); err != nil {
				_ = adminLn.Close()
				_ = os.Remove(paths.AdminSocketPath)
				return printErr(opts.asJSON, errs.New(errs.CodePermissionDenied, "failed to chmod local admin unix socket to 0600", "check ownership of --socket-dir", err))
			}
			adminSrv := &http.Server{
				Handler:           api.NewLocalServer(app),
				ReadHeaderTimeout: 10 * time.Second,
			}
			go func() {
				<-ctx.Done()
				shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(shCtx)
				_ = adminSrv.Shutdown(shCtx)
				_ = adminLn.Close()
				_ = os.Remove(paths.AdminSocketPath)
			}()
			go func() {
				panelURL, panelURLNote := panelURLFromListen(opts.listen, panelPaths.WebPath)
				fmt.Fprintf(os.Stderr, "m-ui: panel listening on %s\n", panelURL)
				if panelURLNote != "" {
					fmt.Fprintf(os.Stderr, "m-ui: %s\n", panelURLNote)
				}
				if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					fmt.Fprintf(os.Stderr, "m-ui: HTTP server error: %v\n", err)
				}
			}()
			go func() {
				if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
					fmt.Fprintf(os.Stderr, "m-ui: local admin socket error: %v\n", err)
				}
			}()

			if _, err := app.EnforceStartupLimits(ctx); err != nil {
				return printErr(opts.asJSON, err)
			}
			initial, err := app.BuildInitialConfigSpec(ctx)
			if err != nil {
				return printErr(opts.asJSON, err)
			}

			collector := app.Collector()
			streamDone := make(chan struct{})
			go func() {
				defer close(streamDone)
				sup.Client().StreamConnectionsWithLifecycle(ctx, 1000, collector.MarkStreamConnected, collector.ProcessSnapshot)
			}()
			flushDone := make(chan struct{})
			go func() {
				defer close(flushDone)
				runTrafficFlusher(ctx, streamDone, 5*time.Second, func(fCtx context.Context) error {
					return errors.Join(app.FlushTokenUsage(fCtx), app.FlushTraffic(fCtx))
				}, func(err error) {
					fmt.Fprintf(os.Stderr, "m-ui: traffic flush error: %v\n", err)
				}, func() {
					if _, err := app.MaybeEnforceLimits(ctx); err != nil && ctx.Err() == nil {
						fmt.Fprintf(os.Stderr, "m-ui: quota/expiry enforce error: %v\n", err)
					}
				})
			}()

			doctorDone := make(chan struct{})
			go func() {
				defer close(doctorDone)
				app.StartBackgroundDoctor(ctx)
			}()

			updateDone := make(chan struct{})
			go func() {
				defer close(updateDone)
				service.RunAutoUpdateCheck(ctx, app)
			}()

			runErr := sup.Run(ctx, initial)
			<-streamDone
			<-flushDone
			<-doctorDone
			<-updateDone
			if runErr != nil {
				return printErr(opts.asJSON, runErr)
			}
			return nil
		},
	}
}

func runTrafficFlusher(
	ctx context.Context,
	streamDone <-chan struct{},
	interval time.Duration,
	flushFn func(context.Context) error,
	onFlushErr func(error),
	onTick func(),
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			<-streamDone
			fCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := flushFn(fCtx); err != nil && onFlushErr != nil {
				onFlushErr(err)
			}
			cancel()
			return
		case <-ticker.C:
			if err := flushFn(ctx); err != nil && ctx.Err() == nil && onFlushErr != nil {
				onFlushErr(err)
			}
			if onTick != nil {
				onTick()
			}
		}
	}
}

func newStatusCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Check Mihomo runtime health over the local Unix control socket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Second)
			defer cancel()

			client := mihomo.NewClient(paths.SocketPath)
			ver, err := client.Version(ctx)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}

			payload := map[string]any{
				"status":      "Running",
				"socket":      paths.SocketPath,
				"meta":        ver.Meta,
				"version":     ver.Version,
				"config_path": paths.ConfigPath,
			}
			if opts.asJSON {
				return writeJSONOK(stdout, payload)
			}
			fmt.Fprintf(stdout, "Status: Running\nVersion: %s (meta=%t)\nSocket: %s\n", ver.Version, ver.Meta, paths.SocketPath)
			return nil
		},
	}
}

func newDoctorCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Run read-only health and security boundary checks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := resolvedPaths(cmd, opts)
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()

			validator := mihomo.NewExecValidator(paths.MihomoBin)
			client := mihomo.NewClient(paths.SocketPath)
			report := service.RunDoctor(ctx, paths, validator, client, time.Now())

			if opts.asJSON {
				if report.OK {
					_ = writeJSONOK(stdout, report)
					return nil
				}
				writeJSONErr(stdout,
					"doctor_failed",
					fmt.Sprintf("doctor found %d failed check(s)", report.Failed),
					"inspect data.checks[].hint for remediation steps",
					report,
				)
				return &exitError{code: exitBusinessErr, printed: true}
			}
			for _, c := range report.Checks {
				tag := "OK  "
				switch c.Status {
				case service.DoctorWarn:
					tag = "WARN"
				case service.DoctorFail:
					tag = "FAIL"
				}
				fmt.Fprintf(stdout, "[%s] %s: %s\n", tag, c.Name, c.Message)
				if c.Hint != "" && c.Status != service.DoctorOK {
					fmt.Fprintf(stdout, "       hint: %s\n", c.Hint)
				}
			}
			fmt.Fprintf(stdout, "\nSummary: %d passed, %d warning(s), %d failed\n", report.Passed, report.Warnings, report.Failed)
			if !report.OK {
				_ = stderr
				return &exitError{code: exitBusinessErr, err: fmt.Errorf("doctor found %d failed check(s)", report.Failed), printed: true}
			}
			return nil
		},
	}
}

func newBackupCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var outPath string
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Create an atomic consistent SQLite backup using VACUUM INTO",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()

			if err := service.BackupDatabaseToPath(ctx, paths.DBPath, outPath); err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			absOut, _ := filepath.Abs(outPath)
			var size int64
			if info, err := os.Stat(absOut); err == nil {
				size = info.Size()
			}
			if opts.asJSON {
				return writeJSONOK(stdout, map[string]any{
					"path": absOut,
					"size": size,
				})
			}
			fmt.Fprintf(stdout, "Backup written to %s (%d bytes)\n", absOut, size)
			return nil
		},
	}
	cmd.Flags().StringVar(&outPath, "out", "", "output file path for the consistent SQLite backup")
	return cmd
}

func newRestoreCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var filePath string
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Offline validate and atomically restore SQLite database from a backup",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()

			bakPath, versions, err := service.RestoreDatabaseFromPath(ctx, paths.DBPath, filePath)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, map[string]any{
					"restored_to":       paths.DBPath,
					"pre_restore_bak":   bakPath,
					"schema_migrations": versions,
				})
			}
			fmt.Fprintf(stdout, "Database restored to %s (%d migrations)\n", paths.DBPath, len(versions))
			if bakPath != "" {
				fmt.Fprintf(stdout, "Previous database saved to %s\n", bakPath)
			}
			fmt.Fprintln(stdout, "Restart m-ui to load the restored database.")
			return nil
		},
	}
	cmd.Flags().StringVar(&filePath, "file", "", "backup .db file to validate and restore")
	return cmd
}

func newSystemctlCmd(action string, opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   action,
		Short: fmt.Sprintf("%s m-ui.service via systemctl", action),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSystemctlAction(cmd.Context(), action, opts.asJSON, stdout, stderr, execSystemctl)
		},
	}
}

func execSystemctl(ctx context.Context, args ...string) (string, error) {
	c := exec.CommandContext(ctx, "systemctl", args...)
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runSystemctlAction(
	ctx context.Context,
	action string,
	asJSON bool,
	stdout, stderr io.Writer,
	runner func(ctx context.Context, args ...string) (string, error),
) error {
	if out, err := runner(ctx, action, systemdUnitName); err != nil {
		msg := fmt.Sprintf("systemctl %s %s failed: %v", action, systemdUnitName, err)
		if out != "" {
			msg = fmt.Sprintf("%s (%s)", msg, out)
		}
		return printErrTo(stdout, stderr, asJSON, errs.New(
			errs.CodeMihomoUnavailable,
			msg,
			"check 'systemctl status m-ui.service' or 'journalctl -u m-ui.service -n 50'",
			err,
		))
	}

	stateOut, stateErr := runner(ctx, "is-active", systemdUnitName)
	state := strings.TrimSpace(stateOut)
	if idx := strings.IndexByte(state, '\n'); idx >= 0 {
		state = strings.TrimSpace(state[:idx])
	}
	stateErrMsg := ""
	if state == "" && stateErr != nil {
		state = "unknown"
		stateErrMsg = stateErr.Error()
	} else if state == "" {
		state = "unknown"
		stateErrMsg = "empty output from systemctl is-active"
	}

	if asJSON {
		payload := map[string]any{
			"action":  action,
			"service": systemdUnitName,
			"state":   state,
		}
		if stateErrMsg != "" {
			payload["state_error"] = stateErrMsg
		}
		return writeJSONOK(stdout, payload)
	}
	if state == "unknown" {
		fmt.Fprintf(stdout, "%s %s completed (status: unknown; failed to query state: %s)\n", systemdUnitName, action, stateErrMsg)
		return nil
	}
	fmt.Fprintf(stdout, "%s %s completed (status: %s)\n", systemdUnitName, action, state)
	return nil
}

func resetAdminPassword(ctx context.Context, dbPath string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return "", errs.New(errs.CodePermissionDenied, "failed to create data directory", "check permissions for --data-dir", err)
	}

	lockPath := dbPath + ".reset.lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", errs.New(errs.CodePermissionDenied, "failed to acquire reset lock file", "check data directory permissions", err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return "", errs.New(errs.CodePermissionDenied, "failed to lock database for password reset", "retry when no other reset-admin is running", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return "", err
	}
	defer st.Close()

	pw, err := auth.GenerateInitialPassword()
	if err != nil {
		return "", errs.New(errs.CodeStoreError, "failed to generate admin password", "retry command", err)
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", err
	}
	if err := st.SetSetting(ctx, store.SettingAdminPasswordHash, hash); err != nil {
		return "", err
	}
	if err := st.SetSetting(ctx, store.SettingMustChangePassword, "true"); err != nil {
		return "", err
	}
	return pw, nil
}

func newResetAdminCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "reset-admin",
		Short: "Offline reset admin password and require change on next login",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
			pw, err := resetAdminPassword(cmd.Context(), paths.DBPath)
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, err)
			}
			if opts.asJSON {
				return writeJSONOK(stdout, map[string]any{
					"password":             pw,
					"must_change_password": true,
				})
			}
			fmt.Fprintf(stdout, "New temporary admin password: %s\nYou must change it on next login.\n", pw)
			return nil
		},
	}
}

func printErr(asJSON bool, err error) error {
	return printErrTo(os.Stdout, os.Stderr, asJSON, err)
}

func printErrTo(stdout, stderr io.Writer, asJSON bool, err error) error {
	if asJSON {
		var appErr *errs.AppError
		if errors.As(err, &appErr) {
			writeJSONErr(stdout, appErr.Code, appErr.Message, appErr.Hint, nil)
		} else {
			writeJSONErr(stdout, "internal_error", err.Error(), "", nil)
		}
		return &exitError{code: exitBusinessErr, err: err, printed: true}
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	return &exitError{code: exitBusinessErr, err: err, printed: true}
}
