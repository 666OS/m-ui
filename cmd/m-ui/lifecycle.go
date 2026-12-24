package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

const (
	systemdUnitPath  = "/etc/systemd/system/m-ui.service"
	systemdDropInDir = "/etc/systemd/system/m-ui.service.d"
	installedMUIBin  = "/usr/local/bin/m-ui"
	installedMUIBak  = "/usr/local/bin/m-ui.bak"
	defaultRunDir    = "/run/m-ui"
	appUserGroup     = "m-ui"
	defaultMUIRepo   = updater.DefaultMUIRepo
	defaultCoreRepo  = updater.DefaultMihomoRepo
	defaultCoreVer   = updater.DefaultMihomoVersion
	systemdUnitName  = "m-ui.service"
	execCheckTimeout = 10 * time.Second
	restartTimeout   = 30 * time.Second
	healthTimeout    = 15 * time.Second
	healthInterval   = 500 * time.Millisecond
)

func waitServiceHealthy(ctx context.Context, probe func(context.Context) error, timeout, interval time.Duration) error {
	if interval <= 0 {
		interval = healthInterval
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		lastErr = probe(ctx)
		if lastErr == nil {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("health check cancelled: %w (last error: %v)", ctx.Err(), lastErr)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("health check timed out after %s: %w", timeout, lastErr)
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("health check cancelled: %w (last error: %v)", ctx.Err(), lastErr)
		case <-t.C:
		}
	}
}

func probeHTTPHealth(ctx context.Context, url string) error {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return fmt.Errorf("unexpected health HTTP status %d", resp.StatusCode)
}

func probeUnixSocketHealth(ctx context.Context, socketPath string) error {
	if strings.TrimSpace(socketPath) == "" {
		return errors.New("admin unix socket path is empty")
	}
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tr := &http.Transport{
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dCtx, "unix", socketPath)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "http://unix/api/auth/me", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized {
		return nil
	}
	return fmt.Errorf("unexpected health HTTP status %d", resp.StatusCode)
}

func preUpdateBackupPath(paths config.Paths) string {
	return filepath.Join(paths.BackupsDir, "m-ui.db.pre-update")
}

func createPreUpdateBackup(ctx context.Context, paths config.Paths) (string, error) {
	dbInfo, err := os.Stat(paths.DBPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("stat database %s: %w", paths.DBPath, err)
	}
	if !dbInfo.Mode().IsRegular() {
		return "", fmt.Errorf("database path %s is not a regular file", paths.DBPath)
	}

	if err := os.MkdirAll(paths.BackupsDir, 0o700); err != nil {
		return "", fmt.Errorf("create backups directory %s: %w", paths.BackupsDir, err)
	}
	bCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	st, err := store.OpenReadOnly(bCtx, paths.DBPath)
	if err != nil {
		return "", err
	}
	defer st.Close()

	dstPath := preUpdateBackupPath(paths)
	tmpPath := fmt.Sprintf("%s.tmp-%d", dstPath, os.Getpid())
	_ = os.Remove(tmpPath)
	defer func() { _ = os.Remove(tmpPath) }()

	if err := st.VacuumInto(bCtx, tmpPath); err != nil {
		return "", err
	}
	if os.Geteuid() == 0 {
		if stat, ok := dbInfo.Sys().(*syscall.Stat_t); ok && stat != nil {
			_ = os.Chown(tmpPath, int(stat.Uid), int(stat.Gid))
		}
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", fmt.Errorf("finalize pre-update backup %s: %w", dstPath, err)
	}
	return dstPath, nil
}

func serviceHealthURL(listen string) string {
	addr := strings.TrimSpace(listen)
	if addr == "" {
		addr = "127.0.0.1:26660"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	return "http://" + addr + "/api/auth/me"
}

func restartSystemdService(ctx context.Context) error {
	rCtx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	out, err := exec.CommandContext(rCtx, "systemctl", "restart", systemdUnitName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart %s failed: %w (%s)", systemdUnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func newCoreCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "core",
		Short: "Inspect, install, or update the local Mihomo core binary (CLI-only)",
	}
	cmd.AddCommand(
		newCoreStatusCmd(opts, stdout, stderr),
		newCoreInstallCmd("install", opts, stdout, stderr),
		newCoreInstallCmd("update", opts, stdout, stderr),
		newCoreRestartCmd(opts, stdout, stderr),
	)
	return cmd
}

func resolveDefaultMihomoBin(cmd *cobra.Command, opts *cliOpts) string {
	explicitSet := opts.mihomoBinSet || (cmd != nil && cmd.Flags().Changed("mihomo-bin"))
	return resolveMihomoBin(opts.mihomoBin, explicitSet, opts.dataDir, systemdUnitFiles(), exec.LookPath, isRegularFile)
}

func resolvedPaths(cmd *cobra.Command, opts *cliOpts) config.Paths {
	paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
	paths.MihomoBin = resolveDefaultMihomoBin(cmd, opts)
	return paths
}

func systemdUnitFiles() []string {
	files := []string{systemdUnitPath}
	if matches, err := filepath.Glob(systemdUnitPath + ".d/*.conf"); err == nil && len(matches) > 0 {
		sort.Strings(matches)
		files = append(files, matches...)
	}
	return files
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveMihomoBin(
	explicit string,
	explicitSet bool,
	dataDir string,
	unitFiles []string,
	lookPath func(string) (string, error),
	fileExists func(string) bool,
) string {
	if explicitSet {
		return strings.TrimSpace(explicit)
	}
	if fromUnit := parseMihomoBinFromUnitFiles(unitFiles); fromUnit != "" {
		return fromUnit
	}
	if dataDir != "" {
		defPath := filepath.Join(dataDir, "bin", "mihomo")
		if fileExists != nil && fileExists(defPath) {
			return defPath
		}
	}
	if lookPath != nil {
		if resolved, err := lookPath(config.DefaultMihomoBin); err == nil && resolved != "" {
			return resolved
		}
	}
	return ""
}

func parseMihomoBinFromUnitFiles(unitFiles []string) string {
	var lastExec string
	for _, f := range unitFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, rawLine := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(rawLine)
			if !strings.HasPrefix(line, "ExecStart=") {
				continue
			}
			val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
			if val == "" {
				lastExec = ""
				continue
			}
			lastExec = val
		}
	}
	if lastExec == "" {
		return ""
	}
	args := splitSystemdArgs(lastExec)
	for i := 0; i < len(args); i++ {
		if args[i] == "--mihomo-bin" && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
		if strings.HasPrefix(args[i], "--mihomo-bin=") {
			return strings.TrimSpace(strings.TrimPrefix(args[i], "--mihomo-bin="))
		}
	}
	return ""
}

func splitSystemdArgs(line string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	escaped := false
	inToken := false
	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			inToken = true
			continue
		}
		if r == ' ' || r == '\t' {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteRune(r)
		inToken = true
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}

func newCoreRestartCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "restart",
		Short: "Restart the managed Mihomo subprocess via local admin socket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), restartTimeout)
			defer cancel()
			return runCoreRestart(ctx, opts, clientFromOpts(opts), stdout, stderr)
		},
	}
}

func runCoreRestart(ctx context.Context, opts *cliOpts, client *localClient, stdout, stderr io.Writer) error {
	raw, err := client.doJSON(ctx, http.MethodPost, "/api/system/restart", nil)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, err)
	}
	if opts.asJSON {
		var payload any
		if len(raw) > 0 && json.Unmarshal(raw, &payload) == nil {
			return writeJSONOK(stdout, payload)
		}
		return writeJSONOK(stdout, map[string]any{"restarted": true})
	}
	var st struct {
		MihomoRunning bool   `json:"mihomo_running"`
		MihomoVersion string `json:"mihomo_version"`
	}
	if len(raw) > 0 && json.Unmarshal(raw, &st) == nil {
		ver := strings.TrimSpace(st.MihomoVersion)
		if ver != "" && !strings.HasPrefix(ver, "v") && !strings.HasPrefix(ver, "V") {
			ver = "v" + ver
		}
		if st.MihomoRunning && ver != "" {
			fmt.Fprintf(stdout, "Mihomo core restarted (running, %s).\n", ver)
			return nil
		}
		if st.MihomoRunning {
			fmt.Fprintln(stdout, "Mihomo core restarted (running).")
			return nil
		}
	}
	fmt.Fprintln(stdout, "Mihomo core restarted.")
	return nil
}

func newCoreStatusCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show local Mihomo binary path, presence, and version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target := resolveDefaultMihomoBin(cmd, opts)
			if target != "" {
				if _, err := os.Stat(target); err != nil {
					if resolved, lerr := exec.LookPath(target); lerr == nil {
						target = resolved
					}
				}
			}

			var info os.FileInfo
			var statErr error
			if target != "" {
				info, statErr = os.Stat(target)
			} else {
				statErr = os.ErrNotExist
			}
			exists := target != "" && statErr == nil && !info.IsDir()
			executable := exists && info.Mode()&0o111 != 0
			version := ""
			if executable {
				ctx, cancel := context.WithTimeout(cmd.Context(), execCheckTimeout)
				out, err := exec.CommandContext(ctx, target, "-v").CombinedOutput()
				cancel()
				if err == nil {
					version = firstLine(string(out))
				}
			}

			payload := map[string]any{
				"path":       target,
				"exists":     exists,
				"executable": executable,
				"version":    version,
			}
			if opts.asJSON {
				return writeJSONOK(stdout, payload)
			}
			_ = stderr
			fmt.Fprintf(stdout, "Mihomo path: %s\nExists: %t\nExecutable: %t\n", target, exists, executable)
			if version != "" {
				fmt.Fprintf(stdout, "Version: %s\n", version)
			}
			return nil
		},
	}
}

func newCoreInstallCmd(action string, opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var (
		version  string
		fromFile string
		shaHex   string
		force    bool
	)
	short := "Install Mihomo core binary with SHA256 verification and atomic replace"
	if action == "update" {
		short = "Update Mihomo core binary with SHA256 verification and atomic replace"
	}
	cmd := &cobra.Command{
		Use:   action,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolvedOpts := *opts
			resolvedOpts.mihomoBin = resolveDefaultMihomoBin(cmd, opts)
			resolvedOpts.mihomoBinSet = true
			return runCoreInstall(cmd.Context(), &resolvedOpts, stdout, stderr, action, version, fromFile, shaHex, force, updater.NewClient(), runtime.GOARCH)
		},
	}
	defVer := defaultCoreVer
	if action == "update" {
		defVer = "latest"
	}
	cmd.Flags().StringVar(&version, "version", defVer, "Mihomo release tag (e.g. v1.19.35) or 'latest'")
	cmd.Flags().StringVar(&fromFile, "from-file", "", "install from a local Mihomo binary instead of downloading")
	cmd.Flags().StringVar(&shaHex, "sha256", "", "expected SHA256 digest (required for remote downloads if not in release metadata; optional for --from-file)")
	if action == "update" {
		cmd.Flags().BoolVar(&force, "force", false, "reinstall even when the local version already matches the target release")
	}
	return cmd
}

func runCoreInstall(
	ctx context.Context,
	opts *cliOpts,
	stdout, stderr io.Writer,
	action, requestedVersion, fromFile, expectedSHA string,
	force bool,
	client *updater.Client,
	goarch string,
) error {
	paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
	targetPath := strings.TrimSpace(opts.mihomoBin)
	if !opts.mihomoBinSet {
		targetPath = resolveMihomoBin(opts.mihomoBin, false, opts.dataDir, systemdUnitFiles(), exec.LookPath, isRegularFile)
		paths.MihomoBin = targetPath
	}
	if targetPath == "" {
		return emitUsageErr(stdout, stderr, opts.asJSON, "mihomo binary path could not be resolved", "pass --mihomo-bin /var/lib/m-ui/bin/mihomo")
	}
	if !strings.ContainsRune(targetPath, filepath.Separator) {
		return emitUsageErr(stdout, stderr, opts.asJSON, fmt.Sprintf("mihomo binary path %q must include a directory (absolute path recommended)", targetPath), "pass --mihomo-bin /var/lib/m-ui/bin/mihomo")
	}

	preCheck := func(candidate string) error {
		cCtx, cancel := context.WithTimeout(ctx, execCheckTimeout)
		defer cancel()
		out, err := exec.CommandContext(cCtx, candidate, "-v").CombinedOutput()
		if err != nil {
			return fmt.Errorf("mihomo -v failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	postCheck := func(installed string) error {
		if err := preCheck(installed); err != nil {
			return err
		}
		if info, err := os.Stat(paths.ConfigPath); err == nil && info.Mode().IsRegular() {
			cCtx, cancel := context.WithTimeout(ctx, execCheckTimeout)
			defer cancel()
			validator := mihomo.NewExecValidator(installed)
			if err := validator.TestConfig(cCtx, paths.ConfigPath, paths.MihomoDir, paths.SafePaths()); err != nil {
				return fmt.Errorf("mihomo -t failed against %s: %w", paths.ConfigPath, err)
			}
		}
		return nil
	}

	if fromFile != "" {
		if _, err := os.Stat(fromFile); err != nil {
			return emitUsageErr(stdout, stderr, opts.asJSON, fmt.Sprintf("--from-file %q is not readable: %v", fromFile, err), "check the file path and permissions")
		}
		res, err := updater.AtomicInstall(updater.AtomicInstallOptions{
			SourcePath:     fromFile,
			TargetPath:     targetPath,
			ExpectedSHA256: expectedSHA,
			PreCheck:       preCheck,
			PostCheck:      postCheck,
			DryRun:         opts.dryRun,
		})
		if err != nil {
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "verify the binary and --sha256 digest", err))
		}
		payload := map[string]any{
			"action":      "core " + action,
			"source":      fromFile,
			"target_path": res.TargetPath,
			"backup_path": res.BackupPath,
			"sha256":      res.SHA256,
			"dry_run":     res.DryRun,
		}
		if !opts.dryRun {
			if action == "update" {
				if err := maybeAutoRestartCore(ctx, opts, paths, payload, stdout, stderr, nil); err != nil {
					return err
				}
			} else if _, err := os.Stat(paths.SocketPath); err == nil {
				payload["restart_hint"] = "Mihomo control socket is active; restart m-ui.service to run the new core binary."
			}
		}
		if opts.asJSON {
			return writeJSONOK(stdout, payload)
		}
		if res.DryRun {
			fmt.Fprintf(stdout, "[dry-run] Would install Mihomo from %s to %s (sha256=%s)\n", fromFile, res.TargetPath, shortSHA256(res.SHA256))
		} else {
			fmt.Fprintf(stdout, "Installed Mihomo to %s (sha256=%s)\n", res.TargetPath, shortSHA256(res.SHA256))
			if hint, ok := payload["restart_hint"].(string); ok && hint != "" {
				fmt.Fprintln(stdout, hint)
			}
		}
		return nil
	}

	arch, err := updater.NormalizeArch(goarch)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "pass --from-file on unsupported architectures", err))
	}
	normVer, err := updater.NormalizeVersion(requestedVersion)
	if err != nil {
		return emitUsageErr(stdout, stderr, opts.asJSON, err.Error(), "pass a tag like v1.19.35 or 'latest'")
	}

	if opts.dryRun {
		tag := normVer
		asset := ""
		if tag != "latest" {
			asset, _ = updater.MihomoAssetName(arch, tag)
		}
		payload := map[string]any{
			"action":      "core " + action,
			"repo":        defaultCoreRepo,
			"version":     tag,
			"arch":        arch,
			"asset":       asset,
			"target_path": targetPath,
			"dry_run":     true,
		}
		if opts.asJSON {
			return writeJSONOK(stdout, payload)
		}
		fmt.Fprintf(stdout, "[dry-run] Would download Mihomo %s (%s) from %s to %s\n", tag, arch, defaultCoreRepo, targetPath)
		return nil
	}

	progress := func(format string, args ...any) {
		if !opts.asJSON {
			fmt.Fprintf(stdout, format+"\n", args...)
		}
	}

	tmpDir, err := os.MkdirTemp("", "m-ui-core-*")
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, "failed to create temp directory", "check TMPDIR permissions", err))
	}
	defer os.RemoveAll(tmpDir)

	progress("Checking Mihomo release...")
	rel, relErr := client.FetchRelease(ctx, defaultCoreRepo, normVer)
	tag := normVer
	if relErr == nil && rel != nil {
		tag = rel.TagName
	} else if normVer == "latest" {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("failed to resolve latest Mihomo release: %v", relErr), "specify --version v1.19.35 or use --from-file", relErr))
	}

	if action == "update" {
		currentVer := readLocalMihomoVersion(ctx, targetPath)
		if currentVer != "" {
			progress("Current: %s · Target: %s", currentVer, tag)
		} else {
			progress("Target: %s", tag)
		}
		if !force && currentVer != "" && versionsEqual(currentVer, tag) {
			if opts.asJSON {
				return writeJSONOK(stdout, map[string]any{
					"action":          "core update",
					"repo":            defaultCoreRepo,
					"version":         tag,
					"current_version": currentVer,
					"target_path":     targetPath,
					"up_to_date":      true,
					"changed":         false,
					"restarted":       false,
				})
			}
			fmt.Fprintf(stdout, "Mihomo is already up to date (%s).\n", tag)
			return nil
		}
	}

	assetName, err := updater.MihomoAssetName(arch, tag)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "check --version", err))
	}

	wantSHA := expectedSHA
	if wantSHA == "" && rel != nil {
		if d, derr := client.ResolveExpectedSHA256(ctx, rel, assetName); derr == nil {
			wantSHA = d
		}
	}
	if wantSHA == "" {
		if d, ok := updater.PinnedMihomoSHA256(arch, tag); ok {
			wantSHA = d
		}
	}
	if wantSHA == "" {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, fmt.Sprintf("no SHA256 digest available for %s; refusing to install unverified binary", assetName), "pass --sha256 <hex> or use --from-file", nil))
	}

	dlURL, err := client.DownloadURL(defaultCoreRepo, tag, assetName)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "verify release repository and version", err))
	}
	archivePath := filepath.Join(tmpDir, assetName)
	progress("Downloading Mihomo %s...", tag)
	if _, _, err := client.DownloadHTTPS(ctx, dlURL, archivePath); err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("failed to download %s: %v", assetName, err), "check network connectivity or use --from-file", err))
	}
	progress("Verifying SHA-256 and installing...")
	if err := updater.VerifySHA256(archivePath, wantSHA); err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "verify download integrity and retry", err))
	}

	extracted := filepath.Join(tmpDir, "mihomo")
	if err := updater.DecompressGzip(archivePath, extracted, updater.DefaultMaxDownloadBytes); err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, fmt.Sprintf("failed to decompress %s: %v", assetName, err), "retry download", err))
	}

	res, err := updater.AtomicInstall(updater.AtomicInstallOptions{
		SourcePath: extracted,
		TargetPath: targetPath,
		PreCheck:   preCheck,
		PostCheck:  postCheck,
	})
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "inspect config compatibility or retry", err))
	}

	payload := map[string]any{
		"action":      "core " + action,
		"repo":        defaultCoreRepo,
		"version":     tag,
		"asset":       assetName,
		"target_path": res.TargetPath,
		"backup_path": res.BackupPath,
		"sha256":      res.SHA256,
		"dry_run":     false,
	}
	if action == "update" {
		if isAdminSocketReachable(paths.AdminSocketPath) {
			progress("Restarting Mihomo core...")
		}
		if err := maybeAutoRestartCore(ctx, opts, paths, payload, stdout, stderr, nil); err != nil {
			return err
		}
	} else if _, err := os.Stat(paths.SocketPath); err == nil {
		payload["restart_hint"] = "Mihomo control socket is active; restart m-ui.service to run the new core binary."
	}
	if opts.asJSON {
		return writeJSONOK(stdout, payload)
	}
	fmt.Fprintf(stdout, "Installed Mihomo %s to %s (sha256=%s)\n", tag, res.TargetPath, shortSHA256(res.SHA256))
	if hint, ok := payload["restart_hint"].(string); ok && hint != "" {
		fmt.Fprintln(stdout, hint)
	}
	return nil
}

func shortSHA256(sum string) string {
	s := strings.TrimSpace(sum)
	if len(s) > 12 {
		return s[:12] + "..."
	}
	return s
}

func parseMihomoVersionToken(output string) string {
	for _, tok := range strings.Fields(firstLine(output)) {
		clean := strings.Trim(tok, ",;:()")
		if strings.HasPrefix(clean, "v") || strings.HasPrefix(clean, "V") {
			rest := clean[1:]
			if len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' && strings.Contains(rest, ".") {
				return "v" + rest
			}
		}
	}
	return ""
}

func readLocalMihomoVersion(ctx context.Context, binPath string) string {
	if strings.TrimSpace(binPath) == "" {
		return ""
	}
	cCtx, cancel := context.WithTimeout(ctx, execCheckTimeout)
	defer cancel()
	out, err := exec.CommandContext(cCtx, binPath, "-v").CombinedOutput()
	if err != nil {
		return ""
	}
	return parseMihomoVersionToken(string(out))
}

func versionsEqual(a, b string) bool {
	na := strings.TrimLeft(strings.ToLower(strings.TrimSpace(a)), "v")
	nb := strings.TrimLeft(strings.ToLower(strings.TrimSpace(b)), "v")
	return na != "" && na == nb
}

func formatRestartStatusLine(raw json.RawMessage) string {
	var st struct {
		MihomoRunning bool   `json:"mihomo_running"`
		MihomoVersion string `json:"mihomo_version"`
	}
	if len(raw) > 0 && json.Unmarshal(raw, &st) == nil {
		ver := strings.TrimSpace(st.MihomoVersion)
		if ver != "" && !strings.HasPrefix(ver, "v") && !strings.HasPrefix(ver, "V") {
			ver = "v" + ver
		}
		if st.MihomoRunning && ver != "" {
			return fmt.Sprintf("Mihomo core restarted (running, %s).", ver)
		}
		if st.MihomoRunning {
			return "Mihomo core restarted (running)."
		}
	}
	return "Mihomo core restarted."
}

func isAdminSocketReachable(sockPath string) bool {
	if strings.TrimSpace(sockPath) == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func maybeAutoRestartCore(
	ctx context.Context,
	opts *cliOpts,
	paths config.Paths,
	payload map[string]any,
	stdout, stderr io.Writer,
	restartFn func(context.Context) (json.RawMessage, error),
) error {
	if !isAdminSocketReachable(paths.AdminSocketPath) {
		payload["restarted"] = false
		payload["restart_hint"] = "m-ui service is not running; new Mihomo binary will take effect on next start."
		return nil
	}
	rCtx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	if restartFn == nil {
		client := newLocalClient(paths.AdminSocketPath, opts.listen)
		restartFn = func(c context.Context) (json.RawMessage, error) {
			return client.doJSON(c, http.MethodPost, "/api/system/restart", nil)
		}
	}
	raw, err := restartFn(rCtx)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(
			errs.CodeMihomoUnavailable,
			fmt.Sprintf("Mihomo binary updated, but automatic restart failed: %v", err),
			"run 'm-ui core restart' or check 'journalctl -u m-ui.service -n 50'",
			err,
		))
	}
	payload["restarted"] = true
	payload["restart_hint"] = formatRestartStatusLine(raw)
	return nil
}

func newUpdateCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var (
		version  string
		fromFile string
		shaHex   string
		repo     string
	)
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update the m-ui binary with SHA256 verification and atomic replace (CLI-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			targetPath, err := os.Executable()
			if err != nil {
				return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, "failed to locate current m-ui executable", "pass --from-file or reinstall via deploy/install.sh", err))
			}
			if resolved, err := filepath.EvalSymlinks(targetPath); err == nil {
				targetPath = resolved
			}
			listenExplicit := cmd.Flags().Changed("listen") && strings.TrimSpace(opts.listen) != ""
			return runSelfUpdate(cmd.Context(), opts, stdout, stderr, targetPath, repo, version, fromFile, shaHex, updater.NewClient(), runtime.GOARCH, listenExplicit)
		},
	}
	cmd.Flags().StringVar(&version, "version", "latest", "m-ui release tag or 'latest'")
	cmd.Flags().StringVar(&fromFile, "from-file", "", "update from a local m-ui binary instead of downloading")
	cmd.Flags().StringVar(&shaHex, "sha256", "", "expected SHA256 digest (optional for --from-file)")
	cmd.Flags().StringVar(&repo, "repo", defaultMUIRepo, "GitHub repository (owner/repo) for m-ui releases")
	return cmd
}

func runSelfUpdate(
	ctx context.Context,
	opts *cliOpts,
	stdout, stderr io.Writer,
	targetPath, repo, requestedVersion, fromFile, expectedSHA string,
	client *updater.Client,
	goarch string,
	listenExplicit bool,
) error {
	paths := config.DefaultPaths(opts.dataDir, opts.socketDir, opts.mihomoBin)
	preCheck := func(candidate string) error {
		cCtx, cancel := context.WithTimeout(ctx, execCheckTimeout)
		defer cancel()
		out, err := exec.CommandContext(cCtx, candidate, "--json").Output()
		if err != nil {
			return fmt.Errorf("candidate self-check ('--json') failed: %w", err)
		}
		var env struct {
			OK bool `json:"ok"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out), &env); err != nil || !env.OK {
			return errors.New("candidate did not return valid {\"ok\": true} JSON envelope")
		}
		return nil
	}

	restartedService := false
	healthOK := false
	healthTarget := paths.AdminSocketPath
	postCheck := func(installed string) error {
		if err := preCheck(installed); err != nil {
			return err
		}
		if runtime.GOOS == "linux" {
			if _, err := exec.LookPath("systemctl"); err == nil {
				if exec.Command("systemctl", "is-active", "--quiet", systemdUnitName).Run() == nil {
					restartedService = true
					if err := restartSystemdService(ctx); err != nil {
						return err
					}
					if err := waitServiceHealthy(ctx, func(pCtx context.Context) error {
						err := probeUnixSocketHealth(pCtx, paths.AdminSocketPath)
						if err == nil {
							healthTarget = paths.AdminSocketPath
							return nil
						}
						if listenExplicit {
							healthURL := serviceHealthURL(opts.listen)
							if hErr := probeHTTPHealth(pCtx, healthURL); hErr == nil {
								healthTarget = healthURL
								return nil
							}
						}
						return err
					}, healthTimeout, healthInterval); err != nil {
						return err
					}
					healthOK = true
				}
			}
		}
		return nil
	}

	restartPreviousIfRolledBack := func(res *updater.InstallResult) {
		if res != nil && res.RolledBack && restartedService {
			if err := restartSystemdService(ctx); err != nil {
				fmt.Fprintf(stderr, "warning: failed to restart rolled-back %s: %v\n", systemdUnitName, err)
			}
		}
	}

	if fromFile != "" {
		if _, err := os.Stat(fromFile); err != nil {
			return emitUsageErr(stdout, stderr, opts.asJSON, fmt.Sprintf("--from-file %q is not readable: %v", fromFile, err), "check the file path and permissions")
		}
		var backupDB string
		if !opts.dryRun {
			var bErr error
			backupDB, bErr = createPreUpdateBackup(ctx, paths)
			if bErr != nil {
				return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, fmt.Sprintf("pre-update database backup failed: %v", bErr), "check database permissions and disk space before retrying update", bErr))
			}
		}
		res, err := updater.AtomicInstall(updater.AtomicInstallOptions{
			SourcePath:     fromFile,
			TargetPath:     targetPath,
			ExpectedSHA256: expectedSHA,
			PreCheck:       preCheck,
			PostCheck:      postCheck,
			DryRun:         opts.dryRun,
		})
		if err != nil {
			restartPreviousIfRolledBack(res)
			hint := "verify the binary and --sha256 digest"
			if backupDB != "" {
				hint = fmt.Sprintf("verify the binary and --sha256 digest; pre-update DB backup saved at %s", backupDB)
			}
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), hint, err))
		}
		payload := map[string]any{
			"action":      "update",
			"source":      fromFile,
			"target_path": res.TargetPath,
			"backup_path": res.BackupPath,
			"sha256":      res.SHA256,
			"dry_run":     res.DryRun,
			"healthy":     healthOK,
		}
		if backupDB != "" {
			payload["pre_update_backup"] = backupDB
		}
		if opts.asJSON {
			return writeJSONOK(stdout, payload)
		}
		if res.DryRun {
			fmt.Fprintf(stdout, "[dry-run] Would update m-ui from %s to %s (sha256=%s)\n", fromFile, res.TargetPath, res.SHA256)
		} else {
			fmt.Fprintf(stdout, "Updated m-ui at %s (sha256=%s)\n", res.TargetPath, res.SHA256)
			if backupDB != "" {
				fmt.Fprintf(stdout, "Pre-update DB backup: %s\n", backupDB)
			}
			if healthOK {
				fmt.Fprintf(stdout, "Health check passed (%s).\n", healthTarget)
			}
		}
		return nil
	}

	normRepo, err := updater.NormalizeRepo(repo)
	if err != nil {
		return emitUsageErr(stdout, stderr, opts.asJSON, err.Error(), "pass --repo owner/repo")
	}
	normVer, err := updater.NormalizeVersion(requestedVersion)
	if err != nil {
		return emitUsageErr(stdout, stderr, opts.asJSON, err.Error(), "pass a tag like v0.2.0 or 'latest'")
	}
	arch, err := updater.NormalizeArch(goarch)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "use --from-file on unsupported architectures", err))
	}

	if opts.dryRun {
		payload := map[string]any{
			"action":      "update",
			"repo":        normRepo,
			"version":     normVer,
			"arch":        arch,
			"target_path": targetPath,
			"dry_run":     true,
		}
		if opts.asJSON {
			return writeJSONOK(stdout, payload)
		}
		fmt.Fprintf(stdout, "[dry-run] Would update m-ui from %s (%s, %s) to %s\n", normRepo, normVer, arch, targetPath)
		return nil
	}

	rel, err := client.FetchRelease(ctx, normRepo, normVer)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("failed to fetch release metadata: %v", err), "verify --repo/--version or use --from-file", err))
	}
	assetName := pickMUIAssetName(rel, arch)
	if assetName == "" {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeNotFound, fmt.Sprintf("no Linux %s asset found in %s@%s", arch, normRepo, rel.TagName), "use --from-file with a prebuilt binary", nil))
	}

	wantSHA := expectedSHA
	if wantSHA == "" {
		wantSHA, err = client.ResolveExpectedSHA256(ctx, rel, assetName)
		if err != nil {
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "pass --sha256 <hex> or use --from-file", err))
		}
	}

	tmpDir, err := os.MkdirTemp("", "m-ui-update-*")
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, "failed to create temp directory", "check TMPDIR permissions", err))
	}
	defer os.RemoveAll(tmpDir)

	dlURL, err := client.DownloadURL(normRepo, rel.TagName, assetName)
	if err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "check release tag and repo", err))
	}
	dlPath := filepath.Join(tmpDir, assetName)
	if _, _, err := client.DownloadHTTPS(ctx, dlURL, dlPath); err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("failed to download %s: %v", assetName, err), "check network connectivity or use --from-file", err))
	}
	if err := updater.VerifySHA256(dlPath, wantSHA); err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "verify download integrity and retry", err))
	}

	sourcePath := dlPath
	if strings.HasSuffix(assetName, ".gz") {
		extracted := filepath.Join(tmpDir, "m-ui")
		if err := updater.DecompressGzip(dlPath, extracted, updater.DefaultMaxDownloadBytes); err != nil {
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, fmt.Sprintf("failed to decompress %s: %v", assetName, err), "retry download", err))
		}
		sourcePath = extracted
	}

	backupDB, bErr := createPreUpdateBackup(ctx, paths)
	if bErr != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeStoreError, fmt.Sprintf("pre-update database backup failed: %v", bErr), "check database permissions and disk space before retrying update", bErr))
	}

	res, err := updater.AtomicInstall(updater.AtomicInstallOptions{
		SourcePath: sourcePath,
		TargetPath: targetPath,
		PreCheck:   preCheck,
		PostCheck:  postCheck,
	})
	if err != nil {
		restartPreviousIfRolledBack(res)
		hint := "previous binary restored if rollback succeeded"
		if backupDB != "" {
			hint = fmt.Sprintf("previous binary restored if rollback succeeded; pre-update DB backup saved at %s", backupDB)
		}
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), hint, err))
	}

	payload := map[string]any{
		"action":      "update",
		"repo":        normRepo,
		"version":     rel.TagName,
		"asset":       assetName,
		"target_path": res.TargetPath,
		"backup_path": res.BackupPath,
		"sha256":      res.SHA256,
		"dry_run":     false,
		"healthy":     healthOK,
	}
	if backupDB != "" {
		payload["pre_update_backup"] = backupDB
	}
	if opts.asJSON {
		return writeJSONOK(stdout, payload)
	}
	fmt.Fprintf(stdout, "Updated m-ui to %s at %s (sha256=%s)\n", rel.TagName, res.TargetPath, res.SHA256)
	if backupDB != "" {
		fmt.Fprintf(stdout, "Pre-update DB backup: %s\n", backupDB)
	}
	if healthOK {
		fmt.Fprintf(stdout, "Health check passed (%s).\n", healthTarget)
	}
	return nil
}

func pickMUIAssetName(rel *updater.Release, arch string) string {
	candidates := []string{
		fmt.Sprintf("m-ui-linux-%s", arch),
		fmt.Sprintf("m-ui-linux-%s.gz", arch),
		fmt.Sprintf("m-ui-linux-%s-%s", arch, rel.TagName),
		fmt.Sprintf("m-ui-linux-%s-%s.gz", arch, rel.TagName),
	}
	for _, want := range candidates {
		for _, a := range rel.Assets {
			if a.Name == want {
				return a.Name
			}
		}
	}
	return ""
}

func newUninstallCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	var purge bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop, disable, and remove m-ui systemd service and binary (CLI-only)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runUninstall(opts, stdout, stderr, purge, runtime.GOOS)
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false, "also remove data directory (--data-dir)")
	return cmd
}

func runUninstall(opts *cliOpts, stdout, stderr io.Writer, purge bool, goos string) error {
	if !opts.yes {
		return emitUsageErr(stdout, stderr, opts.asJSON,
			"uninstall requires --yes confirmation",
			"re-run with 'm-ui uninstall --yes' (add --purge to remove data directory, or --dry-run to preview)")
	}

	actions := []string{
		"systemctl stop " + systemdUnitName,
		"systemctl disable " + systemdUnitName,
		"rm -f " + systemdUnitPath,
		"rm -f " + installedMUIBin,
		"rm -f " + installedMUIBak,
		"rm -rf " + systemdDropInDir,
		"rm -rf " + defaultRunDir,
		"systemctl daemon-reload",
	}
	if purge {
		actions = append(actions,
			"rm -rf "+opts.dataDir,
			"userdel "+appUserGroup,
			"groupdel "+appUserGroup,
		)
	}

	payload := map[string]any{
		"action":    "uninstall",
		"dry_run":   opts.dryRun,
		"purge":     purge,
		"data_dir":  opts.dataDir,
		"kept_data": !purge,
		"actions":   actions,
	}

	if opts.dryRun {
		if opts.asJSON {
			return writeJSONOK(stdout, payload)
		}
		fmt.Fprintln(stdout, "[dry-run] Would execute:")
		for _, a := range actions {
			fmt.Fprintln(stdout, "  "+a)
		}
		if !purge {
			fmt.Fprintf(stdout, "Data directory preserved: %s\n", opts.dataDir)
		}
		return nil
	}

	if goos != "linux" {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, "m-ui uninstall only supports Linux systemd hosts", "on macOS/dev environments remove local binaries manually", nil))
	}

	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "stop", systemdUnitName).Run()
		_ = exec.Command("systemctl", "disable", systemdUnitName).Run()
	}
	if err := removeUninstallArtifacts(systemdUnitPath, installedMUIBin, installedMUIBak, systemdDropInDir, defaultRunDir); err != nil {
		return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodePermissionDenied, err.Error(), "run uninstall as root (sudo)", err))
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
	if purge {
		if err := validatePurgeDataDir(opts.dataDir); err != nil {
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodeValidationError, err.Error(), "pass a dedicated m-ui --data-dir containing m-ui.db or ending in 'm-ui'", err))
		}
		if err := os.RemoveAll(opts.dataDir); err != nil {
			return printErrTo(stdout, stderr, opts.asJSON, errs.New(errs.CodePermissionDenied, fmt.Sprintf("failed to remove %s: %v", opts.dataDir, err), "run uninstall as root (sudo)", err))
		}
		removeAppUserAndGroup(appUserGroup)
	}

	if opts.asJSON {
		return writeJSONOK(stdout, payload)
	}
	fmt.Fprintln(stdout, "m-ui uninstalled.")
	if purge {
		fmt.Fprintf(stdout, "Removed data directory: %s\n", opts.dataDir)
	} else {
		fmt.Fprintf(stdout, "Preserved data directory: %s (pass --purge to remove)\n", opts.dataDir)
	}
	return nil
}

func removeUninstallArtifacts(unitPath, binPath, bakPath, dropInDir, runDir string) error {
	for _, f := range []string{unitPath, binPath, bakPath} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove %s: %w", f, err)
		}
	}
	for _, d := range []string{dropInDir, runDir} {
		if err := os.RemoveAll(d); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove %s: %w", d, err)
		}
	}
	return nil
}

func removeAppUserAndGroup(name string) {
	if _, err := exec.LookPath("userdel"); err == nil {
		if _, err := exec.LookPath("id"); err != nil || exec.Command("id", "-u", name).Run() == nil {
			_ = exec.Command("userdel", name).Run()
		}
	}
	if _, err := exec.LookPath("groupdel"); err == nil {
		if _, err := exec.LookPath("getent"); err != nil || exec.Command("getent", "group", name).Run() == nil {
			_ = exec.Command("groupdel", name).Run()
		}
	}
}

var blockedPurgeDirs = map[string]struct{}{
	"/":          {},
	"/bin":       {},
	"/boot":      {},
	"/dev":       {},
	"/etc":       {},
	"/home":      {},
	"/lib":       {},
	"/lib64":     {},
	"/opt":       {},
	"/proc":      {},
	"/root":      {},
	"/run":       {},
	"/sbin":      {},
	"/srv":       {},
	"/sys":       {},
	"/tmp":       {},
	"/usr":       {},
	"/var":       {},
	"/var/lib":   {},
	"/var/log":   {},
	"/var/tmp":   {},
	"/private":   {},
}

func validatePurgeDataDir(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("refusing to purge empty --data-dir")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return fmt.Errorf("invalid --data-dir %q: %w", raw, err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = filepath.Clean(resolved)
	}
	if _, blocked := blockedPurgeDirs[abs]; blocked {
		return fmt.Errorf("refusing to purge protected system directory %q", abs)
	}
	base := filepath.Base(abs)
	if base != "m-ui" {
		if _, err := os.Stat(filepath.Join(abs, "m-ui.db")); err != nil {
			return fmt.Errorf("refusing to purge %q: directory name must end in 'm-ui' or contain m-ui.db", abs)
		}
	}
	return nil
}

func firstLine(s string) string {
	line := strings.TrimSpace(s)
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		return strings.TrimSpace(line[:idx])
	}
	return line
}
