package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

const (
	UpdatesCacheTTL              = 10 * time.Minute
	UpdatesErrorCacheTTL         = 20 * time.Second
	UpdatesAutoCheckInitialDelay = 15 * time.Second
	UpdatesAutoCheckInterval     = 24 * time.Hour
	updatesAutoCheckTimeout      = 30 * time.Second
)

func (a *App) CheckUpdates(ctx context.Context, client *updater.Client, now time.Time, force bool) updater.UpdatesReport {
	if !force {
		a.updatesMu.Lock()
		if a.updatesHasCached && !a.updatesCacheUntil.IsZero() && now.Before(a.updatesCacheUntil) {
			cached := a.updatesCached
			a.updatesMu.Unlock()
			cached.CoreWritable = a.IsCoreWritable()
			return cached
		}
		a.updatesMu.Unlock()
	}

	muiCurrent := a.Version()
	mihomoCurrent := ""
	if st, err := a.SystemStatus(ctx); err == nil {
		mihomoCurrent = st.MihomoVersion
	}

	if client == nil {
		client = updater.NewClient()
	}
	report := updater.CheckUpdates(ctx, client, muiCurrent, mihomoCurrent, now)
	report.CoreWritable = a.IsCoreWritable()
	if report.Mihomo.UpdateAvailable && report.Mihomo.Latest != "" {
		if target := strings.TrimSpace(a.paths.MihomoBin); target != "" && target != "mihomo" {
			report.Mihomo.Command = fmt.Sprintf("sudo m-ui --mihomo-bin %s core update --version %s", shellQuoteArg(target), report.Mihomo.Latest)
		}
	}

	if ctx.Err() == nil {
		ttl := UpdatesCacheTTL
		hasErr := report.MUI.Error != "" || report.Mihomo.Error != ""
		if hasErr {
			ttl = UpdatesErrorCacheTTL
		}
		a.updatesMu.Lock()
		if !hasErr || !a.updatesHasCached || (a.updatesCached.MUI.Error != "" || a.updatesCached.Mihomo.Error != "") {
			a.updatesCached = report
			a.updatesHasCached = true
		}
		a.updatesCacheUntil = now.Add(ttl)
		a.updatesMu.Unlock()
	}

	return report
}

func shellQuoteArg(s string) string {
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '/' || r == '-' || r == '_' || r == '.' || r == ':' || r == '+') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (a *App) CachedUpdatesReport() *updater.UpdatesReport {
	a.updatesMu.Lock()
	defer a.updatesMu.Unlock()
	if !a.updatesHasCached {
		return nil
	}
	cp := a.updatesCached
	return &cp
}

func (a *App) SetCachedUpdatesReport(report updater.UpdatesReport) {
	a.updatesMu.Lock()
	a.updatesCached = report
	a.updatesHasCached = true
	a.updatesCacheUntil = time.Now().Add(UpdatesCacheTTL)
	a.updatesMu.Unlock()
}

func (a *App) ClearMihomoUpdateCache() {
	a.updatesMu.Lock()
	a.updatesCached.Mihomo.UpdateAvailable = false
	a.updatesCached.Mihomo.Command = ""
	a.updatesCacheUntil = time.Time{}
	a.updatesMu.Unlock()
}

func formatUpdateTarget(name, latest string) string {
	latest = strings.TrimSpace(latest)
	if latest == "" {
		return name
	}
	if !strings.HasPrefix(latest, "v") && !strings.HasPrefix(latest, "V") {
		latest = "v" + latest
	}
	return name + " " + latest
}

func RunAutoUpdateCheck(ctx context.Context, app *App) {
	timer := time.NewTimer(UpdatesAutoCheckInitialDelay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	run := func() {
		checkCtx, cancel := context.WithTimeout(ctx, updatesAutoCheckTimeout)
		defer cancel()
		_, _ = app.store.PruneAuditLogs(checkCtx, store.MaxAuditLogRows)
		app.CheckUpdates(checkCtx, nil, time.Now(), true)
	}

	run()

	ticker := time.NewTicker(UpdatesAutoCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

type CoreUpdateResult struct {
	PreviousVersion string `json:"previous_version"`
	Version         string `json:"version"`
	Updated         bool   `json:"updated"`
}

func IsCorePathWritable(targetPath string) bool {
	if strings.TrimSpace(targetPath) == "" {
		return false
	}
	dir := filepath.Dir(targetPath)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".m-ui-write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func (a *App) IsCoreWritable() bool {
	return IsCorePathWritable(a.paths.MihomoBin)
}

func (a *App) UpdateMihomoCore(ctx context.Context, client *updater.Client, requestedVersion string) (CoreUpdateResult, error) {
	targetPath := strings.TrimSpace(a.paths.MihomoBin)
	if targetPath == "" {
		return CoreUpdateResult{}, errs.New(
			errs.CodeMihomoNotFound,
			"mihomo binary path is not configured",
			"configure --mihomo-bin pointing to a writable path",
			nil,
		)
	}
	if !IsCorePathWritable(targetPath) {
		return CoreUpdateResult{}, errs.New(
			errs.CodeForbidden,
			fmt.Sprintf("mihomo directory %s is not writable by m-ui", filepath.Dir(targetPath)),
			"run 'sudo m-ui core update' on the host",
			nil,
		)
	}

	prevVersion := ""
	if st, err := a.SystemStatus(ctx); err == nil {
		prevVersion = st.MihomoVersion
	}

	if client == nil {
		client = updater.NewClient()
	}
	verArg := strings.TrimSpace(requestedVersion)
	if verArg == "" {
		verArg = "latest"
	} else {
		norm, err := updater.NormalizeVersion(verArg)
		if err != nil {
			return CoreUpdateResult{}, errs.New(errs.CodeValidationError, err.Error(), "use a tag such as v1.19.20 or omit version for latest", err)
		}
		verArg = norm
	}

	arch, err := updater.NormalizeArch(runtime.GOARCH)
	if err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeValidationError, err.Error(), "run 'sudo m-ui core update' on a supported architecture", err)
	}

	rel, err := client.FetchRelease(ctx, updater.DefaultMihomoRepo, verArg)
	if err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("failed to fetch mihomo release: %v", err), "check outbound HTTPS access to GitHub", err)
	}
	if prevVersion != "" {
		if updateAvail, comparable := updater.CompareVersions(prevVersion, rel.TagName); comparable && !updateAvail {
			return CoreUpdateResult{PreviousVersion: prevVersion, Version: prevVersion, Updated: false}, nil
		}
	}

	assetName, err := updater.MihomoAssetName(arch, rel.TagName)
	if err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeValidationError, err.Error(), "retry later or run 'sudo m-ui core update'", err)
	}
	downloadURL, err := client.DownloadURL(updater.DefaultMihomoRepo, rel.TagName, assetName)
	if err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeValidationError, err.Error(), "retry later or run 'sudo m-ui core update'", err)
	}

	tmpDir, err := os.MkdirTemp("", "m-ui-core-update-*")
	if err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeStoreError, "failed to create temporary update directory", "check disk space and /tmp permissions", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	archivePath := filepath.Join(tmpDir, assetName)
	if _, _, err := client.DownloadHTTPS(ctx, downloadURL, archivePath); err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("failed to download %s: %v", assetName, err), "check outbound HTTPS access and retry", err)
	}

	expectedSHA, ok := updater.PinnedMihomoSHA256(arch, rel.TagName)
	if !ok {
		resolved, err := client.ResolveExpectedSHA256(ctx, rel, assetName)
		if err != nil {
			return CoreUpdateResult{}, errs.New(errs.CodeValidationError, fmt.Sprintf("failed to resolve SHA-256 for %s: %v", assetName, err), "aborting update because checksum could not be verified", err)
		}
		expectedSHA = resolved
	}
	if err := updater.VerifySHA256(archivePath, expectedSHA); err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeValidationError, fmt.Sprintf("checksum verification failed for %s: %v", assetName, err), "aborting update and keeping current mihomo binary", err)
	}

	extracted := filepath.Join(tmpDir, "mihomo")
	if err := updater.DecompressGzip(archivePath, extracted, updater.DefaultMaxDownloadBytes); err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeValidationError, fmt.Sprintf("failed to decompress %s: %v", assetName, err), "retry update", err)
	}

	preCheck := func(path string) error {
		cmd := exec.CommandContext(ctx, path, "-v")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("candidate mihomo -v failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	postCheck := func(path string) error {
		if err := preCheck(path); err != nil {
			return err
		}
		if a.paths.ConfigPath != "" {
			if _, err := os.Stat(a.paths.ConfigPath); err == nil {
				safePaths := strings.Join([]string{a.paths.MihomoDir, a.paths.CertsDir}, string(os.PathListSeparator))
				if err := mihomo.NewExecValidator(path).TestConfig(ctx, a.paths.ConfigPath, a.paths.MihomoDir, safePaths); err != nil {
					return err
				}
			}
		}
		return nil
	}

	res, err := updater.AtomicInstall(updater.AtomicInstallOptions{
		SourcePath: extracted,
		TargetPath: targetPath,
		PreCheck:   preCheck,
		PostCheck:  postCheck,
	})
	if err != nil {
		return CoreUpdateResult{}, errs.New(errs.CodeInvalidConfig, fmt.Sprintf("mihomo update failed and rolled back: %v", err), "verify current mihomo status and logs", err)
	}

	if a.restartFn != nil {
		if err := a.restartFn(ctx); err != nil {
			if res.BackupPath != "" {
				if rbErr := os.Rename(res.BackupPath, targetPath); rbErr == nil {
					_ = a.restartFn(ctx)
				}
			}
			return CoreUpdateResult{}, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("mihomo restarted with error after update and was rolled back: %v", err), "inspect runtime logs", err)
		}
	}

	return CoreUpdateResult{
		PreviousVersion: prevVersion,
		Version:         rel.TagName,
		Updated:         true,
	}, nil
}
