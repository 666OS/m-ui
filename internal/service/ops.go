package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/store"
)

const (
	DefaultLogLevel = "warning"
	DefaultIPv6     = false

	DefaultLogLines = 200
	MinLogLines     = 1
	MaxLogLines     = 500
	maxTailReadSize = 1 << 20

	MaxBackups = 20
)

var backupNameRe = regexp.MustCompile(`^m-ui-\d{8}T\d{6}Z(?:-[a-f0-9]{1,8})?\.db$`)

type Settings struct {
	PublicHost     string `json:"public_host"`
	PublicHostIPv6 string `json:"public_host_ipv6"`
	LogLevel       string `json:"log_level"`
	IPv6           bool   `json:"ipv6"`
}

type UpdateSettingsInput struct {
	PublicHost     *string `json:"public_host,omitempty"`
	PublicHostIPv6 *string `json:"public_host_ipv6,omitempty"`
	LogLevel       *string `json:"log_level,omitempty"`
	IPv6           *bool   `json:"ipv6,omitempty"`
}

type BackupSnapshot struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	CreatedAt int64  `json:"created_at"`
}

func NormalizePublicHost(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() && !addr.Is4In6() && addr.Zone() == "" {
			return addr.String()
		}
	}
	return s
}

func ValidatePublicHostIPv6(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.HasPrefix(s, "[") || strings.HasSuffix(s, "]") {
		if len(s) < 2 || !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
			return "", errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("invalid public_host_ipv6 %q", raw),
				"provide a bare or bracketed IPv6 address such as 2001:db8::10",
				nil,
			)
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid public_host_ipv6 %q", raw),
			"provide a bare or bracketed IPv6 address such as 2001:db8::10",
			err,
		)
	}
	return addr.String(), nil
}

func NormalizeIPFamily(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "v4", "ipv4":
		return "", nil
	case "v6", "ipv6":
		return "ipv6", nil
	default:
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid ip family %q", raw),
			"use v6 or ipv6",
			nil,
		)
	}
}

func ValidateLogLevel(level string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(level))
	switch v {
	case "silent", "error", "warning", "info", "debug":
		return v, nil
	default:
		return "", errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("invalid log_level %q", level),
			"use one of: silent, error, warning, info, debug",
			nil,
		)
	}
}

func parseBoolSetting(val string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}

func (a *App) loadRuntimeSettings(ctx context.Context) (logLevel string, ipv6 bool, err error) {
	logLevel = DefaultLogLevel
	if raw, ok, err := a.store.GetSetting(ctx, store.SettingLogLevel); err != nil {
		return "", false, err
	} else if ok && strings.TrimSpace(raw) != "" {
		if valid, err := ValidateLogLevel(raw); err == nil {
			logLevel = valid
		}
	}

	ipv6 = DefaultIPv6
	if raw, ok, err := a.store.GetSetting(ctx, store.SettingIPv6); err != nil {
		return "", false, err
	} else if ok {
		ipv6 = parseBoolSetting(raw, DefaultIPv6)
	}
	return logLevel, ipv6, nil
}

func (a *App) GetSettings(ctx context.Context) (Settings, error) {
	host, _, err := a.store.GetSetting(ctx, store.SettingPublicHost)
	if err != nil {
		return Settings{}, err
	}
	hostV6, _, err := a.store.GetSetting(ctx, store.SettingPublicHostIPv6)
	if err != nil {
		return Settings{}, err
	}
	logLevel, ipv6, err := a.loadRuntimeSettings(ctx)
	if err != nil {
		return Settings{}, err
	}
	return Settings{
		PublicHost:     host,
		PublicHostIPv6: hostV6,
		LogLevel:       logLevel,
		IPv6:           ipv6,
	}, nil
}

type settingSnapshot struct {
	key    string
	val    string
	exists bool
}

func (a *App) restoreSettings(ctx context.Context, prev []settingSnapshot) error {
	muts := make([]store.SettingMutation, len(prev))
	for i, s := range prev {
		muts[i] = store.SettingMutation{
			Key:    s.key,
			Value:  s.val,
			Delete: !s.exists,
		}
	}
	return a.store.ApplySettings(ctx, muts)
}

func (a *App) UpdateSettings(ctx context.Context, input UpdateSettingsInput) (Settings, error) {
	var nextHostV6 *string
	if input.PublicHostIPv6 != nil {
		valid, err := ValidatePublicHostIPv6(*input.PublicHostIPv6)
		if err != nil {
			return Settings{}, err
		}
		nextHostV6 = &valid
	}
	var nextLogLevel *string
	if input.LogLevel != nil {
		valid, err := ValidateLogLevel(*input.LogLevel)
		if err != nil {
			return Settings{}, err
		}
		nextLogLevel = &valid
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	curHost, curHostOK, err := a.store.GetSetting(ctx, store.SettingPublicHost)
	if err != nil {
		return Settings{}, err
	}
	curHostV6, curHostV6OK, err := a.store.GetSetting(ctx, store.SettingPublicHostIPv6)
	if err != nil {
		return Settings{}, err
	}
	curLogRaw, curLogOK, err := a.store.GetSetting(ctx, store.SettingLogLevel)
	if err != nil {
		return Settings{}, err
	}
	curIPv6Raw, curIPv6OK, err := a.store.GetSetting(ctx, store.SettingIPv6)
	if err != nil {
		return Settings{}, err
	}

	curLog := DefaultLogLevel
	if curLogOK && strings.TrimSpace(curLogRaw) != "" {
		if valid, err := ValidateLogLevel(curLogRaw); err == nil {
			curLog = valid
		}
	}
	curIPv6 := DefaultIPv6
	if curIPv6OK {
		curIPv6 = parseBoolSetting(curIPv6Raw, DefaultIPv6)
	}

	var rollback []settingSnapshot
	runtimeChanged := false
	finalHost := curHost
	finalHostV6 := curHostV6
	finalLog := curLog
	finalIPv6 := curIPv6

	if input.PublicHost != nil {
		trimmed := NormalizePublicHost(*input.PublicHost)
		if !curHostOK || curHost != trimmed {
			rollback = append(rollback, settingSnapshot{key: store.SettingPublicHost, val: curHost, exists: curHostOK})
			if err := a.store.SetSetting(ctx, store.SettingPublicHost, trimmed); err != nil {
				return Settings{}, err
			}
		}
		finalHost = trimmed
	}

	if nextHostV6 != nil {
		val := *nextHostV6
		if !curHostV6OK || curHostV6 != val {
			rollback = append(rollback, settingSnapshot{key: store.SettingPublicHostIPv6, val: curHostV6, exists: curHostV6OK})
			if err := a.store.SetSetting(ctx, store.SettingPublicHostIPv6, val); err != nil {
				_ = a.restoreSettings(ctx, rollback)
				return Settings{}, err
			}
		}
		finalHostV6 = val
	}

	if nextLogLevel != nil {
		val := *nextLogLevel
		if !curLogOK || curLogRaw != val {
			rollback = append(rollback, settingSnapshot{key: store.SettingLogLevel, val: curLogRaw, exists: curLogOK})
			if err := a.store.SetSetting(ctx, store.SettingLogLevel, val); err != nil {
				_ = a.restoreSettings(ctx, rollback)
				return Settings{}, err
			}
		}
		if curLog != val {
			runtimeChanged = true
		}
		finalLog = val
	}

	if input.IPv6 != nil {
		val := *input.IPv6
		encoded := strconv.FormatBool(val)
		if !curIPv6OK || curIPv6Raw != encoded {
			rollback = append(rollback, settingSnapshot{key: store.SettingIPv6, val: curIPv6Raw, exists: curIPv6OK})
			if err := a.store.SetSetting(ctx, store.SettingIPv6, encoded); err != nil {
				_ = a.restoreSettings(ctx, rollback)
				return Settings{}, err
			}
		}
		if curIPv6 != val {
			runtimeChanged = true
		}
		finalIPv6 = val
	}

	if runtimeChanged {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.restoreSettings(ctx, rollback); rbErr != nil {
				return Settings{}, errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and settings rollback failed (%v)", err, rbErr),
					"inspect database settings and restart m-ui",
					err,
				)
			}
			return Settings{}, err
		}
	}

	return Settings{
		PublicHost:     finalHost,
		PublicHostIPv6: finalHostV6,
		LogLevel:       finalLog,
		IPv6:           finalIPv6,
	}, nil
}

func (a *App) ReadRuntimeLogs(lines int) ([]string, bool, error) {
	return ReadLogTail(a.paths.MihomoLogPath, lines)
}

func ReadLogTail(path string, lines int) ([]string, bool, error) {
	if lines == 0 {
		lines = DefaultLogLines
	}
	if lines < MinLogLines || lines > MaxLogLines {
		return nil, false, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("lines must be between %d and %d", MinLogLines, MaxLogLines),
			"pass ?lines=100, 200, or 500",
			nil,
		)
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, false, nil
		}
		return nil, false, errs.New(errs.CodePermissionDenied, "failed to read mihomo log file", "check permissions on data directory", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, false, errs.New(errs.CodeStoreError, "failed to stat mihomo log file", "check data directory health", err)
	}
	size := info.Size()
	if size == 0 {
		return []string{}, true, nil
	}

	readSize := size
	if readSize > maxTailReadSize {
		readSize = maxTailReadSize
	}
	offset := size - readSize
	buf := make([]byte, readSize)
	if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
		return nil, true, errs.New(errs.CodeStoreError, "failed to read mihomo log tail", "retry or inspect log file", err)
	}

	if offset > 0 {
		if idx := bytes.IndexByte(buf, '\n'); idx >= 0 {
			buf = buf[idx+1:]
		}
	}

	text := strings.TrimRight(string(buf), "\r\n")
	if text == "" {
		return []string{}, true, nil
	}
	all := strings.Split(text, "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	for i := range all {
		all[i] = strings.TrimRight(all[i], "\r")
	}
	return all, true, nil
}

func ValidateBackupName(name string) error {
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return errs.New(errs.CodeValidationError, "invalid backup filename", "provide a valid snapshot filename", nil)
	}
	if filepath.Base(name) != name || !backupNameRe.MatchString(name) {
		return errs.New(errs.CodeValidationError, "invalid backup filename", "snapshot name must match m-ui-YYYYMMDDTHHMMSSZ.db", nil)
	}
	return nil
}

func resolveBackupPath(backupsDir, name string) (string, error) {
	if err := ValidateBackupName(name); err != nil {
		return "", err
	}
	cleanDir := filepath.Clean(backupsDir)
	full := filepath.Join(cleanDir, name)
	if filepath.Dir(full) != cleanDir {
		return "", errs.New(errs.CodeValidationError, "invalid backup filename", "provide a valid snapshot filename", nil)
	}
	return full, nil
}

func randomHexShort(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func makeBackupFilename(backupsDir string, now time.Time) (string, error) {
	base := fmt.Sprintf("m-ui-%s.db", now.UTC().Format("20060102T150405Z"))
	if backupsDir == "" {
		return base, nil
	}
	if _, err := os.Lstat(filepath.Join(backupsDir, base)); errors.Is(err, os.ErrNotExist) {
		return base, nil
	}
	suffix, err := randomHexShort(3)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("m-ui-%s-%s.db", now.UTC().Format("20060102T150405Z"), suffix), nil
}

func (a *App) ensureBackupsDir() error {
	if err := os.MkdirAll(a.paths.BackupsDir, 0o700); err != nil {
		return errs.New(errs.CodePermissionDenied, "failed to create backups directory", "check permissions for data directory", err)
	}
	return nil
}

func (a *App) CreateTempBackup(ctx context.Context) (tempPath string, downloadName string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := a.ensureBackupsDir(); err != nil {
		return "", "", err
	}
	downloadName, err = makeBackupFilename("", time.Now())
	if err != nil {
		return "", "", errs.New(errs.CodeStoreError, "failed to generate backup filename", "retry backup download", err)
	}
	randTag, err := randomHexShort(6)
	if err != nil {
		return "", "", errs.New(errs.CodeStoreError, "failed to generate temp backup path", "retry backup download", err)
	}
	tempPath = filepath.Join(a.paths.BackupsDir, ".download-"+randTag+".tmp")
	_ = os.Remove(tempPath)
	if err := a.store.VacuumInto(ctx, tempPath); err != nil {
		_ = os.Remove(tempPath)
		return "", "", err
	}
	return tempPath, downloadName, nil
}

func (a *App) ListSnapshots() ([]BackupSnapshot, error) {
	entries, err := os.ReadDir(a.paths.BackupsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BackupSnapshot{}, nil
		}
		return nil, errs.New(errs.CodePermissionDenied, "failed to list backups directory", "check permissions for data directory", err)
	}

	out := make([]BackupSnapshot, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !backupNameRe.MatchString(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(a.paths.BackupsDir, name))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, BackupSnapshot{
			Name:      name,
			Size:      info.Size(),
			CreatedAt: info.ModTime().Unix(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].Name > out[j].Name
	})
	return out, nil
}

func (a *App) SaveSnapshot(ctx context.Context) (BackupSnapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.saveSnapshotLocked(ctx)
}

func (a *App) saveSnapshotLocked(ctx context.Context) (BackupSnapshot, error) {

	if err := a.ensureBackupsDir(); err != nil {
		return BackupSnapshot{}, err
	}
	existing, err := a.ListSnapshots()
	if err != nil {
		return BackupSnapshot{}, err
	}
	if len(existing) >= MaxBackups {
		return BackupSnapshot{}, errs.New(
			errs.CodeConflict,
			fmt.Sprintf("snapshot limit reached (%d max)", MaxBackups),
			"delete an older snapshot before creating a new one",
			nil,
		)
	}

	name, err := makeBackupFilename(a.paths.BackupsDir, time.Now())
	if err != nil {
		return BackupSnapshot{}, errs.New(errs.CodeStoreError, "failed to generate snapshot name", "retry snapshot creation", err)
	}
	finalPath, err := resolveBackupPath(a.paths.BackupsDir, name)
	if err != nil {
		return BackupSnapshot{}, err
	}
	randTag, err := randomHexShort(6)
	if err != nil {
		return BackupSnapshot{}, errs.New(errs.CodeStoreError, "failed to generate temp snapshot path", "retry snapshot creation", err)
	}
	tmpPath := filepath.Join(a.paths.BackupsDir, ".snap-"+randTag+".tmp")
	_ = os.Remove(tmpPath)

	if err := a.store.VacuumInto(ctx, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return BackupSnapshot{}, err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return BackupSnapshot{}, errs.New(errs.CodeStoreError, "failed to finalize snapshot file", "check disk space and permissions", err)
	}
	info, err := os.Stat(finalPath)
	if err != nil {
		return BackupSnapshot{}, errs.New(errs.CodeStoreError, "failed to inspect created snapshot", "check backups directory", err)
	}
	return BackupSnapshot{
		Name:      name,
		Size:      info.Size(),
		CreatedAt: info.ModTime().Unix(),
	}, nil
}

func (a *App) OpenSnapshot(name string) (*os.File, BackupSnapshot, error) {
	full, err := resolveBackupPath(a.paths.BackupsDir, name)
	if err != nil {
		return nil, BackupSnapshot{}, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, BackupSnapshot{}, errs.New(errs.CodeNotFound, "snapshot not found", "refresh the snapshot list", err)
		}
		return nil, BackupSnapshot{}, errs.New(errs.CodePermissionDenied, "failed to access snapshot", "check backups directory permissions", err)
	}
	if !info.Mode().IsRegular() {
		return nil, BackupSnapshot{}, errs.New(errs.CodeValidationError, "snapshot path must be a regular file", "provide a valid snapshot filename", nil)
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, BackupSnapshot{}, errs.New(errs.CodePermissionDenied, "failed to open snapshot", "check file permissions", err)
	}
	return f, BackupSnapshot{
		Name:      name,
		Size:      info.Size(),
		CreatedAt: info.ModTime().Unix(),
	}, nil
}

func (a *App) DeleteSnapshot(name string) error {
	full, err := resolveBackupPath(a.paths.BackupsDir, name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errs.New(errs.CodeNotFound, "snapshot not found", "refresh the snapshot list", err)
		}
		return errs.New(errs.CodePermissionDenied, "failed to access snapshot", "check backups directory permissions", err)
	}
	if !info.Mode().IsRegular() {
		return errs.New(errs.CodeValidationError, "snapshot path must be a regular file", "provide a valid snapshot filename", nil)
	}
	if err := os.Remove(full); err != nil {
		return errs.New(errs.CodePermissionDenied, "failed to delete snapshot", "check backups directory permissions", err)
	}
	return nil
}

func BackupDatabaseToPath(ctx context.Context, dbPath, outPath string) error {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return errs.New(errs.CodeValidationError, "--out path is required", "pass --out /path/to/backup.db", nil)
	}
	if _, err := os.Stat(dbPath); err != nil {
		return errs.New(errs.CodeNotFound, fmt.Sprintf("database %q not found", dbPath), "verify --data-dir points to your m-ui data directory", err)
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return errs.New(errs.CodeValidationError, "invalid --out path", "pass a valid output file path", err)
	}
	outDir := filepath.Dir(absOut)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return errs.New(errs.CodePermissionDenied, "failed to create output directory", "check directory permissions for --out", err)
	}

	st, err := store.OpenReadOnly(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	randTag, err := randomHexShort(6)
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to generate temporary backup path", "retry backup command", err)
	}
	tmpPath := filepath.Join(outDir, ".m-ui-backup-"+randTag+".tmp")
	_ = os.Remove(tmpPath)

	if err := st.VacuumInto(ctx, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, absOut); err != nil {
		_ = os.Remove(tmpPath)
		return errs.New(errs.CodeStoreError, "failed to move backup into place", "check permissions for --out", err)
	}
	return nil
}

func copyRegularFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func RestoreDatabaseFromPath(ctx context.Context, dbPath, backupPath string) (preRestoreBackup string, schemaVersions []string, err error) {
	backupPath = strings.TrimSpace(backupPath)
	if backupPath == "" {
		return "", nil, errs.New(errs.CodeValidationError, "--file path is required", "pass --file /path/to/backup.db", nil)
	}
	info, err := os.Lstat(backupPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, errs.New(errs.CodeNotFound, "backup file not found", "verify the --file path", err)
		}
		return "", nil, errs.New(errs.CodePermissionDenied, "failed to access backup file", "check permissions for --file", err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, errs.New(errs.CodeValidationError, "backup file must be a regular file", "provide a regular file path instead of a symlink or directory", nil)
	}

	versions, err := store.ValidateBackupFile(ctx, backupPath)
	if err != nil {
		return "", nil, err
	}

	dbDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		return "", nil, errs.New(errs.CodePermissionDenied, "failed to create data directory", "check permissions for --data-dir", err)
	}

	lockPath := dbPath + ".restore.lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", nil, errs.New(errs.CodePermissionDenied, "failed to acquire restore lock file", "check data directory permissions", err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return "", nil, errs.New(errs.CodePermissionDenied, "failed to lock database for restore", "stop m-ui and retry", err)
	}

	randTag, err := randomHexShort(6)
	if err != nil {
		return "", nil, errs.New(errs.CodeStoreError, "failed to generate temporary restore path", "retry restore", err)
	}
	tmpPath := filepath.Join(dbDir, ".m-ui-restore-"+randTag+".tmp")
	if err := copyRegularFile(backupPath, tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return "", nil, errs.New(errs.CodeStoreError, "failed to stage backup file", "check disk space and data directory permissions", err)
	}

	if _, statErr := os.Stat(dbPath); statErr == nil {
		ts := time.Now().UTC().Format("20060102T150405Z")
		bakPath := fmt.Sprintf("%s.pre-restore-%s.bak", dbPath, ts)
		if _, existsErr := os.Stat(bakPath); existsErr == nil {
			bakPath = fmt.Sprintf("%s.pre-restore-%s-%s.bak", dbPath, ts, randTag[:4])
		}
		if err := copyRegularFile(dbPath, bakPath, 0o600); err != nil {
			_ = os.Remove(tmpPath)
			return "", nil, errs.New(errs.CodeStoreError, "failed to create pre-restore backup of existing database", "check disk space and permissions; existing database was not modified", err)
		}
		preRestoreBackup = bakPath
	}

	if err := os.Rename(tmpPath, dbPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", nil, errs.New(errs.CodeStoreError, "failed to atomically replace database file", "stop m-ui and retry", err)
	}
	_ = os.Chmod(dbPath, 0o600)

	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(dbPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return preRestoreBackup, versions, errs.New(errs.CodeStoreError, "database restored but failed to remove stale "+suffix+" file", "remove "+dbPath+suffix+" manually before starting m-ui", err)
		}
	}
	return preRestoreBackup, versions, nil
}
