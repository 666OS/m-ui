package service

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/store"
)

const (
	DoctorOK   = "ok"
	DoctorWarn = "warn"
	DoctorFail = "fail"
)

type DoctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type DoctorReport struct {
	OK       bool          `json:"ok"`
	Passed   int           `json:"passed"`
	Warnings int           `json:"warnings"`
	Failed   int           `json:"failed"`
	Checks   []DoctorCheck `json:"checks"`
}

func (r *DoctorReport) add(c DoctorCheck) {
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case DoctorOK:
		r.Passed++
	case DoctorWarn:
		r.Warnings++
	case DoctorFail:
		r.Failed++
	}
	r.OK = r.Failed == 0
}

func RunDoctor(ctx context.Context, paths config.Paths, validator mihomo.Validator, controller mihomo.Controller, now time.Time) DoctorReport {
	var report DoctorReport

	report.add(checkDataDir(paths.DataDir))

	var st *store.Store
	sqlCheck, opened := checkSQLite(ctx, paths.DBPath)
	report.add(sqlCheck)
	st = opened
	if st != nil {
		defer st.Close()
	}

	binCheck, binOK := checkMihomoBin(ctx, paths.MihomoBin)
	report.add(binCheck)

	report.add(checkConfigFile(ctx, paths, validator, binOK))

	report.add(checkSecurityBoundaries(paths.ConfigPath))

	report.add(checkUnixSocket(ctx, paths, controller))

	report.add(checkCertificates(ctx, st, now))

	return report
}

type DoctorCache struct {
	ConfigSize     int64
	ConfigModUnix  int64
	ConfigCheck    DoctorCheck
	HasConfigCheck bool
	BinPath        string
	BinSize        int64
	BinModUnix     int64
	BinCheck       DoctorCheck
	BinOK          bool
	HasBinCheck    bool
	LastIntegrity  time.Time
	IntegrityCheck DoctorCheck
}

func RunDoctorReuse(
	ctx context.Context,
	paths config.Paths,
	st *store.Store,
	validator mihomo.Validator,
	controller mihomo.Controller,
	cache *DoctorCache,
	now time.Time,
) DoctorReport {
	var report DoctorReport
	report.add(checkDataDir(paths.DataDir))

	const integrityInterval = 24 * time.Hour
	if cache != nil && !cache.LastIntegrity.IsZero() && now.Sub(cache.LastIntegrity) < integrityInterval {
		report.add(cache.IntegrityCheck)
	} else {
		chk := checkSQLiteWithStore(ctx, paths.DBPath, st)
		if cache != nil && chk.Status == DoctorOK {
			cache.LastIntegrity = now
			cache.IntegrityCheck = chk
		}
		report.add(chk)
	}

	var binCheck DoctorCheck
	var binOK bool
	binStat, binStatErr := os.Stat(paths.MihomoBin)
	if cache != nil && cache.HasBinCheck && binStatErr == nil &&
		cache.BinPath == paths.MihomoBin &&
		cache.BinSize == binStat.Size() &&
		cache.BinModUnix == binStat.ModTime().UnixNano() {
		binCheck, binOK = cache.BinCheck, cache.BinOK
	} else {
		binCheck, binOK = checkMihomoBin(ctx, paths.MihomoBin)
		if cache != nil && binStatErr == nil && binCheck.Status == DoctorOK {
			cache.BinPath = paths.MihomoBin
			cache.BinSize = binStat.Size()
			cache.BinModUnix = binStat.ModTime().UnixNano()
			cache.BinCheck = binCheck
			cache.BinOK = binOK
			cache.HasBinCheck = true
		}
	}
	report.add(binCheck)

	var cfgCheck DoctorCheck
	cfgStat, cfgStatErr := os.Stat(paths.ConfigPath)
	if cache != nil && cache.HasConfigCheck && cfgStatErr == nil &&
		cache.ConfigSize == cfgStat.Size() &&
		cache.ConfigModUnix == cfgStat.ModTime().UnixNano() {
		cfgCheck = cache.ConfigCheck
	} else {
		cfgCheck = checkConfigFile(ctx, paths, validator, binOK)
		if cache != nil && cfgStatErr == nil && cfgCheck.Status == DoctorOK {
			cache.ConfigSize = cfgStat.Size()
			cache.ConfigModUnix = cfgStat.ModTime().UnixNano()
			cache.ConfigCheck = cfgCheck
			cache.HasConfigCheck = true
		}
	}
	report.add(cfgCheck)

	report.add(checkSecurityBoundaries(paths.ConfigPath))
	report.add(checkUnixSocket(ctx, paths, controller))
	report.add(checkCertificatesMeta(ctx, st, now))
	return report
}

func checkSQLiteWithStore(ctx context.Context, dbPath string, st *store.Store) DoctorCheck {
	if _, err := os.Stat(dbPath); err != nil {
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("database %s not found", dbPath),
			Hint:    "start m-ui serve to initialize or restore from a backup with m-ui restore",
		}
	}
	if st == nil {
		chk, opened := checkSQLite(ctx, dbPath)
		if opened != nil {
			_ = opened.Close()
		}
		return chk
	}
	if err := st.IntegrityCheck(ctx); err != nil {
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("integrity_check failed: %v", err),
			Hint:    "restore from a healthy backup using m-ui restore --file <backup.db>",
		}
	}
	versions, err := st.SchemaVersions(ctx)
	if err != nil {
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("cannot read schema_migrations: %v", err),
			Hint:    "ensure the database belongs to m-ui",
		}
	}
	latest := "none"
	if len(versions) > 0 {
		latest = versions[len(versions)-1]
	}
	return DoctorCheck{
		Name:    "sqlite",
		Status:  DoctorOK,
		Message: fmt.Sprintf("integrity ok (%d migrations, latest %s)", len(versions), latest),
	}
}

func checkDataDir(dir string) DoctorCheck {
	info, err := os.Stat(dir)
	if err != nil {
		return DoctorCheck{
			Name:    "data_dir",
			Status:  DoctorFail,
			Message: fmt.Sprintf("data directory %s is not accessible: %v", dir, err),
			Hint:    "create the directory or check --data-dir and permissions",
		}
	}
	if !info.IsDir() {
		return DoctorCheck{
			Name:    "data_dir",
			Status:  DoctorFail,
			Message: fmt.Sprintf("%s is not a directory", dir),
			Hint:    "point --data-dir to a directory",
		}
	}
	probe, err := os.CreateTemp(dir, ".doctor-write-*")
	if err != nil {
		return DoctorCheck{
			Name:    "data_dir",
			Status:  DoctorFail,
			Message: fmt.Sprintf("data directory %s is not writable: %v", dir, err),
			Hint:    "grant write permissions to the m-ui user",
		}
	}
	probePath := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probePath)

	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return DoctorCheck{
			Name:    "data_dir",
			Status:  DoctorWarn,
			Message: fmt.Sprintf("data directory %s is writable but has permissive mode %04o", dir, mode),
			Hint:    fmt.Sprintf("restrict permissions with chmod 0700 %s", dir),
		}
	}
	return DoctorCheck{
		Name:    "data_dir",
		Status:  DoctorOK,
		Message: fmt.Sprintf("%s is writable (mode %04o)", dir, mode),
	}
}

func checkSQLite(ctx context.Context, dbPath string) (DoctorCheck, *store.Store) {
	if _, err := os.Stat(dbPath); err != nil {
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("database %s not found", dbPath),
			Hint:    "start m-ui serve to initialize or restore from a backup with m-ui restore",
		}, nil
	}
	if err := store.CheckSQLiteHeader(dbPath); err != nil {
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("database header invalid: %v", err),
			Hint:    "restore from a verified backup using m-ui restore --file <backup.db>",
		}, nil
	}
	st, err := store.OpenReadOnly(ctx, dbPath)
	if err != nil {
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("cannot open database: %v", err),
			Hint:    "check file permissions and database health",
		}, nil
	}
	if err := st.IntegrityCheck(ctx); err != nil {
		_ = st.Close()
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("integrity_check failed: %v", err),
			Hint:    "restore from a healthy backup using m-ui restore --file <backup.db>",
		}, nil
	}
	versions, err := st.SchemaVersions(ctx)
	if err != nil {
		_ = st.Close()
		return DoctorCheck{
			Name:    "sqlite",
			Status:  DoctorFail,
			Message: fmt.Sprintf("cannot read schema_migrations: %v", err),
			Hint:    "ensure the database belongs to m-ui",
		}, nil
	}
	latest := "none"
	if len(versions) > 0 {
		latest = versions[len(versions)-1]
	}
	return DoctorCheck{
		Name:    "sqlite",
		Status:  DoctorOK,
		Message: fmt.Sprintf("integrity ok (%d migrations, latest %s)", len(versions), latest),
	}, st
}

func checkMihomoBin(ctx context.Context, bin string) (DoctorCheck, bool) {
	if strings.TrimSpace(bin) == "" {
		return DoctorCheck{
			Name:    "mihomo_bin",
			Status:  DoctorFail,
			Message: "mihomo binary path could not be resolved",
			Hint:    "pass --mihomo-bin /var/lib/m-ui/bin/mihomo or install mihomo in PATH",
		}, false
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return DoctorCheck{
			Name:    "mihomo_bin",
			Status:  DoctorFail,
			Message: fmt.Sprintf("mihomo binary %q not found", bin),
			Hint:    "install Mihomo Meta or pass --mihomo-bin /path/to/mihomo",
		}, false
	}
	cmd := exec.CommandContext(ctx, resolved, "-v")
	out, err := cmd.CombinedOutput()
	firstLine := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
		firstLine = strings.TrimSpace(firstLine[:idx])
	}
	if err != nil {
		return DoctorCheck{
			Name:    "mihomo_bin",
			Status:  DoctorFail,
			Message: fmt.Sprintf("failed to execute %s -v: %v", resolved, err),
			Hint:    "verify the binary architecture and executable permissions",
		}, false
	}
	lower := strings.ToLower(firstLine)
	if !strings.Contains(lower, "mihomo") && !strings.Contains(lower, "meta") {
		return DoctorCheck{
			Name:    "mihomo_bin",
			Status:  DoctorWarn,
			Message: fmt.Sprintf("%s reported unrecognized version: %s", resolved, firstLine),
			Hint:    "m-ui requires Mihomo (Meta) core",
		}, true
	}
	return DoctorCheck{
		Name:    "mihomo_bin",
		Status:  DoctorOK,
		Message: fmt.Sprintf("%s (%s)", resolved, firstLine),
	}, true
}

func checkConfigFile(ctx context.Context, paths config.Paths, validator mihomo.Validator, binOK bool) DoctorCheck {
	if _, err := os.Stat(paths.ConfigPath); err != nil {
		return DoctorCheck{
			Name:    "config_yaml",
			Status:  DoctorFail,
			Message: fmt.Sprintf("config file %s not found", paths.ConfigPath),
			Hint:    "start m-ui serve to generate config.yaml",
		}
	}
	if validator == nil {
		return DoctorCheck{
			Name:    "config_yaml",
			Status:  DoctorWarn,
			Message: "config validator unavailable",
		}
	}
	if !binOK {
		return DoctorCheck{
			Name:    "config_yaml",
			Status:  DoctorFail,
			Message: "cannot validate config.yaml because mihomo binary is missing",
			Hint:    "install Mihomo or pass --mihomo-bin",
		}
	}
	if err := validator.TestConfig(ctx, paths.ConfigPath, paths.MihomoDir, paths.SafePaths()); err != nil {
		return DoctorCheck{
			Name:    "config_yaml",
			Status:  DoctorFail,
			Message: fmt.Sprintf("mihomo -t failed: %v", err),
			Hint:    "inspect config.yaml or re-apply configuration from the panel",
		}
	}
	return DoctorCheck{
		Name:    "config_yaml",
		Status:  DoctorOK,
		Message: "mihomo -t passed",
	}
}

func checkSecurityBoundaries(configPath string) DoctorCheck {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return DoctorCheck{
			Name:    "security_boundaries",
			Status:  DoctorFail,
			Message: fmt.Sprintf("cannot read %s: %v", configPath, err),
			Hint:    "start m-ui serve to generate config.yaml",
		}
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return DoctorCheck{
			Name:    "security_boundaries",
			Status:  DoctorFail,
			Message: fmt.Sprintf("cannot parse config.yaml: %v", err),
			Hint:    "inspect config.yaml syntax",
		}
	}

	var issues []string
	if allowLAN, ok := raw["allow-lan"].(bool); ok && allowLAN {
		issues = append(issues, "allow-lan is true (must be false)")
	}
	if extCtrl, ok := raw["external-controller"].(string); ok && strings.TrimSpace(extCtrl) != "" {
		issues = append(issues, fmt.Sprintf("TCP external-controller is enabled (%s)", extCtrl))
	}
	if len(issues) > 0 {
		return DoctorCheck{
			Name:    "security_boundaries",
			Status:  DoctorFail,
			Message: strings.Join(issues, "; "),
			Hint:    "re-apply configuration from m-ui to restore allow-lan=false and Unix-socket-only control",
		}
	}
	unixCtrl, _ := raw["external-controller-unix"].(string)
	if strings.TrimSpace(unixCtrl) == "" {
		return DoctorCheck{
			Name:    "security_boundaries",
			Status:  DoctorWarn,
			Message: "allow-lan is false and no TCP controller is set, but external-controller-unix is empty",
			Hint:    "re-apply configuration from m-ui",
		}
	}
	return DoctorCheck{
		Name:    "security_boundaries",
		Status:  DoctorOK,
		Message: "allow-lan=false, no TCP controller, Unix socket control active",
	}
}

func checkUnixSocket(ctx context.Context, paths config.Paths, controller mihomo.Controller) DoctorCheck {
	dirInfo, err := os.Stat(paths.SocketDir)
	if err != nil {
		return DoctorCheck{
			Name:    "unix_socket",
			Status:  DoctorFail,
			Message: fmt.Sprintf("socket directory %s not accessible: %v", paths.SocketDir, err),
			Hint:    "start m-ui serve or verify --socket-dir",
		}
	}
	dirMode := dirInfo.Mode().Perm()

	sockInfo, err := os.Stat(paths.SocketPath)
	if err != nil {
		return DoctorCheck{
			Name:    "unix_socket",
			Status:  DoctorFail,
			Message: fmt.Sprintf("unix socket %s not found", paths.SocketPath),
			Hint:    "ensure m-ui serve is running",
		}
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		return DoctorCheck{
			Name:    "unix_socket",
			Status:  DoctorFail,
			Message: fmt.Sprintf("%s exists but is not a Unix socket", paths.SocketPath),
			Hint:    "remove stale file and restart m-ui",
		}
	}
	sockMode := sockInfo.Mode().Perm()

	if controller == nil {
		return DoctorCheck{
			Name:    "unix_socket",
			Status:  DoctorFail,
			Message: "controller client not configured",
		}
	}
	ver, err := controller.Version(ctx)
	if err != nil {
		return DoctorCheck{
			Name:    "unix_socket",
			Status:  DoctorFail,
			Message: fmt.Sprintf("cannot reach Mihomo over %s: %v", paths.SocketPath, err),
			Hint:    "ensure m-ui serve is running and permissions allow access",
		}
	}
	if dirMode&0o077 != 0 || sockMode&0o077 != 0 {
		return DoctorCheck{
			Name:    "unix_socket",
			Status:  DoctorWarn,
			Message: fmt.Sprintf("reachable (%s, meta=%t) but permissions are permissive (dir=%04o, sock=%04o)", ver.Version, ver.Meta, dirMode, sockMode),
			Hint:    "enforce 0700 on socket dir and 0600 on socket file",
		}
	}
	return DoctorCheck{
		Name:    "unix_socket",
		Status:  DoctorOK,
		Message: fmt.Sprintf("reachable (%s, meta=%t, dir=%04o, sock=%04o)", ver.Version, ver.Meta, dirMode, sockMode),
	}
}

func checkCertificates(ctx context.Context, st *store.Store, now time.Time) DoctorCheck {
	return checkCertificatesMeta(ctx, st, now)
}

func checkCertificatesMeta(ctx context.Context, st *store.Store, now time.Time) DoctorCheck {
	if st == nil {
		return DoctorCheck{
			Name:    "certificates",
			Status:  DoctorWarn,
			Message: "skipped because SQLite database could not be opened",
		}
	}
	certs, err := st.ListCertificateMeta(ctx)
	if err != nil {
		return DoctorCheck{
			Name:    "certificates",
			Status:  DoctorWarn,
			Message: fmt.Sprintf("failed to inspect certificates: %v", err),
		}
	}
	if len(certs) == 0 {
		return DoctorCheck{
			Name:    "certificates",
			Status:  DoctorOK,
			Message: "no certificates stored",
		}
	}

	const warnWindow = 30 * 24 * time.Hour
	nowUnix := now.Unix()
	warnCutoff := now.Add(warnWindow).Unix()
	var expired []string
	var expiring []string
	for _, c := range certs {
		if c.ExpiresAt <= nowUnix {
			expired = append(expired, c.Name)
		} else if c.ExpiresAt <= warnCutoff {
			days := int((c.ExpiresAt - nowUnix) / 86400)
			if days < 0 {
				days = 0
			}
			expiring = append(expiring, fmt.Sprintf("%s (%dd)", c.Name, days))
		}
	}
	if len(expired) > 0 || len(expiring) > 0 {
		parts := []string{}
		if len(expired) > 0 {
			parts = append(parts, "expired: "+strings.Join(expired, ", "))
		}
		if len(expiring) > 0 {
			parts = append(parts, "expiring soon: "+strings.Join(expiring, ", "))
		}
		return DoctorCheck{
			Name:    "certificates",
			Status:  DoctorWarn,
			Message: strings.Join(parts, "; "),
			Hint:    "rotate expiring or expired certificates in the Certificates tab",
		}
	}
	return DoctorCheck{
		Name:    "certificates",
		Status:  DoctorOK,
		Message: fmt.Sprintf("all %d certificate(s) valid (>30 days remaining)", len(certs)),
	}
}
