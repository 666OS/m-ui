package config

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultDataDir   = "/var/lib/m-ui"
	DefaultSocketDir = "/run/m-ui"
	DefaultMihomoBin = "mihomo"
)

type Paths struct {
	DataDir       string
	MihomoDir     string
	CertsDir      string
	BackupsDir    string
	ConfigPath    string
	BackupPath    string
	TempPath      string
	MihomoLogPath string
	DBPath        string
	SocketDir       string
	SocketPath      string
	AdminSocketPath string
	MihomoBin       string
}

func DefaultPaths(dataDir, socketDir, mihomoBin string) Paths {
	if dataDir == "" {
		dataDir = DefaultDataDir
	}
	if socketDir == "" {
		socketDir = DefaultSocketDir
	}
	if mihomoBin == "" {
		mihomoBin = DefaultMihomoBin
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	if abs, err := filepath.Abs(socketDir); err == nil {
		socketDir = abs
	}

	mihomoDir := filepath.Join(dataDir, "mihomo")
	return Paths{
		DataDir:       dataDir,
		MihomoDir:     mihomoDir,
		CertsDir:      filepath.Join(dataDir, "certs"),
		BackupsDir:    filepath.Join(dataDir, "backups"),
		ConfigPath:    filepath.Join(mihomoDir, "config.yaml"),
		BackupPath:    filepath.Join(mihomoDir, "config.yaml.prev"),
		TempPath:      filepath.Join(mihomoDir, "config.yaml.tmp"),
		MihomoLogPath: filepath.Join(mihomoDir, "mihomo.log"),
		DBPath:        filepath.Join(dataDir, "m-ui.db"),
		SocketDir:       socketDir,
		SocketPath:      filepath.Join(socketDir, "mihomo.sock"),
		AdminSocketPath: filepath.Join(socketDir, "m-ui.sock"),
		MihomoBin:       mihomoBin,
	}
}

func (p Paths) SafePaths() string {
	return strings.Join([]string{p.MihomoDir, p.CertsDir}, string(os.PathListSeparator))
}

func (p Paths) EnsureDirs() error {
	for _, dir := range []string{p.DataDir, p.MihomoDir, p.CertsDir, p.BackupsDir, p.SocketDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}
