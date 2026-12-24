package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type SystemConfig struct {
	Runtime protocol.RuntimeConfig `json:"runtime"`
	DNS     protocol.DNSConfig     `json:"dns"`
	Sniffer protocol.SnifferConfig `json:"sniffer"`
}

type RenderedConfig struct {
	YAML      string `json:"yaml"`
	SHA256    string `json:"sha256"`
	UpdatedAt int64  `json:"updated_at"`
}

type ValidateSystemConfigInput struct {
	LogLevel string                 `json:"log_level"`
	IPv6     bool                   `json:"ipv6"`
	Runtime  protocol.RuntimeConfig `json:"runtime"`
	DNS      protocol.DNSConfig     `json:"dns"`
	Sniffer  protocol.SnifferConfig `json:"sniffer"`
}

func loadSystemConfig(ctx context.Context, st *store.Store) (SystemConfig, error) {
	runtimeCfg := protocol.DefaultRuntimeConfig()
	if raw, ok, err := st.GetSetting(ctx, store.SettingRuntimeJSON); err != nil {
		return SystemConfig{}, err
	} else if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &runtimeCfg); err != nil {
			return SystemConfig{}, errs.New(
				errs.CodeInvalidConfig,
				"stored runtime_json is invalid JSON",
				"fix or clear runtime_json in settings",
				err,
			)
		}
		runtimeCfg, err = protocol.NormalizeAndValidateRuntime(runtimeCfg)
		if err != nil {
			return SystemConfig{}, err
		}
	}

	dnsCfg := protocol.DefaultDNSConfig()
	if raw, ok, err := st.GetSetting(ctx, store.SettingDNSJSON); err != nil {
		return SystemConfig{}, err
	} else if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &dnsCfg); err != nil {
			return SystemConfig{}, errs.New(
				errs.CodeInvalidConfig,
				"stored dns_json is invalid JSON",
				"fix or clear dns_json in settings",
				err,
			)
		}
		dnsCfg, err = protocol.NormalizeAndValidateDNS(dnsCfg)
		if err != nil {
			return SystemConfig{}, err
		}
	}

	snifferCfg := protocol.DefaultSnifferConfig()
	if raw, ok, err := st.GetSetting(ctx, store.SettingSnifferJSON); err != nil {
		return SystemConfig{}, err
	} else if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &snifferCfg); err != nil {
			return SystemConfig{}, errs.New(
				errs.CodeInvalidConfig,
				"stored sniffer_json is invalid JSON",
				"fix or clear sniffer_json in settings",
				err,
			)
		}
		snifferCfg, err = protocol.NormalizeAndValidateSniffer(snifferCfg)
		if err != nil {
			return SystemConfig{}, err
		}
	}

	return SystemConfig{
		Runtime: runtimeCfg,
		DNS:     dnsCfg,
		Sniffer: snifferCfg,
	}, nil
}

func (a *App) GetSystemConfig(ctx context.Context) (SystemConfig, error) {
	return loadSystemConfig(ctx, a.store)
}

func (a *App) UpdateSystemConfig(ctx context.Context, input SystemConfig) (SystemConfig, error) {
	normRuntime, err := protocol.NormalizeAndValidateRuntime(input.Runtime)
	if err != nil {
		return SystemConfig{}, err
	}
	normDNS, err := protocol.NormalizeAndValidateDNS(input.DNS)
	if err != nil {
		return SystemConfig{}, err
	}
	normSniffer, err := protocol.NormalizeAndValidateSniffer(input.Sniffer)
	if err != nil {
		return SystemConfig{}, err
	}

	runtimeBytes, err := json.Marshal(normRuntime)
	if err != nil {
		return SystemConfig{}, errs.New(errs.CodeInvalidConfig, "failed to encode runtime config", "retry save", err)
	}
	dnsBytes, err := json.Marshal(normDNS)
	if err != nil {
		return SystemConfig{}, errs.New(errs.CodeInvalidConfig, "failed to encode dns config", "retry save", err)
	}
	snifferBytes, err := json.Marshal(normSniffer)
	if err != nil {
		return SystemConfig{}, errs.New(errs.CodeInvalidConfig, "failed to encode sniffer config", "retry save", err)
	}
	runtimeJSON := string(runtimeBytes)
	dnsJSON := string(dnsBytes)
	snifferJSON := string(snifferBytes)

	a.mu.Lock()
	defer a.mu.Unlock()

	curRuntime, curRuntimeOK, err := a.store.GetSetting(ctx, store.SettingRuntimeJSON)
	if err != nil {
		return SystemConfig{}, err
	}
	curDNS, curDNSOK, err := a.store.GetSetting(ctx, store.SettingDNSJSON)
	if err != nil {
		return SystemConfig{}, err
	}
	curSniffer, curSnifferOK, err := a.store.GetSetting(ctx, store.SettingSnifferJSON)
	if err != nil {
		return SystemConfig{}, err
	}

	rollback := []settingSnapshot{
		{key: store.SettingRuntimeJSON, val: curRuntime, exists: curRuntimeOK},
		{key: store.SettingDNSJSON, val: curDNS, exists: curDNSOK},
		{key: store.SettingSnifferJSON, val: curSniffer, exists: curSnifferOK},
	}

	if err := a.store.SetSettings(ctx, map[string]string{
		store.SettingRuntimeJSON: runtimeJSON,
		store.SettingDNSJSON:     dnsJSON,
		store.SettingSnifferJSON: snifferJSON,
	}); err != nil {
		return SystemConfig{}, err
	}

	if err := a.applyLocked(ctx, true); err != nil {
		if rbErr := a.restoreSettings(ctx, rollback); rbErr != nil {
			return SystemConfig{}, errs.New(
				errs.CodeConfigRollback,
				fmt.Sprintf("reload failed (%v) and system config rollback failed (%v)", err, rbErr),
				"inspect database settings and restart m-ui",
				err,
			)
		}
		return SystemConfig{}, err
	}

	return SystemConfig{
		Runtime: normRuntime,
		DNS:     normDNS,
		Sniffer: normSniffer,
	}, nil
}

func (a *App) GetRenderedConfig(_ context.Context) (RenderedConfig, error) {
	f, err := os.Open(a.paths.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return RenderedConfig{}, errs.New(
				errs.CodeNotFound,
				"active config.yaml not found",
				"apply configuration first to generate config.yaml",
				err,
			)
		}
		return RenderedConfig{}, errs.New(
			errs.CodeInvalidConfig,
			"failed to open active config.yaml",
			"check filesystem permissions",
			err,
		)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return RenderedConfig{}, errs.New(
			errs.CodeInvalidConfig,
			"failed to stat active config.yaml",
			"check filesystem permissions",
			err,
		)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return RenderedConfig{}, errs.New(
			errs.CodeInvalidConfig,
			"failed to read active config.yaml",
			"check filesystem permissions",
			err,
		)
	}
	sum := sha256.Sum256(data)
	return RenderedConfig{
		YAML:      string(data),
		SHA256:    hex.EncodeToString(sum[:]),
		UpdatedAt: info.ModTime().Unix(),
	}, nil
}

func (a *App) ValidateSystemConfig(ctx context.Context, input ValidateSystemConfigInput) (mihomo.ValidateResult, error) {
	logLevel, err := ValidateLogLevel(input.LogLevel)
	if err != nil {
		if appErr, ok := err.(*errs.AppError); ok {
			return mihomo.ValidateResult{Valid: false, Output: appErr.Message, Hint: appErr.Hint}, nil
		}
		return mihomo.ValidateResult{Valid: false, Output: err.Error()}, nil
	}
	normRuntime, err := protocol.NormalizeAndValidateRuntime(input.Runtime)
	if err != nil {
		if appErr, ok := err.(*errs.AppError); ok {
			return mihomo.ValidateResult{Valid: false, Output: appErr.Message, Hint: appErr.Hint}, nil
		}
		return mihomo.ValidateResult{Valid: false, Output: err.Error()}, nil
	}
	normDNS, err := protocol.NormalizeAndValidateDNS(input.DNS)
	if err != nil {
		if appErr, ok := err.(*errs.AppError); ok {
			return mihomo.ValidateResult{Valid: false, Output: appErr.Message, Hint: appErr.Hint}, nil
		}
		return mihomo.ValidateResult{Valid: false, Output: err.Error()}, nil
	}
	normSniffer, err := protocol.NormalizeAndValidateSniffer(input.Sniffer)
	if err != nil {
		if appErr, ok := err.(*errs.AppError); ok {
			return mihomo.ValidateResult{Valid: false, Output: appErr.Message, Hint: appErr.Hint}, nil
		}
		return mihomo.ValidateResult{Valid: false, Output: err.Error()}, nil
	}

	if a.pipeline == nil {
		return mihomo.ValidateResult{}, errs.New(
			errs.CodeMihomoUnavailable,
			"mihomo validation pipeline is unavailable",
			"ensure m-ui was started with a valid mihomo binary",
			nil,
		)
	}

	spec, err := a.inbounds.BuildConfigSpecWithSystem(ctx, logLevel, input.IPv6, SystemConfig{
		Runtime: normRuntime,
		DNS:     normDNS,
		Sniffer: normSniffer,
	})
	if err != nil {
		return mihomo.ValidateResult{}, err
	}
	return a.pipeline.ValidateSpec(ctx, spec)
}
