package mihomo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
)

const (
	MaxValidateOutputBytes = 16 * 1024
	ValidateTimeout        = 10 * time.Second
)

type Validator interface {
	TestConfig(ctx context.Context, configPath, homeDir, safePaths string) error
}

type OutputValidator interface {
	TestConfigOutput(ctx context.Context, configPath, homeDir, safePaths string) (string, error)
}

type ValidateResult struct {
	Valid  bool   `json:"valid"`
	SHA256 string `json:"sha256"`
	Output string `json:"output"`
	Hint   string `json:"hint,omitempty"`
}

func truncateOutput(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const marker = "\n... (output truncated)"
	keep := maxBytes - len(marker)
	if keep < 0 {
		keep = 0
	}
	return s[:keep] + marker
}

type ExecValidator struct {
	bin string
}

func NewExecValidator(bin string) *ExecValidator {
	return &ExecValidator{bin: bin}
}

func (v *ExecValidator) TestConfigOutput(ctx context.Context, configPath, homeDir, safePaths string) (string, error) {
	if _, err := exec.LookPath(v.bin); err != nil {
		return "", errs.New(
			errs.CodeMihomoNotFound,
			fmt.Sprintf("mihomo binary %q not found", v.bin),
			"install mihomo or pass --mihomo-bin /path/to/mihomo",
			err,
		)
	}

	cmd := exec.CommandContext(ctx, v.bin, "-t", "-f", configPath, "-d", homeDir)
	cmd.Env = append(os.Environ(), "SAFE_PATHS="+safePaths)
	out, err := cmd.CombinedOutput()
	output := truncateOutput(strings.TrimSpace(string(out)), MaxValidateOutputBytes)
	if err != nil {
		return output, errs.New(
			errs.CodeConfigTestFailed,
			fmt.Sprintf("mihomo -t validation failed: %s", output),
			"fix the invalid configuration; active runtime was not modified",
			err,
		)
	}
	return output, nil
}

func (v *ExecValidator) TestConfig(ctx context.Context, configPath, homeDir, safePaths string) error {
	_, err := v.TestConfigOutput(ctx, configPath, homeDir, safePaths)
	return err
}

type ApplyResult struct {
	Hash    string
	Skipped bool
}

type Pipeline struct {
	mu         sync.Mutex
	validateMu sync.Mutex
	paths      config.Paths
	validator  Validator
	controller Controller
	lastHash   string
}

func NewPipeline(paths config.Paths, validator Validator, controller Controller) *Pipeline {
	return &Pipeline{
		paths:      paths,
		validator:  validator,
		controller: controller,
	}
}

func (p *Pipeline) LastHash() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastHash
}

func (p *Pipeline) ApplySpec(ctx context.Context, spec ConfigSpec, reload bool) (ApplyResult, error) {
	data, hash, err := RenderConfig(spec)
	if err != nil {
		return ApplyResult{}, err
	}
	return p.applyBytes(ctx, data, hash, reload)
}

func (p *Pipeline) ValidateSpec(ctx context.Context, spec ConfigSpec) (ValidateResult, error) {
	data, hash, err := RenderConfig(spec)
	if err != nil {
		return ValidateResult{}, err
	}

	p.validateMu.Lock()
	defer p.validateMu.Unlock()

	if err := ctx.Err(); err != nil {
		return ValidateResult{}, err
	}
	if err := p.paths.EnsureDirs(); err != nil {
		return ValidateResult{}, errs.New(errs.CodePermissionDenied, "failed to prepare m-ui directories", "check filesystem ownership and permissions", err)
	}

	tmpFile, err := os.CreateTemp(p.paths.MihomoDir, ".validate-*.yaml")
	if err != nil {
		return ValidateResult{}, errs.New(errs.CodeInvalidConfig, "failed to create temporary validation file", "check disk space and directory permissions", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return ValidateResult{}, errs.New(errs.CodeInvalidConfig, "failed to set permissions on temporary validation file", "check directory permissions", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return ValidateResult{}, errs.New(errs.CodeInvalidConfig, "failed to write temporary validation file", "check disk space and directory permissions", err)
	}
	if err := tmpFile.Close(); err != nil {
		return ValidateResult{}, errs.New(errs.CodeInvalidConfig, "failed to close temporary validation file", "check disk space and directory permissions", err)
	}

	testCtx, cancel := context.WithTimeout(ctx, ValidateTimeout)
	defer cancel()

	var output string
	var testErr error
	if ov, ok := p.validator.(OutputValidator); ok {
		output, testErr = ov.TestConfigOutput(testCtx, tmpPath, p.paths.MihomoDir, p.paths.SafePaths())
	} else {
		testErr = p.validator.TestConfig(testCtx, tmpPath, p.paths.MihomoDir, p.paths.SafePaths())
		if testErr != nil {
			output = truncateOutput(testErr.Error(), MaxValidateOutputBytes)
		}
	}

	if testErr != nil {
		hint := "fix the invalid configuration; active runtime was not modified"
		var appErr *errs.AppError
		if errors.As(testErr, &appErr) {
			if appErr.Code == errs.CodeMihomoNotFound {
				return ValidateResult{}, testErr
			}
			if appErr.Hint != "" {
				hint = appErr.Hint
			}
			if output == "" {
				output = truncateOutput(appErr.Message, MaxValidateOutputBytes)
			}
		}
		if output == "" {
			output = truncateOutput(testErr.Error(), MaxValidateOutputBytes)
		}
		return ValidateResult{
			Valid:  false,
			SHA256: hash,
			Output: output,
			Hint:   hint,
		}, nil
	}

	if output == "" {
		output = "mihomo -t passed"
	}
	return ValidateResult{
		Valid:  true,
		SHA256: hash,
		Output: output,
	}, nil
}

func (p *Pipeline) ApplyRaw(ctx context.Context, data []byte, reload bool) (ApplyResult, error) {
	sum := sha256.Sum256(data)
	return p.applyBytes(ctx, data, hex.EncodeToString(sum[:]), reload)
}

func (p *Pipeline) applyBytes(ctx context.Context, data []byte, hash string, reload bool) (ApplyResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.paths.EnsureDirs(); err != nil {
		return ApplyResult{}, errs.New(errs.CodePermissionDenied, "failed to prepare m-ui directories", "check filesystem ownership and permissions", err)
	}

	if p.lastHash == "" {
		if existing, err := os.ReadFile(p.paths.ConfigPath); err == nil {
			sum := sha256.Sum256(existing)
			p.lastHash = hex.EncodeToString(sum[:])
		}
	}

	if p.lastHash == hash {
		if existing, err := os.ReadFile(p.paths.ConfigPath); err == nil && bytes.Equal(existing, data) {
			return ApplyResult{Hash: hash, Skipped: true}, nil
		}
	}

	if err := os.WriteFile(p.paths.TempPath, data, 0o600); err != nil {
		return ApplyResult{}, errs.New(errs.CodeInvalidConfig, "failed to write temporary config file", "check disk space and directory permissions", err)
	}

	if err := p.validator.TestConfig(ctx, p.paths.TempPath, p.paths.MihomoDir, p.paths.SafePaths()); err != nil {
		_ = os.Remove(p.paths.TempPath)
		return ApplyResult{}, err
	}

	hadPrev := false
	if existing, err := os.ReadFile(p.paths.ConfigPath); err == nil {
		if err := os.WriteFile(p.paths.BackupPath, existing, 0o600); err != nil {
			_ = os.Remove(p.paths.TempPath)
			return ApplyResult{}, errs.New(errs.CodeInvalidConfig, "failed to write config backup", "check disk space and permissions", err)
		}
		hadPrev = true
	}

	if err := os.Rename(p.paths.TempPath, p.paths.ConfigPath); err != nil {
		_ = os.Remove(p.paths.TempPath)
		return ApplyResult{}, errs.New(errs.CodeInvalidConfig, "failed to atomically replace config.yaml", "check directory permissions on mihomo dir", err)
	}

	if reload {
		reloadErr := p.controller.ReloadConfig(ctx, p.paths.ConfigPath)
		if reloadErr == nil {
			_, reloadErr = p.controller.Version(ctx)
		}
		if reloadErr != nil {
			rbErr := p.rollback(ctx, hadPrev)
			if rbErr != nil {
				return ApplyResult{}, errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and rollback failed (%v)", reloadErr, rbErr),
					"inspect config.yaml.prev and restart m-ui service",
					reloadErr,
				)
			}
			return ApplyResult{}, reloadErr
		}
	}

	p.lastHash = hash
	return ApplyResult{Hash: hash, Skipped: false}, nil
}

func (p *Pipeline) rollback(ctx context.Context, hadPrev bool) error {
	if !hadPrev {
		if err := os.Remove(p.paths.ConfigPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	prev, err := os.ReadFile(p.paths.BackupPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.paths.TempPath, prev, 0o600); err != nil {
		return err
	}
	if err := os.Rename(p.paths.TempPath, p.paths.ConfigPath); err != nil {
		_ = os.Remove(p.paths.TempPath)
		return err
	}

	if err := p.controller.ReloadConfig(ctx, p.paths.ConfigPath); err != nil {
		return err
	}
	sum := sha256.Sum256(prev)
	p.lastHash = hex.EncodeToString(sum[:])
	return nil
}
