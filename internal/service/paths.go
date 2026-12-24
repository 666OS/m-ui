package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/store"
)

const DefaultSubPath = "/sub/"

var pathSegmentRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type PanelPaths struct {
	WebPath   string `json:"web_path"`
	SubPath   string `json:"sub_path"`
	PublicURL string `json:"public_url,omitempty"`
}

func randomHexPath() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "/" + hex.EncodeToString(b) + "/", nil
}

func GenerateRandomWebPath() (string, error) {
	return randomHexPath()
}

func GenerateRandomSubPath() (string, error) {
	return randomHexPath()
}

func NormalizeBasePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "/")
	if trimmed == "" {
		return "", errs.New(errs.CodeValidationError, "path prefix cannot be empty or '/'", "use a safe prefix like /panel/ or /sub/", nil)
	}
	segs := strings.Split(trimmed, "/")
	for _, seg := range segs {
		if !pathSegmentRe.MatchString(seg) {
			return "", errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("invalid path segment %q in %q", seg, raw),
				"use only letters, digits, underscores, and hyphens",
				nil,
			)
		}
	}
	return "/" + strings.Join(segs, "/") + "/", nil
}

func ValidatePanelPaths(webPath, subPath, publicURL string) (PanelPaths, error) {
	wp, err := NormalizeBasePath(webPath)
	if err != nil {
		return PanelPaths{}, errs.New(errs.CodeValidationError, "invalid web_path: "+err.Error(), "use a non-root prefix like /a1b2c3d4/", err)
	}
	sp, err := NormalizeBasePath(subPath)
	if err != nil {
		return PanelPaths{}, errs.New(errs.CodeValidationError, "invalid sub_path: "+err.Error(), "use a non-root prefix like /sub/", err)
	}
	if wp == sp || strings.HasPrefix(wp, sp) || strings.HasPrefix(sp, wp) {
		return PanelPaths{}, errs.New(
			errs.CodeConflict,
			fmt.Sprintf("web_path %q and sub_path %q must not overlap or nest", wp, sp),
			"choose disjoint prefixes for web_path and sub_path",
			nil,
		)
	}
	pub := strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if pub != "" {
		for _, r := range pub {
			if r <= 0x20 || r == 0x7f {
				return PanelPaths{}, errs.New(
					errs.CodeValidationError,
					fmt.Sprintf("invalid public_url %q: contains whitespace or control character", publicURL),
					"use a clean http:// or https:// origin URL (e.g. https://sub.example.com)",
					nil,
				)
			}
		}
		u, err := url.Parse(pub)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return PanelPaths{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("invalid public_url %q", publicURL),
				"use a valid http:// or https:// base URL (e.g. https://sub.example.com)",
				err,
			)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return PanelPaths{}, errs.New(
				errs.CodeValidationError,
				fmt.Sprintf("invalid public_url %q: userinfo, query, and fragment are not allowed", publicURL),
				"use a clean base URL like https://sub.example.com",
				nil,
			)
		}
	}
	return PanelPaths{
		WebPath:   wp,
		SubPath:   sp,
		PublicURL: pub,
	}, nil
}

func (a *App) EnsurePanelPaths(ctx context.Context) (PanelPaths, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	wp, wpOK, err := a.store.GetSetting(ctx, store.SettingWebPath)
	if err != nil {
		return PanelPaths{}, err
	}
	sp, spOK, err := a.store.GetSetting(ctx, store.SettingSubPath)
	if err != nil {
		return PanelPaths{}, err
	}
	pub, _, err := a.store.GetSetting(ctx, store.SettingPublicURL)
	if err != nil {
		return PanelPaths{}, err
	}

	if !spOK || strings.TrimSpace(sp) == "" {
		sp = DefaultSubPath
		if err := a.store.SetSetting(ctx, store.SettingSubPath, sp); err != nil {
			return PanelPaths{}, err
		}
	}
	if !wpOK || strings.TrimSpace(wp) == "" {
		for {
			cand, err := GenerateRandomWebPath()
			if err != nil {
				return PanelPaths{}, errs.New(errs.CodeStoreError, "failed to generate random web_path", "retry startup", err)
			}
			if _, vErr := ValidatePanelPaths(cand, sp, pub); vErr == nil {
				wp = cand
				break
			}
		}
		if err := a.store.SetSetting(ctx, store.SettingWebPath, wp); err != nil {
			return PanelPaths{}, err
		}
	}
	return ValidatePanelPaths(wp, sp, pub)
}

func (a *App) GetPanelPaths(ctx context.Context) (PanelPaths, error) {
	wp, _, err := a.store.GetSetting(ctx, store.SettingWebPath)
	if err != nil {
		return PanelPaths{}, err
	}
	sp, _, err := a.store.GetSetting(ctx, store.SettingSubPath)
	if err != nil {
		return PanelPaths{}, err
	}
	pub, _, err := a.store.GetSetting(ctx, store.SettingPublicURL)
	if err != nil {
		return PanelPaths{}, err
	}
	return PanelPaths{
		WebPath:   wp,
		SubPath:   sp,
		PublicURL: pub,
	}, nil
}

func (a *App) SetPanelPaths(ctx context.Context, next PanelPaths) (PanelPaths, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	norm, err := ValidatePanelPaths(next.WebPath, next.SubPath, next.PublicURL)
	if err != nil {
		return PanelPaths{}, err
	}
	if err := a.store.SetSetting(ctx, store.SettingWebPath, norm.WebPath); err != nil {
		return PanelPaths{}, err
	}
	if err := a.store.SetSetting(ctx, store.SettingSubPath, norm.SubPath); err != nil {
		return PanelPaths{}, err
	}
	if err := a.store.SetSetting(ctx, store.SettingPublicURL, norm.PublicURL); err != nil {
		return PanelPaths{}, err
	}
	return norm, nil
}
