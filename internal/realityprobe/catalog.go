package realityprobe

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

//go:embed targets.json
var embeddedCatalogJSON []byte

const supportedCatalogVersion = 1

type CatalogTarget struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Category   string `json:"category"`
	Note       string `json:"note"`
	ReviewedAt string `json:"reviewed_at"`
	Enabled    bool   `json:"enabled"`
}

type Catalog struct {
	Version    int             `json:"version"`
	ReviewedAt string          `json:"reviewed_at"`
	Source     string          `json:"source"`
	Targets    []CatalogTarget `json:"targets"`
}

func LoadCatalog() (Catalog, error) {
	return ParseCatalog(embeddedCatalogJSON)
}

func ParseCatalog(raw []byte) (Catalog, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var cat Catalog
	if err := dec.Decode(&cat); err != nil {
		return Catalog{}, fmt.Errorf("invalid reality target catalog: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Catalog{}, errors.New("reality target catalog must contain a single JSON object")
	}

	if cat.Version != supportedCatalogVersion {
		return Catalog{}, fmt.Errorf("unsupported reality target catalog version %d", cat.Version)
	}
	if _, err := time.Parse("2006-01-02", strings.TrimSpace(cat.ReviewedAt)); err != nil {
		return Catalog{}, fmt.Errorf("invalid catalog reviewed_at %q: %w", cat.ReviewedAt, err)
	}
	if strings.TrimSpace(cat.Source) == "" {
		return Catalog{}, errors.New("reality target catalog source is required")
	}
	if len(cat.Targets) == 0 {
		return Catalog{}, errors.New("reality target catalog must contain at least one target")
	}

	seen := make(map[string]struct{}, len(cat.Targets))
	enabledCount := 0
	for i, t := range cat.Targets {
		host := strings.TrimSpace(t.Host)
		if host == "" || host != strings.ToLower(host) {
			return Catalog{}, fmt.Errorf("target[%d] host must be non-empty lowercase hostname", i)
		}
		if strings.HasSuffix(host, ".") || strings.ContainsAny(host, "/:@?# ") {
			return Catalog{}, fmt.Errorf("target[%d] host %q contains invalid characters", i, host)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return Catalog{}, fmt.Errorf("target[%d] host %q must be a domain name, not an IP literal", i, host)
		}
		if !isValidDomain(host) {
			return Catalog{}, fmt.Errorf("target[%d] host %q is not a valid domain name", i, host)
		}
		if t.Port != 443 {
			return Catalog{}, fmt.Errorf("target[%d] port must be 443, got %d", i, t.Port)
		}
		if strings.TrimSpace(t.Category) == "" {
			return Catalog{}, fmt.Errorf("target[%d] category is required", i)
		}
		if _, err := time.Parse("2006-01-02", strings.TrimSpace(t.ReviewedAt)); err != nil {
			return Catalog{}, fmt.Errorf("target[%d] invalid reviewed_at %q: %w", i, t.ReviewedAt, err)
		}
		if _, dup := seen[host]; dup {
			return Catalog{}, fmt.Errorf("duplicate target host %q", host)
		}
		seen[host] = struct{}{}
		if t.Enabled {
			enabledCount++
		}
	}
	if enabledCount == 0 {
		return Catalog{}, errors.New("reality target catalog must contain at least one enabled target")
	}
	return cat, nil
}

func (c Catalog) EnabledTargets() []CatalogTarget {
	out := make([]CatalogTarget, 0, len(c.Targets))
	for _, t := range c.Targets {
		if t.Enabled {
			out = append(out, t)
		}
	}
	return out
}

func isValidDomain(host string) bool {
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return false
			}
		}
	}
	return true
}
