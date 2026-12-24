package mihomo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/666OS/m-ui/internal/errs"
)

var preferredEntryKeys = []string{"name", "type", "listen", "server", "port"}

type orderedEntry map[string]any

func (e orderedEntry) MarshalYAML() (any, error) {
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	seen := make(map[string]struct{}, len(preferredEntryKeys))
	appendKV := func(k string, v any) error {
		var valNode yaml.Node
		if err := valNode.Encode(v); err != nil {
			return err
		}
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
			&valNode,
		)
		return nil
	}
	for _, k := range preferredEntryKeys {
		v, ok := e[k]
		if !ok {
			continue
		}
		seen[k] = struct{}{}
		if err := appendKV(k, v); err != nil {
			return nil, err
		}
	}
	rest := make([]string, 0, len(e))
	for k := range e {
		if _, ok := seen[k]; !ok {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		if err := appendKV(k, e[k]); err != nil {
			return nil, err
		}
	}
	return node, nil
}

func toOrderedEntries(in []map[string]any, keepEmpty bool) []orderedEntry {
	if len(in) == 0 {
		if keepEmpty {
			return []orderedEntry{}
		}
		return nil
	}
	out := make([]orderedEntry, len(in))
	for i, m := range in {
		out[i] = orderedEntry(m)
	}
	return out
}

type ConfigSpec struct {
	SocketPath        string
	LogLevel          string
	IPv6              bool
	TCPConcurrent     *bool
	KeepAliveIdle     int
	KeepAliveInterval int
	GeoAutoUpdate     bool
	GeoUpdateInterval int
	Listeners         []map[string]any
	Proxies           []map[string]any
	Groups            []map[string]any
	RuleProviders     map[string]map[string]any
	Rules             []string
	DNS               map[string]any
	Sniffer           map[string]any
}

type profileConfig struct {
	StoreSelected bool `yaml:"store-selected"`
}

type renderedConfig struct {
	Mode                   string                    `yaml:"mode"`
	LogLevel               string                    `yaml:"log-level"`
	IPv6                   bool                      `yaml:"ipv6"`
	AllowLAN               bool                      `yaml:"allow-lan"`
	FindProcessMode        string                    `yaml:"find-process-mode"`
	TCPConcurrent          bool                      `yaml:"tcp-concurrent"`
	KeepAliveIdle          int                       `yaml:"keep-alive-idle,omitempty"`
	KeepAliveInterval      int                       `yaml:"keep-alive-interval,omitempty"`
	GeoAutoUpdate          bool                      `yaml:"geo-auto-update,omitempty"`
	GeoUpdateInterval      int                       `yaml:"geo-update-interval,omitempty"`
	Profile                profileConfig             `yaml:"profile"`
	ExternalControllerUnix string                    `yaml:"external-controller-unix"`
	Listeners              []orderedEntry            `yaml:"listeners"`
	Proxies                []orderedEntry            `yaml:"proxies"`
	ProxyGroups            []orderedEntry            `yaml:"proxy-groups,omitempty"`
	RuleProviders          map[string]map[string]any `yaml:"rule-providers,omitempty"`
	DNS                    map[string]any            `yaml:"dns,omitempty"`
	Sniffer                map[string]any            `yaml:"sniffer,omitempty"`
	Rules                  []string                  `yaml:"rules"`
}

func RenderConfig(spec ConfigSpec) ([]byte, string, error) {
	if spec.SocketPath == "" {
		return nil, "", errs.New(
			errs.CodeInvalidConfig,
			"external-controller-unix socket path is required",
			"configure a Unix socket path under /run/m-ui/",
			nil,
		)
	}
	logLevel := spec.LogLevel
	if logLevel == "" {
		logLevel = "info"
	}
	switch logLevel {
	case "silent", "error", "warning", "info", "debug":
	default:
		return nil, "", errs.New(
			errs.CodeInvalidConfig,
			fmt.Sprintf("unsupported log-level %q", logLevel),
			"use one of: silent, error, warning, info, debug",
			nil,
		)
	}

	listeners := spec.Listeners
	if listeners == nil {
		listeners = []map[string]any{}
	}
	proxies := spec.Proxies
	if proxies == nil {
		proxies = []map[string]any{}
	}

	rules := spec.Rules
	if len(rules) == 0 {
		rules = []string{"MATCH,DIRECT"}
	}

	tcpConcurrent := true
	if spec.TCPConcurrent != nil {
		tcpConcurrent = *spec.TCPConcurrent
	}
	geoUpdateInterval := 0
	if spec.GeoAutoUpdate && spec.GeoUpdateInterval > 0 {
		geoUpdateInterval = spec.GeoUpdateInterval
	}

	cfg := renderedConfig{
		Mode:                   "rule",
		LogLevel:               logLevel,
		IPv6:                   spec.IPv6,
		AllowLAN:               false,
		FindProcessMode:        "off",
		TCPConcurrent:          tcpConcurrent,
		KeepAliveIdle:          spec.KeepAliveIdle,
		KeepAliveInterval:      spec.KeepAliveInterval,
		GeoAutoUpdate:          spec.GeoAutoUpdate,
		GeoUpdateInterval:      geoUpdateInterval,
		Profile:                profileConfig{StoreSelected: true},
		ExternalControllerUnix: spec.SocketPath,
		Listeners:              toOrderedEntries(listeners, true),
		Proxies:                toOrderedEntries(proxies, true),
		ProxyGroups:            toOrderedEntries(spec.Groups, false),
		RuleProviders:          spec.RuleProviders,
		DNS:                    spec.DNS,
		Sniffer:                spec.Sniffer,
		Rules:                  rules,
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, "", errs.New(
			errs.CodeInvalidConfig,
			"failed to marshal mihomo config YAML",
			"check listener field types before rendering",
			err,
		)
	}

	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}
