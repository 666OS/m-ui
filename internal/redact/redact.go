package redact

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const Placeholder = "[REDACTED]"

var sensitiveKeys = map[string]struct{}{
	"sub_token":           {},
	"plain_token":         {},
	"sub_url":             {},
	"links":               {},
	"password":            {},
	"private_key":         {},
	"privatekey":          {},
	"uuid":                {},
	"psk":                 {},
	"server_psk":          {},
	"user_psk":            {},
	"obfs_password":       {},
	"obfs-password":       {},
	"key_pem":             {},
	"credential_json":     {},
	"admin_password_hash": {},
	"secret":              {},
	"token":               {},
}

var (
	subPathRe     = regexp.MustCompile(`(/sub/)[^/?#\s"'<>]+`)
	uuidRe        = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	muiTokenRe    = regexp.MustCompile(`mui_[0-9a-fA-F]{8,}`)
	secretFieldRe = regexp.MustCompile(`(?i)(password|sub_token|plain_token|private_key|privateKey|obfs_password|obfs-password|server_psk|user_psk|secret|token|psk|key_pem)\s*[:=]\s*["']?[^\s,"'}]+["']?`)
)

func IsSensitiveKey(k string) bool {
	_, ok := sensitiveKeys[strings.ToLower(k)]
	return ok
}

func SubURL(raw string) string {
	return subPathRe.ReplaceAllString(raw, "$1"+Placeholder)
}

func Summary(s string) string {
	s = muiTokenRe.ReplaceAllString(s, Placeholder)
	s = uuidRe.ReplaceAllString(s, Placeholder)
	s = SubURL(s)
	s = secretFieldRe.ReplaceAllString(s, "$1="+Placeholder)
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

func Value(v any) any {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		return SubURL(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if IsSensitiveKey(k) {
				switch tv := val.(type) {
				case nil:
					out[k] = nil
				case string:
					if tv == "" {
						out[k] = tv
					} else if strings.EqualFold(k, "sub_url") {
						out[k] = SubURL(tv)
					} else {
						out[k] = Placeholder
					}
				case []any:
					red := make([]any, len(tv))
					for i := range red {
						red[i] = Placeholder
					}
					out[k] = red
				default:
					out[k] = Placeholder
				}
				continue
			}
			if strings.EqualFold(k, "config_json") {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					var nested any
					if err := json.Unmarshal([]byte(s), &nested); err == nil {
						if b, err := json.Marshal(Value(nested)); err == nil {
							out[k] = string(b)
							continue
						}
					}
				}
			}
			out[k] = Value(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = Value(item)
		}
		return out
	default:
		return v
	}
}

func FindRedacted(v any) []string {
	var paths []string
	findRedactedWalk("", v, &paths)
	return paths
}

func findRedactedWalk(path string, v any, out *[]string) {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, Placeholder) {
			*out = append(*out, path)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := k
			if path != "" {
				child = path + "." + k
			}
			findRedactedWalk(child, x[k], out)
		}
	case []any:
		for i, item := range x {
			findRedactedWalk(fmt.Sprintf("%s[%d]", path, i), item, out)
		}
	}
}
