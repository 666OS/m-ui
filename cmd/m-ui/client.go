package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/redact"
)

const (
	redactedPlaceholder = redact.Placeholder
	maxBatchWithoutYes  = 20
)

func redactValue(v any, reveal bool) any {
	if reveal || v == nil {
		return v
	}
	return redact.Value(v)
}

type apiEnvelope struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
	Hint    string          `json:"hint"`
}

type localClient struct {
	socketPath   string
	host         string
	sourceHeader string
	http         *http.Client
}

func newLocalClient(socketPath, host string) *localClient {
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1:26660"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &localClient{
		socketPath: socketPath,
		host:       host,
		http: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
		},
	}
}

func (c *localClient) doJSON(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, errs.New(errs.CodeValidationError, "failed to encode request payload", "check command flags and JSON input", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.host+path, bodyReader)
	if err != nil {
		return nil, errs.New(errs.CodeValidationError, "failed to build local API request", "check resource path and arguments", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.sourceHeader != "" {
		req.Header.Set("X-MUI-Source", c.sourceHeader)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errs.New(
			errs.CodeMihomoUnavailable,
			fmt.Sprintf("cannot reach m-ui admin socket %s", c.socketPath),
			"start 'm-ui serve' or pass the matching --socket-dir",
			err,
		)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, errs.New(errs.CodeMihomoUnavailable, "failed to read local API response", "check m-ui serve health", err)
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("invalid JSON from m-ui admin socket (HTTP %d)", resp.StatusCode), "verify m-ui serve version matches CLI", err)
	}
	if !env.OK {
		code := env.Error
		if code == "" {
			code = "internal_error"
		}
		return nil, errs.New(code, env.Message, env.Hint, nil)
	}
	return env.Data, nil
}

func (c *localClient) doText(ctx context.Context, path string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.host+path, nil)
	if err != nil {
		return "", errs.New(errs.CodeValidationError, "failed to build local API request", "check target parameter", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", errs.New(
			errs.CodeMihomoUnavailable,
			fmt.Sprintf("cannot reach m-ui admin socket %s", c.socketPath),
			"start 'm-ui serve' or pass the matching --socket-dir",
			err,
		)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return "", errs.New(errs.CodeMihomoUnavailable, "failed to read subscription response", "check m-ui serve health", err)
	}
	if resp.StatusCode >= 400 {
		var env apiEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error != "" {
			return "", errs.New(env.Error, env.Message, env.Hint, nil)
		}
		return "", errs.New(errs.CodeInvalidConfig, fmt.Sprintf("subscription request failed with HTTP %d", resp.StatusCode), "check target and user bindings", nil)
	}
	return string(raw), nil
}

func decodeAny(raw json.RawMessage) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return v, nil
}

func (c *localClient) resolveUser(ctx context.Context, ref string) (map[string]any, int64, error) {
	ref = strings.TrimSpace(ref)
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		raw, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/users/%d", id), nil)
		if err != nil {
			return nil, 0, err
		}
		var detail map[string]any
		if err := json.Unmarshal(raw, &detail); err != nil {
			return nil, 0, err
		}
		return detail, id, nil
	}
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/users", nil)
	if err != nil {
		return nil, 0, err
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, 0, err
	}
	for _, u := range items {
		if uname, _ := u["username"].(string); uname == ref {
			id := int64FromAny(u["id"])
			detailRaw, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/users/%d", id), nil)
			if err != nil {
				return nil, 0, err
			}
			var detail map[string]any
			if err := json.Unmarshal(detailRaw, &detail); err != nil {
				return nil, 0, err
			}
			return detail, id, nil
		}
	}
	return nil, 0, errs.New(errs.CodeNotFound, fmt.Sprintf("user %q not found", ref), "run 'm-ui user list --json' to see available users", nil)
}

func (c *localClient) resolveInbound(ctx context.Context, ref string) (map[string]any, int64, error) {
	ref = strings.TrimSpace(ref)
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		raw, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/inbounds/%d", id), nil)
		if err != nil {
			return nil, 0, err
		}
		var item map[string]any
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, 0, err
		}
		return item, id, nil
	}
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/inbounds", nil)
	if err != nil {
		return nil, 0, err
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, 0, err
	}
	for _, item := range items {
		if name, _ := item["name"].(string); name == ref {
			return item, int64FromAny(item["id"]), nil
		}
	}
	return nil, 0, errs.New(errs.CodeNotFound, fmt.Sprintf("inbound %q not found", ref), "run 'm-ui inbound list --json' to see available inbounds", nil)
}

func (c *localClient) resolveOutbound(ctx context.Context, ref string) (map[string]any, int64, error) {
	ref = strings.TrimSpace(ref)
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		raw, err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/outbounds/%d", id), nil)
		if err != nil {
			return nil, 0, err
		}
		var item map[string]any
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, 0, err
		}
		return item, id, nil
	}
	raw, err := c.doJSON(ctx, http.MethodGet, "/api/outbounds", nil)
	if err != nil {
		return nil, 0, err
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, 0, err
	}
	for _, item := range items {
		if name, _ := item["name"].(string); name == ref {
			return item, int64FromAny(item["id"]), nil
		}
	}
	return nil, 0, errs.New(errs.CodeNotFound, fmt.Sprintf("outbound %q not found", ref), "run 'm-ui outbound list --json' to see available outbounds", nil)
}

func int64FromAny(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	default:
		return 0
	}
}

func redactSubURL(rawURL, _ string) string {
	return redact.SubURL(rawURL)
}
