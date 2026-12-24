package mihomo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/coder/websocket"
)

type VersionInfo struct {
	Meta    bool   `json:"meta"`
	Version string `json:"version"`
}

type ConnectionMetadata struct {
	InboundName string `json:"inboundName"`
	InboundUser string `json:"inboundUser"`
	Network     string `json:"network"`
	Type        string `json:"type"`
	SourceIP    string `json:"sourceIP"`
	Host        string `json:"host"`
	Destination string `json:"destinationIP"`
}

type Connection struct {
	ID       string             `json:"id"`
	Metadata ConnectionMetadata `json:"metadata"`
	Upload   int64              `json:"upload"`
	Download int64              `json:"download"`
}

type ConnectionSnapshot struct {
	DownloadTotal int64        `json:"downloadTotal"`
	UploadTotal   int64        `json:"uploadTotal"`
	Memory        int64        `json:"memory"`
	Connections   []Connection `json:"connections"`
}

type Controller interface {
	Version(ctx context.Context) (VersionInfo, error)
	ReloadConfig(ctx context.Context, configPath string) error
	DeleteConnection(ctx context.Context, id string) error
}

type ProxyController interface {
	SelectProxy(ctx context.Context, group, target string) error
	ProxyNows(ctx context.Context) (map[string]string, error)
}

type RuleProviderController interface {
	UpdateRuleProvider(ctx context.Context, name string) error
}

type LogEntry struct {
	Time    string            `json:"time,omitempty"`
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

type LogStreamer interface {
	StreamLogs(ctx context.Context, level string, onEntry func(LogEntry) error) error
}

type Client struct {
	socketPath string
	httpClient *http.Client
	wsClient   *http.Client
}

func NewClient(socketPath string) *Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
		},
		wsClient: &http.Client{
			Transport: transport,
		},
	}
}

func (c *Client) Version(ctx context.Context) (VersionInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/version", nil)
	if err != nil {
		return VersionInfo{}, errs.New(errs.CodeMihomoUnavailable, "failed to build version request", "check controller client configuration", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return VersionInfo{}, errs.New(errs.CodeMihomoUnavailable, "failed to reach mihomo unix socket", "verify m-ui serve is running and socket permissions allow access", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return VersionInfo{}, errs.New(
			errs.CodeMihomoUnavailable,
			fmt.Sprintf("mihomo /version returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
			"check mihomo logs for startup errors",
			nil,
		)
	}

	var info VersionInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return VersionInfo{}, errs.New(errs.CodeMihomoUnavailable, "invalid JSON from mihomo /version", "verify mihomo kernel version", err)
	}
	return info, nil
}

func (c *Client) ReloadConfig(ctx context.Context, configPath string) error {
	payload, err := json.Marshal(struct {
		Path string `json:"path"`
	}{Path: configPath})
	if err != nil {
		return errs.New(errs.CodeConfigReloadFail, "failed to encode reload payload", "check config path value", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/configs?force=true", bytes.NewReader(payload))
	if err != nil {
		return errs.New(errs.CodeConfigReloadFail, "failed to build reload request", "check controller client configuration", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errs.New(errs.CodeConfigReloadFail, "failed to call PUT /configs?force=true", "ensure mihomo is running and SAFE_PATHS includes the config directory", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return errs.New(
			errs.CodeConfigReloadFail,
			fmt.Sprintf("mihomo reload returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
			"previous config has been restored; inspect the rejected config fields",
			nil,
		)
	}
	return nil
}

func (c *Client) DeleteConnection(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://unix/connections/"+url.PathEscape(id), nil)
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to build delete connection request", "check controller client configuration", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to call DELETE /connections/"+id, "verify mihomo unix socket is reachable", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return errs.New(
		errs.CodeMihomoUnavailable,
		fmt.Sprintf("DELETE /connections/%s returned HTTP %d: %s", id, resp.StatusCode, strings.TrimSpace(string(body))),
		"check mihomo logs for connection termination errors",
		nil,
	)
}

func (c *Client) StreamConnections(ctx context.Context, intervalMS int, onSnapshot func(ConnectionSnapshot)) {
	c.StreamConnectionsWithLifecycle(ctx, intervalMS, nil, onSnapshot)
}

func (c *Client) StreamConnectionsWithLifecycle(ctx context.Context, intervalMS int, onConnect func(), onSnapshot func(ConnectionSnapshot)) {
	if intervalMS <= 0 {
		intervalMS = 1000
	}
	wsURL := fmt.Sprintf("ws://unix/connections?interval=%d", intervalMS)
	backoff := 250 * time.Millisecond
	const maxBackoff = 5 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		err := c.readConnectionsStream(ctx, wsURL, onConnect, func(snap ConnectionSnapshot) {
			backoff = 250 * time.Millisecond
			onSnapshot(snap)
		})
		if ctx.Err() != nil {
			return
		}
		_ = err
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) readConnectionsStream(ctx context.Context, wsURL string, onConnect func(), onSnapshot func(ConnectionSnapshot)) error {
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: c.wsClient,
	})
	if err != nil {
		return err
	}
	defer func() {
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()
	conn.SetReadLimit(16 << 20)
	if onConnect != nil {
		onConnect()
	}

	var snap ConnectionSnapshot
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		snap.DownloadTotal = 0
		snap.UploadTotal = 0
		snap.Memory = 0
		snap.Connections = snap.Connections[:0]
		if err := json.Unmarshal(data, &snap); err != nil {
			continue
		}
		onSnapshot(snap)
	}
}

func (c *Client) SelectProxy(ctx context.Context, group, target string) error {
	payload, err := json.Marshal(struct {
		Name string `json:"name"`
	}{Name: target})
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to encode select payload", "check target name", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/proxies/"+url.PathEscape(group), bytes.NewReader(payload))
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to build select request", "check controller client configuration", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to call PUT /proxies/"+group, "verify mihomo unix socket is reachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return errs.New(
		errs.CodeMihomoUnavailable,
		fmt.Sprintf("mihomo select returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
		"apply the configuration first so the group exists in the running kernel",
		nil,
	)
}

func (c *Client) ProxyNows(ctx context.Context) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/proxies", nil)
	if err != nil {
		return nil, errs.New(errs.CodeMihomoUnavailable, "failed to build proxies request", "check controller client configuration", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, errs.New(errs.CodeMihomoUnavailable, "failed to call GET /proxies", "verify mihomo unix socket is reachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errs.New(errs.CodeMihomoUnavailable, fmt.Sprintf("mihomo /proxies returned HTTP %d", resp.StatusCode), "check mihomo logs", nil)
	}
	var payload struct {
		Proxies map[string]struct {
			Now string `json:"now"`
		} `json:"proxies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, errs.New(errs.CodeMihomoUnavailable, "invalid JSON from mihomo /proxies", "verify mihomo kernel version", err)
	}
	out := make(map[string]string, len(payload.Proxies))
	for name, p := range payload.Proxies {
		if p.Now != "" {
			out[name] = p.Now
		}
	}
	return out, nil
}

func (c *Client) UpdateRuleProvider(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errs.New(errs.CodeValidationError, "rule provider name is required", "specify a valid rule provider name", nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/providers/rules/"+url.PathEscape(name), nil)
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to build rule provider update request", "check controller client configuration", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to call PUT /providers/rules/"+name, "verify mihomo unix socket is reachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return errs.New(
		errs.CodeMihomoUnavailable,
		fmt.Sprintf("mihomo update rule provider returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
		"ensure the provider is enabled and applied to the running kernel",
		nil,
	)
}

func (c *Client) StreamLogs(ctx context.Context, level string, onEntry func(LogEntry) error) error {
	q := url.Values{}
	q.Set("format", "structured")
	if lv := strings.ToLower(strings.TrimSpace(level)); lv != "" {
		switch lv {
		case "debug", "info", "warning", "error":
			q.Set("level", lv)
		default:
			return errs.New(errs.CodeValidationError, fmt.Sprintf("invalid log level %q", level), "use debug, info, warning, or error", nil)
		}
	}
	endpoint := "http://unix/logs?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "failed to build log stream request", "check controller client configuration", err)
	}
	resp, err := c.wsClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errs.New(errs.CodeMihomoUnavailable, "failed to connect to mihomo /logs stream", "verify mihomo is running and unix socket is reachable", err)
	}
	defer resp.Body.Close()

	stopClose := context.AfterFunc(ctx, func() {
		_ = resp.Body.Close()
	})
	defer stopClose()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return errs.New(
			errs.CodeMihomoUnavailable,
			fmt.Sprintf("mihomo /logs returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
			"check mihomo kernel version and logs",
			nil,
		)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var raw struct {
			Time    string          `json:"time"`
			Type    string          `json:"type"`
			Level   string          `json:"level"`
			Payload string          `json:"payload"`
			Message string          `json:"message"`
			Fields  json.RawMessage `json:"fields"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			continue
		}
		entry := LogEntry{
			Time:    raw.Time,
			Level:   raw.Level,
			Message: raw.Message,
			Fields:  parseLogFields(raw.Fields),
		}
		if entry.Level == "" {
			entry.Level = raw.Type
		}
		if entry.Message == "" {
			entry.Message = raw.Payload
		}
		if err := onEntry(entry); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := sc.Err(); err != nil {
		return errs.New(errs.CodeMihomoUnavailable, "error reading mihomo /logs stream", "retry connection", err)
	}
	return nil
}

func formatScalarField(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return "<nil>"
	default:
		return fmt.Sprint(x)
	}
}

func parseLogFields(raw json.RawMessage) map[string]string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) <= 2 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]")) || bytes.Equal(trimmed, []byte("{}")) {
		return nil
	}
	switch trimmed[0] {
	case '{':
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil || len(obj) == 0 {
			return nil
		}
		out := make(map[string]string, len(obj))
		for k, v := range obj {
			out[k] = formatScalarField(v)
		}
		return out
	case '[':
		var pairs []struct {
			Key   string `json:"key"`
			Value any    `json:"value"`
		}
		if err := json.Unmarshal(trimmed, &pairs); err == nil {
			out := make(map[string]string, len(pairs))
			for _, p := range pairs {
				if p.Key != "" {
					out[p.Key] = formatScalarField(p.Value)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		var strs []string
		if err := json.Unmarshal(trimmed, &strs); err == nil && len(strs) > 0 {
			out := make(map[string]string, len(strs))
			for i, s := range strs {
				if k, v, ok := strings.Cut(s, "="); ok && k != "" {
					out[k] = v
				} else {
					out[fmt.Sprintf("f%d", i)] = s
				}
			}
			return out
		}
	}
	return nil
}
