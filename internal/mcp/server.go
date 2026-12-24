package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/666OS/m-ui/internal/redact"
)

const ProtocolVersion = "2024-11-05"

func Redact(v any) any {
	return redact.Value(v)
}

type Principal struct {
	Role      string
	TokenName string
	Transport string
}

type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Write       bool           `json:"-"`
	Handler     ToolHandler    `json:"-"`
}

type ToolHandler func(ctx context.Context, p Principal, args map[string]any) (any, error)

type AuthFunc func(ctx context.Context, bearerToken string) (Principal, error)
type AuditFunc func(ctx context.Context, tokenName, action, target, summary string)

type Server struct {
	Name      string
	Version   string
	tools     []Tool
	toolByKey map[string]Tool
	authFn    AuthFunc
	auditFn   AuditFunc
}

func NewServer(name, version string, tools []Tool, authFn AuthFunc, auditFn AuditFunc) *Server {
	byKey := make(map[string]Tool, len(tools))
	copied := make([]Tool, len(tools))
	copy(copied, tools)
	for _, t := range copied {
		byKey[t.Name] = t
	}
	return &Server{
		Name:      name,
		Version:   version,
		tools:     copied,
		toolByKey: byKey,
		authFn:    authFn,
		auditFn:   auditFn,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func isNotification(id json.RawMessage) bool {
	s := strings.TrimSpace(string(id))
	return s == "" || s == "null"
}

func (s *Server) HandleRequest(ctx context.Context, p Principal, raw []byte) (*rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}, true
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid jsonrpc version"},
		}, true
	}

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    s.Name,
					"version": s.Version,
				},
			},
		}, true

	case "notifications/initialized":
		if isNotification(req.ID) {
			return nil, false
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		defs := make([]map[string]any, 0, len(s.tools))
		for _, t := range s.tools {
			defs = append(defs, map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"inputSchema": t.InputSchema,
			})
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": defs},
		}, true

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: tool name is required"},
			}, true
		}
		tool, ok := s.toolByKey[params.Name]
		if !ok {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", params.Name)},
			}, true
		}
		if tool.Write && p.Role != "write" && p.Role != "admin" {
			if s.auditFn != nil {
				target := extractAuditTarget(params.Arguments)
				s.auditFn(ctx, p.TokenName, "mcp."+tool.Name, target, "tool="+tool.Name+" target="+target+" result=denied reason=forbidden_role")
			}
			return toolErrorResponse(req.ID, fmt.Sprintf("forbidden: role %q cannot call write tool %q", p.Role, tool.Name)), true
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		res, err := tool.Handler(ctx, p, params.Arguments)
		if err != nil {
			if s.auditFn != nil {
				target := extractAuditTarget(params.Arguments)
				s.auditFn(ctx, p.TokenName, "mcp."+tool.Name, target, "tool="+tool.Name+" target="+target+" result=error category="+classifyAuditError(err))
			}
			return toolErrorResponse(req.ID, err.Error()), true
		}
		if tool.Write && s.auditFn != nil {
			target := extractAuditTarget(params.Arguments)
			s.auditFn(ctx, p.TokenName, "mcp."+tool.Name, target, "tool="+tool.Name+" target="+target)
		}
		clean := Redact(res)
		textBytes, _ := json.Marshal(clean)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(textBytes)},
				},
				"structuredContent": clean,
				"isError":           false,
			},
		}, true

	default:
		if isNotification(req.ID) {
			return nil, false
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

func toolErrorResponse(id json.RawMessage, msg string) *rpcResponse {
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": msg},
			},
			"isError": true,
		},
	}
}

func classifyAuditError(err error) string {
	msg := strings.ToLower(strings.TrimSpace(err.Error()))
	switch {
	case strings.Contains(msg, "forbidden"):
		return "forbidden"
	case strings.Contains(msg, "not found"):
		return "not_found"
	case strings.Contains(msg, "conflict") || strings.Contains(msg, "already exists"):
		return "conflict"
	case strings.Contains(msg, "rate limit"):
		return "rate_limited"
	case strings.Contains(msg, "invalid") || strings.Contains(msg, "required"):
		return "validation"
	default:
		return "error"
	}
}

const maxAuditTargetRunes = 128

func extractAuditTarget(args map[string]any) string {
	for _, k := range []string{"username", "user", "name", "id"} {
		if v, ok := args[k]; ok {
			s := fmt.Sprintf("%v", v)
			if s == "" || s == "<nil>" {
				continue
			}
			s = strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return -1
				}
				return r
			}, s)
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if runes := []rune(s); len(runes) > maxAuditTargetRunes {
				s = string(runes[:maxAuditTargetRunes])
			}
			return s
		}
	}
	return "state"
}

func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	p := Principal{Role: "admin", TokenName: "stdio", Transport: "stdio"}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		resp, shouldReply := s.HandleRequest(ctx, p, []byte(line))
		if shouldReply && resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func isLoopbackHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isAllowedOrigin(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

func (s *Server) HTTPHandler() http.Handler {
	limiter := newAuthFailLimiter()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) || !isAllowedOrigin(r.Header.Get("Origin")) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      false,
				"error":   "forbidden",
				"message": "cross-origin or non-loopback Host/Origin rejected",
				"hint":    "call MCP HTTP using Host/Origin on 127.0.0.1, [::1], or localhost",
			})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "method_not_allowed", "message": "use POST for MCP JSON-RPC requests"})
			return
		}
		ip := r.RemoteAddr
		if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && h != "" {
			ip = h
		}
		now := time.Now()
		if !limiter.allow(ip, now) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      false,
				"error":   "rate_limited",
				"message": "too many failed token authentication attempts",
				"hint":    "wait briefly before retrying",
			})
			return
		}
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
			limiter.recordFailure(ip, now)
			writeUnauthorized(w, "missing Authorization: Bearer <token>")
			return
		}
		tok := strings.TrimSpace(authHdr[len("bearer "):])
		if s.authFn == nil || tok == "" {
			limiter.recordFailure(ip, now)
			writeUnauthorized(w, "invalid or missing API token")
			return
		}
		p, err := s.authFn(r.Context(), tok)
		if err != nil {
			limiter.recordFailure(ip, now)
			writeUnauthorized(w, err.Error())
			return
		}
		limiter.reset(ip)
		p.Transport = "http"

		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":      false,
					"error":   "payload_too_large",
					"message": "MCP request body exceeds 4MB limit",
				})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp, shouldReply := s.HandleRequest(r.Context(), p, body)
		if !shouldReply || resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	})
}

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      false,
		"error":   "unauthorized",
		"message": msg,
		"hint":    "create a token with 'm-ui token add --name <n> --role <read|write>'",
	})
}

const (
	authFailThreshold  = 10
	authFailIdleTTL    = 30 * time.Minute
	authFailMaxEntries = 10000
)

type authFailAttempt struct {
	failures    int
	blockedTill time.Time
	lastSeen    time.Time
}

type authFailLimiter struct {
	mu       sync.Mutex
	attempts map[string]*authFailAttempt
}

func newAuthFailLimiter() *authFailLimiter {
	return &authFailLimiter{attempts: make(map[string]*authFailAttempt)}
}

func (l *authFailLimiter) allow(rawIP string, now time.Time) bool {
	key := normalizeAuthKey(rawIP)
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.attempts[key]
	if !ok {
		return true
	}
	if now.After(a.blockedTill) && now.Sub(a.lastSeen) > authFailIdleTTL {
		delete(l.attempts, key)
		return true
	}
	return now.After(a.blockedTill)
}

func (l *authFailLimiter) recordFailure(rawIP string, now time.Time) {
	key := normalizeAuthKey(rawIP)
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.attempts[key]
	if !ok {
		if len(l.attempts) >= authFailMaxEntries {
			for k, v := range l.attempts {
				if now.After(v.blockedTill) && now.Sub(v.lastSeen) > authFailIdleTTL {
					delete(l.attempts, k)
				}
			}
			if len(l.attempts) >= authFailMaxEntries {
				var oldestUnblockedKey string
				var oldestUnblockedTime time.Time
				var oldestKey string
				var oldestTime time.Time
				for k, v := range l.attempts {
					if oldestKey == "" || v.lastSeen.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.lastSeen
					}
					if now.After(v.blockedTill) {
						if oldestUnblockedKey == "" || v.lastSeen.Before(oldestUnblockedTime) {
							oldestUnblockedKey = k
							oldestUnblockedTime = v.lastSeen
						}
					}
				}
				if oldestUnblockedKey != "" {
					delete(l.attempts, oldestUnblockedKey)
				} else if oldestKey != "" {
					delete(l.attempts, oldestKey)
				}
			}
		}
		a = &authFailAttempt{}
		l.attempts[key] = a
	}
	a.lastSeen = now
	a.failures++
	if a.failures >= authFailThreshold {
		shift := a.failures - authFailThreshold
		if shift > 4 {
			shift = 4
		}
		a.blockedTill = now.Add(time.Duration(15<<shift) * time.Second)
	}
}

func (l *authFailLimiter) reset(rawIP string) {
	key := normalizeAuthKey(rawIP)
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}

func normalizeAuthKey(rawIP string) string {
	s := strings.TrimSpace(rawIP)
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
