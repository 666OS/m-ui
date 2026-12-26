package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/realityprobe"
	"github.com/666OS/m-ui/internal/redact"
	"github.com/666OS/m-ui/internal/service"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

const (
	loginLimiterMaxEntries      = 10000
	loginLimiterIdleTTL         = 30 * time.Minute
	loginGlobalFailureThreshold = 20
	loginGlobalIdleTTL          = 10 * time.Minute
	bearerFailThreshold         = 10
	subRateWindow               = 60 * time.Second
	subRateMax                  = 120
	subRateMaxEntries           = 10000
	suggestPortRateWindow       = 10 * time.Second
	suggestPortRateMax          = 20
	securityCSP                 = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
)

type slidingWindowLimiter struct {
	mu     sync.Mutex
	hits   []time.Time
	window time.Duration
	max    int
}

func newSlidingWindowLimiter(window time.Duration, max int) *slidingWindowLimiter {
	return &slidingWindowLimiter{window: window, max: max}
}

func (l *slidingWindowLimiter) allow(now time.Time) bool {
	if l == nil || l.max <= 0 {
		return true
	}
	cutoff := now.Add(-l.window)
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := l.hits[:0]
	for _, t := range l.hits {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	l.hits = keep
	if len(l.hits) >= l.max {
		return false
	}
	l.hits = append(l.hits, now)
	return true
}

type ipWindowLimiter struct {
	mu      sync.Mutex
	buckets map[string]*ipWindowBucket
	window  time.Duration
	max     int
	cap     int
}

type ipWindowBucket struct {
	hits     []time.Time
	lastSeen time.Time
}

func newIPWindowLimiter(window time.Duration, max, maxEntries int) *ipWindowLimiter {
	return &ipWindowLimiter{
		buckets: make(map[string]*ipWindowBucket),
		window:  window,
		max:     max,
		cap:     maxEntries,
	}
}

func (l *ipWindowLimiter) allow(rawIP string, now time.Time) bool {
	if l == nil || l.max <= 0 {
		return true
	}
	key := normalizeRateLimitKey(rawIP)
	cutoff := now.Add(-l.window)
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.cap {
			for k, v := range l.buckets {
				if v.lastSeen.Before(cutoff) {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= l.cap {
				var oldestKey string
				var oldestTime time.Time
				for k, v := range l.buckets {
					if oldestKey == "" || v.lastSeen.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.lastSeen
					}
				}
				if oldestKey != "" {
					delete(l.buckets, oldestKey)
				}
			}
		}
		b = &ipWindowBucket{}
		l.buckets[key] = b
	}
	keep := b.hits[:0]
	for _, t := range b.hits {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	b.hits = keep
	b.lastSeen = now
	if len(b.hits) >= l.max {
		return false
	}
	b.hits = append(b.hits, now)
	return true
}

func normalizeRateLimitKey(rawIP string) string {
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

type loginAttempt struct {
	failures    int
	blockedTill time.Time
	lastSeen    time.Time
}

type loginLimiter struct {
	mu           sync.Mutex
	attempts     map[string]*loginAttempt
	global       loginAttempt
	threshold    int
	enableGlobal bool
}

func newLoginLimiter() *loginLimiter {
	return newFailureLimiter(5, true)
}

func newFailureLimiter(threshold int, enableGlobal bool) *loginLimiter {
	if threshold <= 0 {
		threshold = 5
	}
	return &loginLimiter{
		attempts:     make(map[string]*loginAttempt),
		threshold:    threshold,
		enableGlobal: enableGlobal,
	}
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for ip, a := range l.attempts {
		if now.After(a.blockedTill) && now.Sub(a.lastSeen) > loginLimiterIdleTTL {
			delete(l.attempts, ip)
		}
	}
	if len(l.attempts) < loginLimiterMaxEntries {
		return
	}
	var oldestUnblockedKey string
	var oldestUnblockedTime time.Time
	var oldestKey string
	var oldestTime time.Time
	for ip, a := range l.attempts {
		if oldestKey == "" || a.lastSeen.Before(oldestTime) {
			oldestKey = ip
			oldestTime = a.lastSeen
		}
		if now.After(a.blockedTill) {
			if oldestUnblockedKey == "" || a.lastSeen.Before(oldestUnblockedTime) {
				oldestUnblockedKey = ip
				oldestUnblockedTime = a.lastSeen
			}
		}
	}
	if oldestUnblockedKey != "" {
		delete(l.attempts, oldestUnblockedKey)
		return
	}
	if oldestKey != "" {
		delete(l.attempts, oldestKey)
	}
}

func (l *loginLimiter) allow(ip string, now time.Time) bool {
	key := normalizeRateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enableGlobal {
		if (!l.global.blockedTill.IsZero() && now.After(l.global.blockedTill)) ||
			(!l.global.lastSeen.IsZero() && now.Sub(l.global.lastSeen) > loginGlobalIdleTTL) {
			l.global = loginAttempt{}
		}
		if !l.global.blockedTill.IsZero() && !now.After(l.global.blockedTill) {
			return false
		}
	}
	a, ok := l.attempts[key]
	if !ok {
		return true
	}
	if now.After(a.blockedTill) && now.Sub(a.lastSeen) > loginLimiterIdleTTL {
		delete(l.attempts, key)
		return true
	}
	return now.After(a.blockedTill)
}

func (l *loginLimiter) recordFailure(ip string, now time.Time) {
	key := normalizeRateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.attempts[key]
	if !ok {
		l.pruneLocked(now)
		a = &loginAttempt{}
		l.attempts[key] = a
	}
	a.lastSeen = now
	a.failures++
	if a.failures >= l.threshold {
		shift := a.failures - l.threshold
		if shift > 4 {
			shift = 4
		}
		a.blockedTill = now.Add(time.Duration(15<<shift) * time.Second)
	}
	if l.enableGlobal {
		if (!l.global.blockedTill.IsZero() && now.After(l.global.blockedTill)) ||
			(!l.global.lastSeen.IsZero() && now.Sub(l.global.lastSeen) > loginGlobalIdleTTL) {
			l.global = loginAttempt{}
		}
		l.global.lastSeen = now
		l.global.failures++
		if l.global.failures >= loginGlobalFailureThreshold {
			shift := l.global.failures - loginGlobalFailureThreshold
			if shift > 4 {
				shift = 4
			}
			delay := time.Duration(5<<shift) * time.Second
			if delay > 60*time.Second {
				delay = 60 * time.Second
			}
			l.global.blockedTill = now.Add(delay)
		}
	}
}

func (l *loginLimiter) reset(ip string) {
	key := normalizeRateLimitKey(ip)
	l.mu.Lock()
	delete(l.attempts, key)
	if l.enableGlobal {
		l.global = loginAttempt{}
	}
	l.mu.Unlock()
}

type Server struct {
	app                *service.App
	staticFS           fs.FS
	mux                *http.ServeMux
	limiter            *loginLimiter
	bearerFailLimiter  *loginLimiter
	subRateLimiter     *ipWindowLimiter
	portSuggestLimiter *slidingWindowLimiter
	realityScanner     *realityprobe.Scanner
	logHub             *logHub
	localAdmin         bool
	secureCookie       bool
	trustedProxies     []netip.Prefix
	webPath            string
	subPath            string
	publicURL          string
	updatesClient      *updater.Client
	coreUpdateMu       sync.Mutex
	nowFn              func() time.Time
}

func (s *Server) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Server) WithPanelPaths(webPath, subPath, publicURL string) *Server {
	if s.localAdmin {
		return s
	}
	if wp, err := service.NormalizeBasePath(webPath); err == nil {
		s.webPath = wp
	}
	if sp, err := service.NormalizeBasePath(subPath); err == nil {
		s.subPath = sp
	}
	s.publicURL = strings.TrimRight(strings.TrimSpace(publicURL), "/")
	return s
}

func (s *Server) cookiePath() string {
	if s.webPath != "" {
		return s.webPath
	}
	return "/"
}

func (s *Server) activeSubPath() string {
	if s.subPath != "" {
		return s.subPath
	}
	return service.DefaultSubPath
}

func writeBareNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "404 page not found\n")
}

func injectBaseMeta(html []byte, basePath string) []byte {
	tag := `<meta name="m-ui-base" content="` + basePath + `" />`
	idx := strings.Index(string(html), "</head>")
	if idx < 0 {
		return html
	}
	out := make([]byte, 0, len(html)+len(tag)+1)
	out = append(out, html[:idx]...)
	out = append(out, tag...)
	out = append(out, '\n')
	out = append(out, html[idx:]...)
	return out
}

func (s *Server) WithSecurityConfig(secureCookie bool, trustedProxyCIDRs []string) *Server {
	s.secureCookie = secureCookie
	var prefixes []netip.Prefix
	for _, raw := range trustedProxyCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			prefixes = append(prefixes, p)
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			a = a.Unmap()
			bits := 32
			if a.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(a, bits))
		}
	}
	s.trustedProxies = prefixes
	return s
}

func (s *Server) isTrustedProxy(addr string) bool {
	if len(s.trustedProxies) == 0 {
		return false
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		host = h
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range s.trustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.isTrustedProxy(r.RemoteAddr) {
		proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
		if idx := strings.IndexByte(proto, ','); idx >= 0 {
			proto = strings.TrimSpace(proto[:idx])
		}
		return strings.EqualFold(proto, "https")
	}
	return false
}

func NewServer(app *service.App, staticFS fs.FS) *Server {
	s := &Server{
		app:                app,
		staticFS:           staticFS,
		mux:                http.NewServeMux(),
		limiter:            newLoginLimiter(),
		bearerFailLimiter:  newFailureLimiter(bearerFailThreshold, false),
		subRateLimiter:     newIPWindowLimiter(subRateWindow, subRateMax, subRateMaxEntries),
		portSuggestLimiter: newSlidingWindowLimiter(suggestPortRateWindow, suggestPortRateMax),
		realityScanner:     newDefaultRealityScanner(),
		logHub:             newLogHub(app.StreamLogs),
	}
	s.routes()
	return s
}

func NewLocalServer(app *service.App) *Server {
	s := &Server{
		app:                app,
		mux:                http.NewServeMux(),
		limiter:            newLoginLimiter(),
		bearerFailLimiter:  newFailureLimiter(bearerFailThreshold, false),
		subRateLimiter:     newIPWindowLimiter(subRateWindow, subRateMax, subRateMaxEntries),
		portSuggestLimiter: newSlidingWindowLimiter(suggestPortRateWindow, suggestPortRateMax),
		realityScanner:     newDefaultRealityScanner(),
		logHub:             newLogHub(app.StreamLogs),
		localAdmin:         true,
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", securityCSP)
	if s.isHTTPS(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}

	if !s.localAdmin && s.webPath != "" && s.webPath != "/" {
		subPrefix := s.activeSubPath()
		cleanPath := path.Clean(r.URL.Path)
		if strings.HasPrefix(r.URL.Path, subPrefix) {
			if r.Method != http.MethodGet {
				writeBareNotFound(w)
				return
			}
			token := strings.TrimPrefix(r.URL.Path, subPrefix)
			if token == "" || strings.Contains(token, "/") {
				writeBareNotFound(w)
				return
			}
			r2 := r.Clone(r.Context())
			r2.SetPathValue("token", token)
			s.handleSubscription(w, r2)
			return
		}
		if r.URL.Path == strings.TrimSuffix(s.webPath, "/") {
			target := s.webPath
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if strings.HasPrefix(r.URL.Path, s.webPath) {
			inner := "/" + strings.TrimPrefix(r.URL.Path, s.webPath)
			if strings.HasPrefix(inner, "/sub/") || inner == "/sub" || strings.HasPrefix(cleanPath, s.webPath+"sub/") {
				writeBareNotFound(w)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = inner
			s.mux.ServeHTTP(w, r2)
			return
		}
		writeBareNotFound(w)
		return
	}

	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /sub/{token}", s.handleSubscription)

	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/auth/me", s.requireAuth(false, s.handleMe))
	s.mux.HandleFunc("POST /api/auth/change-password", s.requireAuth(false, s.handleChangePassword))

	s.mux.HandleFunc("GET /api/overview", s.requireAuth(true, s.handleGetOverview))
	s.mux.HandleFunc("GET /api/system/status", s.requireAuth(true, s.handleSystemStatus))
	s.mux.HandleFunc("GET /api/system/updates", s.requireAuth(true, s.handleGetUpdates))
	s.mux.HandleFunc("POST /api/system/core/update", s.requireAuth(true, s.handleUpdateCore))
	s.mux.HandleFunc("POST /api/system/apply", s.requireAuth(true, s.handleSystemApply))
	s.mux.HandleFunc("POST /api/system/restart", s.requireAuth(true, s.handleSystemRestart))
	s.mux.HandleFunc("GET /api/system/settings", s.requireAuth(true, s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/system/settings", s.requireAuth(true, s.handlePutSettings))
	s.mux.HandleFunc("GET /api/system/config", s.requireAuth(true, s.handleGetSystemConfig))
	s.mux.HandleFunc("PUT /api/system/config", s.requireAuth(true, s.handlePutSystemConfig))
	s.mux.HandleFunc("GET /api/system/config/rendered", s.requireAuth(true, s.handleGetRenderedConfig))
	s.mux.HandleFunc("POST /api/system/config/validate", s.requireAuth(true, s.handleValidateSystemConfig))
	s.mux.HandleFunc("GET /api/system/detect-ip", s.requireAuth(true, s.handleDetectIP))
	s.mux.HandleFunc("GET /api/system/logs", s.requireAuth(true, s.handleGetLogs))
	s.mux.HandleFunc("GET /api/system/logs/stream", s.requireAuth(true, s.handleStreamLogs))
	s.mux.HandleFunc("GET /api/system/backup", s.requireAuth(true, s.handleDownloadBackup))
	s.mux.HandleFunc("POST /api/system/backups", s.requireAuth(true, s.handleCreateBackupSnapshot))
	s.mux.HandleFunc("GET /api/system/backups", s.requireAuth(true, s.handleListBackupSnapshots))
	s.mux.HandleFunc("GET /api/system/backups/{name}/download", s.requireAuth(true, s.handleDownloadBackupSnapshot))
	s.mux.HandleFunc("DELETE /api/system/backups/{name}", s.requireAuth(true, s.handleDeleteBackupSnapshot))

	s.mux.HandleFunc("GET /api/protocols/schemas", s.requireAuth(true, s.handleProtocolSchemas))
	s.mux.HandleFunc("POST /api/protocols/generate", s.requireAuth(true, s.handleProtocolGenerate))

	s.mux.HandleFunc("GET /api/certificates", s.requireAuth(true, s.handleListCerts))
	s.mux.HandleFunc("POST /api/certificates/self-signed", s.requireAuth(true, s.handleCreateSelfSignedCert))
	s.mux.HandleFunc("POST /api/certificates/import", s.requireAuth(true, s.handleImportCert))
	s.mux.HandleFunc("POST /api/certificates/{id}/rotate", s.requireAuth(true, s.handleRotateCert))
	s.mux.HandleFunc("DELETE /api/certificates/{id}", s.requireAuth(true, s.handleDeleteCert))

	s.mux.HandleFunc("GET /api/inbounds", s.requireAuth(true, s.handleListInbounds))
	s.mux.HandleFunc("GET /api/inbounds/suggest-port", s.requireAuth(true, s.handleSuggestInboundPort))
	s.mux.HandleFunc("POST /api/inbounds/reality-targets/check", s.requireAuth(true, s.handleCheckRealityTargets))
	s.mux.HandleFunc("POST /api/inbounds", s.requireAuth(true, s.handleCreateInbound))
	s.mux.HandleFunc("GET /api/inbounds/{id}", s.requireAuth(true, s.handleGetInbound))
	s.mux.HandleFunc("PUT /api/inbounds/{id}", s.requireAuth(true, s.handleUpdateInbound))
	s.mux.HandleFunc("PATCH /api/inbounds/{id}/enabled", s.requireAuth(true, s.handleSetInboundEnabled))
	s.mux.HandleFunc("DELETE /api/inbounds/{id}", s.requireAuth(true, s.handleDeleteInbound))

	s.mux.HandleFunc("GET /api/outbounds/schemas", s.requireAuth(true, s.handleOutboundSchemas))
	s.mux.HandleFunc("POST /api/outbounds/parse-uri", s.requireAuth(true, s.handleParseOutboundURI))
	s.mux.HandleFunc("GET /api/outbounds", s.requireAuth(true, s.handleListOutbounds))
	s.mux.HandleFunc("POST /api/outbounds", s.requireAuth(true, s.handleCreateOutbound))
	s.mux.HandleFunc("GET /api/outbounds/{id}", s.requireAuth(true, s.handleGetOutbound))
	s.mux.HandleFunc("PUT /api/outbounds/{id}", s.requireAuth(true, s.handleUpdateOutbound))
	s.mux.HandleFunc("PATCH /api/outbounds/{id}/enabled", s.requireAuth(true, s.handleSetOutboundEnabled))
	s.mux.HandleFunc("DELETE /api/outbounds/{id}", s.requireAuth(true, s.handleDeleteOutbound))

	s.mux.HandleFunc("GET /api/proxy-groups", s.requireAuth(true, s.handleListProxyGroups))
	s.mux.HandleFunc("POST /api/proxy-groups", s.requireAuth(true, s.handleCreateProxyGroup))
	s.mux.HandleFunc("PUT /api/proxy-groups/{id}", s.requireAuth(true, s.handleUpdateProxyGroup))
	s.mux.HandleFunc("DELETE /api/proxy-groups/{id}", s.requireAuth(true, s.handleDeleteProxyGroup))
	s.mux.HandleFunc("PUT /api/proxy-groups/{id}/select", s.requireAuth(true, s.handleSelectProxyGroup))

	s.mux.HandleFunc("GET /api/rules", s.requireAuth(true, s.handleGetRules))
	s.mux.HandleFunc("PUT /api/rules", s.requireAuth(true, s.handlePutRules))

	s.mux.HandleFunc("GET /api/rule-providers", s.requireAuth(true, s.handleListRuleProviders))
	s.mux.HandleFunc("POST /api/rule-providers", s.requireAuth(true, s.handleCreateRuleProvider))
	s.mux.HandleFunc("PUT /api/rule-providers/{id}", s.requireAuth(true, s.handleUpdateRuleProvider))
	s.mux.HandleFunc("PATCH /api/rule-providers/{id}/enabled", s.requireAuth(true, s.handleSetRuleProviderEnabled))
	s.mux.HandleFunc("DELETE /api/rule-providers/{id}", s.requireAuth(true, s.handleDeleteRuleProvider))
	s.mux.HandleFunc("POST /api/rule-providers/{id}/refresh", s.requireAuth(true, s.handleRefreshRuleProvider))

	s.mux.HandleFunc("GET /api/users", s.requireAuth(true, s.handleListUsers))
	s.mux.HandleFunc("POST /api/users", s.requireAuth(true, s.handleCreateUser))
	s.mux.HandleFunc("GET /api/users/{id}", s.requireAuth(true, s.handleGetUser))
	s.mux.HandleFunc("PUT /api/users/{id}", s.requireAuth(true, s.handleUpdateUser))
	s.mux.HandleFunc("PATCH /api/users/{id}/enabled", s.requireAuth(true, s.handleSetUserEnabled))
	s.mux.HandleFunc("DELETE /api/users/{id}", s.requireAuth(true, s.handleDeleteUser))
	s.mux.HandleFunc("PUT /api/users/{id}/inbounds", s.requireAuth(true, s.handleReplaceUserInbounds))
	s.mux.HandleFunc("GET /api/users/{id}/links", s.requireAuth(true, s.handleUserLinks))
	s.mux.HandleFunc("POST /api/users/{id}/reset-token", s.requireAuth(true, s.handleResetUserToken))
	s.mux.HandleFunc("POST /api/users/{id}/reset-traffic", s.requireAuth(true, s.handleResetUserTraffic))

	s.mux.HandleFunc("GET /api/tokens", s.requireAuth(true, s.handleListTokens))
	s.mux.HandleFunc("POST /api/tokens", s.requireAuth(true, s.handleCreateToken))
	s.mux.HandleFunc("DELETE /api/tokens/{ref}", s.requireAuth(true, s.handleRevokeToken))

	if s.localAdmin {
		s.mux.HandleFunc("GET /api/plan/export", s.handlePlanExport)
		s.mux.HandleFunc("POST /api/plan/apply", s.handlePlanApply)
		s.mux.HandleFunc("POST /api/plan/undo", s.handlePlanUndo)
		s.mux.HandleFunc("POST /api/tokens/verify", s.handleVerifyToken)
		s.mux.HandleFunc("GET /api/audit", s.handleListAudit)
		s.mux.HandleFunc("POST /api/audit", s.handleRecordAudit)
		s.mux.HandleFunc("GET /api/diagnose", s.handleDiagnose)
	}

	if s.staticFS != nil {
		var indexMu sync.Mutex
		var cachedBase string
		var cachedIndex []byte
		var cachedIndexETag string
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/sub/") {
				writeErr(w, errs.New(errs.CodeNotFound, "endpoint not found", "check API route path", nil))
				return
			}
			cleanPath := strings.TrimPrefix(r.URL.Path, "/")
			if cleanPath == "" {
				cleanPath = "index.html"
			}
			if cleanPath != "index.html" && !strings.HasSuffix(cleanPath, ".gz") && !strings.HasSuffix(cleanPath, ".br") {
				if serveStaticCompressed(w, r, s.staticFS, cleanPath) {
					return
				}
			}
			base := s.cookiePath()
			indexMu.Lock()
			if cachedBase != base || cachedIndex == nil {
				data, err := fs.ReadFile(s.staticFS, "index.html")
				if err != nil {
					indexMu.Unlock()
					http.NotFound(w, r)
					return
				}
				injected := injectBaseMeta(data, base)
				sum := sha256.Sum256(injected)
				cachedBase = base
				cachedIndex = injected
				cachedIndexETag = `"` + hex.EncodeToString(sum[:8]) + `"`
			}
			body := cachedIndex
			etag := cachedIndexETag
			indexMu.Unlock()

			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", etag)
			if ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		})
	}
}

type authPrincipal struct {
	Source    string
	TokenName string
	Role      string
}

func isReadMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func isAdminOnlyPath(path string) bool {
	if strings.HasPrefix(path, "/api/tokens") ||
		strings.HasPrefix(path, "/api/plan/") ||
		strings.HasPrefix(path, "/api/system/backup") ||
		strings.HasPrefix(path, "/api/system/config/rendered") ||
		path == "/api/system/restart" ||
		path == "/api/system/core/update" ||
		path == "/api/system/logs" ||
		path == "/api/system/logs/stream" ||
		path == "/api/outbounds/parse-uri" ||
		strings.HasPrefix(path, "/api/auth/change-password") {
		return true
	}
	if strings.HasPrefix(path, "/api/users/") && (strings.HasSuffix(path, "/links") || strings.HasSuffix(path, "/reset-token")) {
		return true
	}
	return false
}

func isAdminOnlyRequest(method, path string) bool {
	if isAdminOnlyPath(path) {
		return true
	}
	return strings.HasPrefix(path, "/api/rule-providers") && !isReadMethod(method)
}

func (s *Server) serveWithAudit(w http.ResponseWriter, r *http.Request, p authPrincipal, next http.HandlerFunc) {
	next(w, r)
	if isReadMethod(r.Method) {
		return
	}
	if p.Source == "cli" && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-MUI-Source")), "mcp") {
		return
	}
	if r.URL.Path == "/api/auth/login" || r.URL.Path == "/api/auth/logout" || r.URL.Path == "/api/protocols/generate" || r.URL.Path == "/api/system/config/validate" || r.URL.Path == "/api/outbounds/parse-uri" {
		return
	}
	s.app.RecordAudit(r.Context(), p.Source, p.TokenName, r.Method+" "+r.URL.Path, r.URL.Path, r.Method+" "+r.URL.Path)
}

func (s *Server) requireAuth(enforcePasswordChanged bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.localAdmin {
			s.serveWithAudit(w, r, authPrincipal{Source: "cli", Role: "local-admin"}, next)
			return
		}
		if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
			ip := s.clientIP(r)
			now := s.now()
			if s.bearerFailLimiter != nil && !s.bearerFailLimiter.allow(ip, now) {
				writeErr(w, errs.New(errs.CodeRateLimited, "too many failed token authentication attempts", "wait briefly before retrying", nil))
				return
			}
			rawTok := strings.TrimSpace(authHdr[len("bearer "):])
			tok, err := s.app.AuthenticateBearerToken(r.Context(), rawTok, now)
			if err != nil {
				if s.bearerFailLimiter != nil {
					s.bearerFailLimiter.recordFailure(ip, now)
				}
				writeErr(w, err)
				return
			}
			if s.bearerFailLimiter != nil {
				s.bearerFailLimiter.reset(ip)
			}
			if isAdminOnlyRequest(r.Method, r.URL.Path) {
				writeErr(w, errs.New(errs.CodeForbidden, "admin-only endpoint is restricted to local CLI / m-ui.sock or Web UI session", "run the command locally via m-ui CLI", nil))
				return
			}
			if tok.Role == service.TokenRoleRead && !isReadMethod(r.Method) {
				writeErr(w, errs.New(errs.CodeForbidden, "read-only token cannot perform write operations", "use a write-role API token or local CLI", nil))
				return
			}
			w = &bearerRedactWriter{ResponseWriter: w}
			s.serveWithAudit(w, r, authPrincipal{Source: "api", TokenName: tok.Name, Role: tok.Role}, next)
			return
		}
		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil || cookie.Value == "" {
			writeErr(w, errs.New(errs.CodeUnauthorized, "authentication required", "log in via POST /api/auth/login or pass Authorization: Bearer <token>", nil))
			return
		}
		if _, ok := s.app.Sessions().Get(cookie.Value, time.Now()); !ok {
			writeErr(w, errs.New(errs.CodeUnauthorized, "session expired or invalid", "log in again via POST /api/auth/login", nil))
			return
		}
		if !isReadMethod(r.Method) {
			if err := verifySameOrigin(r); err != nil {
				writeErr(w, err)
				return
			}
		}
		if enforcePasswordChanged {
			mustChange, err := s.app.MustChangePassword(r.Context())
			if err != nil {
				writeErr(w, err)
				return
			}
			if mustChange {
				writeErr(w, errs.New(
					errs.CodePasswordChangeReq,
					"password change required before accessing panel APIs",
					"call POST /api/auth/change-password first",
					nil,
				))
				return
			}
		}
		s.serveWithAudit(w, r, authPrincipal{Source: "ui", Role: "admin"}, next)
	}
}

func verifySameOrigin(r *http.Request) error {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errs.New(errs.CodeForbidden, "cross-site request blocked", "submit requests from the same origin", nil)
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return errs.New(errs.CodeForbidden, "invalid Origin header", "submit requests from the same origin", nil)
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return errs.New(errs.CodeForbidden, "cross-origin request blocked", "Origin must match request Host", nil)
	}
	return nil
}

func (s *Server) clientIP(r *http.Request) string {
	remoteHost := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && h != "" {
		remoteHost = h
	}
	if !s.isTrustedProxy(r.RemoteAddr) {
		return remoteHost
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if cand == "" {
				continue
			}
			if _, err := netip.ParseAddr(cand); err != nil {
				continue
			}
			if !s.isTrustedProxy(cand) {
				return cand
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if _, err := netip.ParseAddr(xri); err == nil {
			return xri
		}
	}
	return remoteHost
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	now := s.now()
	if !s.limiter.allow(ip, now) {
		writeErr(w, errs.New(errs.CodeRateLimited, "too many failed login attempts", "wait briefly before trying again", nil))
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	sess, mustChange, err := s.app.Login(r.Context(), body.Password)
	if err != nil {
		s.limiter.recordFailure(ip, now)
		writeErr(w, err)
		return
	}
	s.limiter.reset(ip)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    sess.Token,
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   s.secureCookie || s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
	writeOK(w, http.StatusOK, map[string]any{
		"username":             sess.Username,
		"must_change_password": mustChange,
		"expires_at":           sess.ExpiresAt.Unix(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(auth.SessionCookieName); err == nil {
		s.app.Sessions().Delete(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   s.secureCookie || s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeOK(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	mustChange, err := s.app.MustChangePassword(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"username":             "admin",
		"must_change_password": mustChange,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	keepToken := ""
	if cookie, err := r.Cookie(auth.SessionCookieName); err == nil {
		keepToken = cookie.Value
	}
	if err := s.app.ChangePassword(r.Context(), keepToken, body.CurrentPassword, body.NewPassword); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"must_change_password": false})
}

func (s *Server) handleGetOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.app.GetOverview(r.Context(), time.Now())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, ov)
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.app.SystemStatus(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, st)
}

func (s *Server) handleSystemApply(w http.ResponseWriter, r *http.Request) {
	status, err := s.app.ForceApply(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, status)
}

func (s *Server) handleSystemRestart(w http.ResponseWriter, r *http.Request) {
	status, err := s.app.RestartMihomo(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, status)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.app.GetSettings(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, settings)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var body service.UpdateSettingsInput
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	settings, err := s.app.UpdateSettings(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, settings)
}

func (s *Server) handleGetSystemConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.app.GetSystemConfig(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, cfg)
}

func (s *Server) handlePutSystemConfig(w http.ResponseWriter, r *http.Request) {
	var body service.SystemConfig
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	cfg, err := s.app.UpdateSystemConfig(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, cfg)
}

func (s *Server) handleGetRenderedConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	cfg, err := s.app.GetRenderedConfig(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, cfg)
}

func (s *Server) handleValidateSystemConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var body service.ValidateSystemConfigInput
	if err := decodeJSONStrict(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.app.ValidateSystemConfig(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	lines := service.DefaultLogLines
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < service.MinLogLines || n > service.MaxLogLines {
			writeErr(w, errs.New(errs.CodeValidationError, "lines must be an integer between 1 and 500", "pass ?lines=100, 200, or 500", err))
			return
		}
		lines = n
	}
	items, exists, err := s.app.ReadRuntimeLogs(lines)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"lines":  items,
		"count":  len(items),
		"exists": exists,
		"source": "mihomo.log",
	})
}

func streamBackupFile(w http.ResponseWriter, f *os.File, name string, size int64) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	tmpPath, name, err := s.app.CreateTempBackup(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	defer func() { _ = os.Remove(tmpPath) }()

	f, err := os.Open(tmpPath)
	if err != nil {
		writeErr(w, errs.New(errs.CodeStoreError, "failed to open generated backup file", "retry backup download", err))
		return
	}
	defer f.Close()

	var size int64 = -1
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	streamBackupFile(w, f, name, size)
}

func (s *Server) handleCreateBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	snap, err := s.app.SaveSnapshot(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, snap)
}

func (s *Server) handleListBackupSnapshots(w http.ResponseWriter, _ *http.Request) {
	items, err := s.app.ListSnapshots()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleDownloadBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	f, snap, err := s.app.OpenSnapshot(name)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer f.Close()
	streamBackupFile(w, f, snap.Name, snap.Size)
}

func (s *Server) handleDeleteBackupSnapshot(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.app.DeleteSnapshot(name); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": name})
}

func (s *Server) handleDetectIP(w http.ResponseWriter, r *http.Request) {
	ips, err := service.DetectPublicIPs(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, ips)
}

func (s *Server) handleOutboundSchemas(w http.ResponseWriter, _ *http.Request) {
	writeOK(w, http.StatusOK, protocol.OutboundSchemas())
}

func (s *Server) handleProtocolSchemas(w http.ResponseWriter, _ *http.Request) {
	all := protocol.All()
	items := make([]map[string]any, 0, len(all))
	for _, p := range all {
		def, _ := p.Defaults()
		items = append(items, map[string]any{
			"name":         p.Name(),
			"label":        p.Label(),
			"capabilities": p.Capabilities(),
			"schema":       p.Schema(),
			"defaults":     json.RawMessage(def),
		})
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleProtocolGenerate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind   string `json:"kind"`
		Cipher string `json:"cipher,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	switch body.Kind {
	case "reality_keypair":
		priv, pub, err := protocol.GenerateRealityKeypair()
		if err != nil {
			writeErr(w, err)
			return
		}
		writeOK(w, http.StatusOK, map[string]any{"private_key": priv, "public_key": pub})
	case "short_id":
		sid, err := protocol.RandomHex(8)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeOK(w, http.StatusOK, map[string]any{"short_id": sid})
	case "uuid":
		u, err := protocol.NewUUID()
		if err != nil {
			writeErr(w, err)
			return
		}
		writeOK(w, http.StatusOK, map[string]any{"uuid": u})
	case "ss2022_psk":
		cipher := strings.TrimSpace(body.Cipher)
		if cipher == "" {
			cipher = protocol.SS2022AES256
		}
		size, err := protocol.SS2022KeyBytes(cipher)
		if err != nil {
			writeErr(w, err)
			return
		}
		psk, err := protocol.RandomBase64Key(size)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeOK(w, http.StatusOK, map[string]any{"psk": psk})
	default:
		writeErr(w, errs.New(errs.CodeValidationError, "unsupported generate kind", "use reality_keypair, short_id, uuid, or ss2022_psk", nil))
	}
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.ListCertificates(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleCreateSelfSignedCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		CommonName string `json:"common_name"`
		ValidDays  int    `json:"valid_days"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	c, err := s.app.GenerateSelfSignedCert(r.Context(), body.Name, body.CommonName, body.ValidDays)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, c)
}

func (s *Server) handleImportCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	c, err := s.app.ImportCert(r.Context(), body.Name, body.CertPEM, body.KeyPEM)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, c)
}

func (s *Server) handleRotateCert(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body service.RotateCertInput
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.app.RotateCertificate(r.Context(), id, body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.DeleteCertificate(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.ListInbounds(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleGetInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	in, err := s.app.GetInbound(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, in)
}

func (s *Server) handleSuggestInboundPort(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if s.nowFn != nil {
		now = s.nowFn()
	}
	if s.portSuggestLimiter != nil && !s.portSuggestLimiter.allow(now) {
		writeErr(w, errs.New(errs.CodeRateLimited, "too many port suggestion requests", "wait a few seconds before trying again", nil))
		return
	}
	q := r.URL.Query()
	protoName := strings.TrimSpace(q.Get("protocol"))
	if protoName == "" {
		writeErr(w, errs.New(errs.CodeValidationError, "protocol query parameter is required", "provide protocol e.g. vless or hysteria2", nil))
		return
	}
	listen := strings.TrimSpace(q.Get("listen"))
	var excludeID int64
	if raw := strings.TrimSpace(q.Get("exclude_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, errs.New(errs.CodeValidationError, "invalid exclude_id query parameter", "provide a non-negative integer id", err))
			return
		}
		excludeID = parsed
	}
	var excludePort int
	if raw := strings.TrimSpace(q.Get("exclude_port")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > 65535 {
			writeErr(w, errs.New(errs.CodeValidationError, "invalid exclude_port query parameter", "provide an integer between 0 and 65535", err))
			return
		}
		excludePort = parsed
	}
	port, err := s.app.SuggestFreePort(r.Context(), protoName, listen, excludeID, excludePort)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]int{"port": port})
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		Protocol   string `json:"protocol"`
		Listen     string `json:"listen"`
		Port       int    `json:"port"`
		PortSpec   string `json:"port_spec"`
		Enabled    *bool  `json:"enabled"`
		CertID     *int64 `json:"cert_id"`
		ConfigJSON string `json:"config_json"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	portSpec := strings.TrimSpace(body.PortSpec)
	port := body.Port
	if portSpec != "" {
		first, err := protocol.FirstPortFromSpec(portSpec)
		if err != nil {
			writeErr(w, err)
			return
		}
		port = first
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	in, err := s.app.CreateInbound(r.Context(), store.Inbound{
		Name:       body.Name,
		Protocol:   body.Protocol,
		Listen:     body.Listen,
		Port:       port,
		PortSpec:   portSpec,
		Enabled:    enabled,
		CertID:     body.CertID,
		ConfigJSON: body.ConfigJSON,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, in)
}

func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Name       string `json:"name"`
		Protocol   string `json:"protocol"`
		Listen     string `json:"listen"`
		Port       int    `json:"port"`
		PortSpec   string `json:"port_spec"`
		Enabled    bool   `json:"enabled"`
		CertID     *int64 `json:"cert_id"`
		ConfigJSON string `json:"config_json"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	portSpec := strings.TrimSpace(body.PortSpec)
	port := body.Port
	if portSpec != "" {
		first, err := protocol.FirstPortFromSpec(portSpec)
		if err != nil {
			writeErr(w, err)
			return
		}
		port = first
	}
	in, err := s.app.UpdateInbound(r.Context(), store.Inbound{
		ID:         id,
		Name:       body.Name,
		Protocol:   body.Protocol,
		Listen:     body.Listen,
		Port:       port,
		PortSpec:   portSpec,
		Enabled:    body.Enabled,
		CertID:     body.CertID,
		ConfigJSON: body.ConfigJSON,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, in)
}

func (s *Server) handleSetInboundEnabled(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	in, err := s.app.SetInboundEnabled(r.Context(), id, body.Enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, in)
}

func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.DeleteInbound(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleParseOutboundURI(w http.ResponseWriter, r *http.Request) {
	if err := requireJSONContentType(r); err != nil {
		writeErr(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var body struct {
		URI string `json:"uri"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, errs.New(errs.CodeValidationError, "invalid JSON request body", "send a JSON object with only the uri field (up to 64 KB)", err))
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeErr(w, errs.New(errs.CodeValidationError, "invalid JSON request body", "send a single JSON object", nil))
		return
	}
	parsed, err := s.app.ParseOutboundURI(r.Context(), body.URI)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, parsed)
}

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.ListOutbounds(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleGetOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	ob, err := s.app.GetOutbound(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, ob)
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		Type       string `json:"type"`
		Server     string `json:"server"`
		Port       int    `json:"port"`
		ConfigJSON string `json:"config_json"`
		Enabled    *bool  `json:"enabled"`
		Note       string `json:"note"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	ob, err := s.app.CreateOutbound(r.Context(), store.Outbound{
		Name:       body.Name,
		Type:       body.Type,
		Server:     body.Server,
		Port:       body.Port,
		ConfigJSON: body.ConfigJSON,
		Enabled:    enabled,
		Note:       body.Note,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, ob)
}

func (s *Server) handleUpdateOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Name       string `json:"name"`
		Type       string `json:"type"`
		Server     string `json:"server"`
		Port       int    `json:"port"`
		ConfigJSON string `json:"config_json"`
		Enabled    bool   `json:"enabled"`
		Note       string `json:"note"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	ob, err := s.app.UpdateOutbound(r.Context(), store.Outbound{
		ID:         id,
		Name:       body.Name,
		Type:       body.Type,
		Server:     body.Server,
		Port:       body.Port,
		ConfigJSON: body.ConfigJSON,
		Enabled:    body.Enabled,
		Note:       body.Note,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, ob)
}

func (s *Server) handleSetOutboundEnabled(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	ob, err := s.app.SetOutboundEnabled(r.Context(), id, body.Enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, ob)
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.DeleteOutbound(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListProxyGroups(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.ListProxyGroups(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleCreateProxyGroup(w http.ResponseWriter, r *http.Request) {
	var body protocol.ProxyGroupSpec
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	g, err := s.app.CreateProxyGroup(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, g)
}

func (s *Server) handleUpdateProxyGroup(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body protocol.ProxyGroupSpec
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	body.ID = id
	g, err := s.app.UpdateProxyGroup(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, g)
}

func (s *Server) handleDeleteProxyGroup(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.DeleteProxyGroup(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleSelectProxyGroup(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	g, err := s.app.SelectProxyGroup(r.Context(), id, body.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, g)
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	rs, err := s.app.GetRules(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rs)
}

func (s *Server) handlePutRules(w http.ResponseWriter, r *http.Request) {
	var body service.RuleSet
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	rs, err := s.app.ReplaceRules(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rs)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	items, err := s.app.ListUsers(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	u, bindings, err := s.app.GetUser(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"user":     u,
		"bindings": bindings,
	})
}

func parseOptionalInt64(raw json.RawMessage, field string) (set bool, val *int64, err error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return false, nil, nil
	}
	if trimmed == "null" {
		return true, nil, nil
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return false, nil, errs.New(errs.CodeValidationError, "invalid "+field, "provide a non-negative integer or null", err)
	}
	return true, &n, nil
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username   string          `json:"username"`
		Note       string          `json:"note"`
		Enabled    *bool           `json:"enabled"`
		QuotaBytes json.RawMessage `json:"quota_bytes"`
		ExpiresAt  json.RawMessage `json:"expires_at"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	_, quota, err := parseOptionalInt64(body.QuotaBytes, "quota_bytes")
	if err != nil {
		writeErr(w, err)
		return
	}
	_, expires, err := parseOptionalInt64(body.ExpiresAt, "expires_at")
	if err != nil {
		writeErr(w, err)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	u, err := s.app.CreateUserWithLimits(r.Context(), body.Username, body.Note, enabled, quota, expires)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Username   string          `json:"username"`
		Note       string          `json:"note"`
		Enabled    bool            `json:"enabled"`
		QuotaBytes json.RawMessage `json:"quota_bytes"`
		ExpiresAt  json.RawMessage `json:"expires_at"`
		ResetDay   *int            `json:"reset_day"`
		InboundIDs json.RawMessage `json:"inbound_ids"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	setQuota, quota, err := parseOptionalInt64(body.QuotaBytes, "quota_bytes")
	if err != nil {
		writeErr(w, err)
		return
	}
	setExpires, expires, err := parseOptionalInt64(body.ExpiresAt, "expires_at")
	if err != nil {
		writeErr(w, err)
		return
	}
	var (
		setInbounds bool
		inboundIDs  []int64
	)
	if raw := bytes.TrimSpace(body.InboundIDs); len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &inboundIDs); err != nil {
			writeErr(w, errs.New(errs.CodeValidationError, "inbound_ids must be an array of integers", "pass an array of inbound IDs or omit inbound_ids", err))
			return
		}
		setInbounds = true
	}
	u, err := s.app.UpdateUserAtomic(r.Context(), service.UserUpdateInput{
		ID:          id,
		Username:    body.Username,
		Note:        body.Note,
		Enabled:     body.Enabled,
		SetQuota:    setQuota,
		QuotaBytes:  quota,
		SetExpires:  setExpires,
		ExpiresAt:   expires,
		ResetDay:    body.ResetDay,
		SetInbounds: setInbounds,
		InboundIDs:  inboundIDs,
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, u)
}

func (s *Server) handleSetUserEnabled(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	u, err := s.app.SetUserEnabled(r.Context(), id, body.Enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.app.DeleteUser(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleReplaceUserInbounds(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body struct {
		InboundIDs []int64 `json:"inbound_ids"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	bindings, err := s.app.ReplaceUserInbounds(r.Context(), id, body.InboundIDs)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, bindings)
}

func parseIPFamilyParam(r *http.Request) (string, error) {
	q := r.URL.Query()
	raw := q.Get("family")
	if strings.TrimSpace(raw) == "" {
		raw = q.Get("ip")
	}
	return service.NormalizeIPFamily(raw)
}

func (s *Server) handleUserLinks(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	family, err := parseIPFamilyParam(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	u, _, err := s.app.GetUser(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	links, err := s.app.UserLinksForFamily(r.Context(), id, r.Host, family)
	if err != nil {
		writeErr(w, err)
		return
	}
	scheme := "http"
	if s.secureCookie || s.isHTTPS(r) {
		scheme = "https"
	}
	base := s.publicURL
	if base == "" {
		base = scheme + "://" + r.Host
	}
	subURL := base + s.activeSubPath() + u.SubToken
	if family == "ipv6" {
		subURL += "?family=ipv6"
	}
	writeOK(w, http.StatusOK, map[string]any{
		"sub_token": u.SubToken,
		"sub_url":   subURL,
		"links":     links,
	})
}

func (s *Server) handleResetUserToken(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	tok, err := s.app.ResetUserSubToken(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"sub_token": tok})
}

func (s *Server) handleResetUserTraffic(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	u, err := s.app.ResetUserTraffic(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, u)
}

func (s *Server) handlePlanExport(w http.ResponseWriter, r *http.Request) {
	reveal := strings.EqualFold(r.URL.Query().Get("reveal"), "true") || r.URL.Query().Get("reveal") == "1"
	doc, yamlStr, err := s.app.ExportState(r.Context(), reveal)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"redacted": !reveal,
		"yaml":     yamlStr,
		"state":    doc,
	})
}

func (s *Server) handlePlanApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAML   string `json:"yaml"`
		DryRun bool   `json:"dry_run"`
		Yes    bool   `json:"yes"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.app.ApplyPlan(r.Context(), body.YAML, body.DryRun, body.Yes)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !body.DryRun && !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-MUI-Source")), "mcp") {
		s.app.RecordAudit(r.Context(), "cli", "", "plan.apply", "state", "applied declarative state")
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handlePlanUndo(w http.ResponseWriter, r *http.Request) {
	res, err := s.app.UndoLastApply(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	s.app.RecordAudit(r.Context(), "cli", "", "plan.undo", res.RestoredSnapshot, "rolled back to snapshot "+res.RestoredSnapshot)
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.app.ListAPITokens(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name      string `json:"name"`
		Role      string `json:"role"`
		ExpiresAt *int64 `json:"expires_at"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	tok, plain, err := s.app.CreateAPIToken(r.Context(), body.Name, body.Role, body.ExpiresAt)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, map[string]any{
		"token":       tok,
		"plain_token": plain,
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	tok, err := s.app.RevokeAPIToken(r.Context(), ref)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, tok)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeErr(w, errs.New(errs.CodeValidationError, "limit must be an integer between 1 and 500", "pass ?limit=50", err))
			return
		}
		limit = n
	}
	source := r.URL.Query().Get("source")
	logs, err := s.app.ListAuditLogs(r.Context(), limit, source)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, logs)
}

func (s *Server) handleVerifyToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	tok, err := s.app.AuthenticateBearerToken(r.Context(), body.Token, time.Now())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, tok)
}

func (s *Server) handleRecordAudit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Source    string `json:"source"`
		TokenName string `json:"token_name"`
		Action    string `json:"action"`
		Target    string `json:"target"`
		Summary   string `json:"summary"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeErr(w, err)
		return
	}
	s.app.RecordAudit(r.Context(), body.Source, body.TokenName, body.Action, body.Target, body.Summary)
	writeOK(w, http.StatusOK, map[string]any{"recorded": true})
}

func (s *Server) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	report := s.app.Diagnose(r.Context(), user, time.Now())
	writeOK(w, http.StatusOK, report)
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	if s.subRateLimiter != nil && !s.subRateLimiter.allow(s.clientIP(r), s.now()) {
		writeErr(w, errs.New(errs.CodeRateLimited, "too many subscription requests", "wait briefly before trying again", nil))
		return
	}
	token := r.PathValue("token")
	target := r.URL.Query().Get("target")
	family, err := parseIPFamilyParam(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	res, err := s.app.RenderSubscriptionCached(r.Context(), token, target, r.Host, family)
	if err != nil {
		writeErr(w, err)
		return
	}
	if res.HasInfo {
		w.Header().Set("Subscription-Userinfo", res.UserInfo)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if res.ETag != "" {
		w.Header().Set("ETag", res.ETag)
		if ifNoneMatchMatches(r.Header.Get("If-None-Match"), res.ETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, res.Body)
}

func ifNoneMatchMatches(headerVal, etag string) bool {
	if headerVal == "" || etag == "" {
		return false
	}
	if strings.TrimSpace(headerVal) == "*" {
		return true
	}
	for _, part := range strings.Split(headerVal, ",") {
		cand := strings.TrimSpace(part)
		cand = strings.TrimPrefix(cand, "W/")
		if cand == etag {
			return true
		}
	}
	return false
}

func acceptEncodingHas(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		name, params, hasParams := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), token) {
			continue
		}
		if hasParams {
			for _, p := range strings.Split(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
					if err != nil || q <= 0 {
						return false
					}
				}
			}
		}
		return true
	}
	return false
}

func staticContentType(cleanPath string) string {
	switch strings.ToLower(filepath.Ext(cleanPath)) {
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".wasm":
		return "application/wasm"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	default:
		if ct := mime.TypeByExtension(filepath.Ext(cleanPath)); ct != "" {
			return ct
		}
		return "application/octet-stream"
	}
}

func serveStaticCompressed(w http.ResponseWriter, r *http.Request, fsys fs.FS, cleanPath string) bool {
	if !fs.ValidPath(cleanPath) {
		return false
	}
	info, err := fs.Stat(fsys, cleanPath)
	if err != nil || info.IsDir() {
		return false
	}
	ae := r.Header.Get("Accept-Encoding")
	servePath := cleanPath
	encoding := ""
	if acceptEncodingHas(ae, "br") {
		if _, err := fs.Stat(fsys, cleanPath+".br"); err == nil {
			servePath = cleanPath + ".br"
			encoding = "br"
		}
	}
	if encoding == "" && acceptEncodingHas(ae, "gzip") {
		if _, err := fs.Stat(fsys, cleanPath+".gz"); err == nil {
			servePath = cleanPath + ".gz"
			encoding = "gzip"
		}
	}
	data, err := fs.ReadFile(fsys, servePath)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	h := w.Header()
	h.Set("Content-Type", staticContentType(cleanPath))
	h.Set("Vary", "Accept-Encoding")
	h.Set("ETag", etag)
	if encoding != "" {
		h.Set("Content-Encoding", encoding)
	}
	if strings.HasPrefix(cleanPath, "assets/") {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "public, max-age=3600")
	}
	if ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

func parseID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errs.New(errs.CodeValidationError, "invalid resource id", "provide a positive integer id", err)
	}
	return id, nil
}

func requireJSONContentType(r *http.Request) error {
	if r.ContentLength == 0 {
		return nil
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return nil
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mt, "application/json") {
		return errs.New(errs.CodeValidationError, "Content-Type must be application/json", "set Content-Type: application/json", err)
	}
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if err := requireJSONContentType(r); err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return errs.New(errs.CodeValidationError, "invalid JSON request body", "send a valid JSON object up to 1MB", err)
	}
	return nil
}

func decodeJSONStrict(w http.ResponseWriter, r *http.Request, dst any) error {
	if err := requireJSONContentType(r); err != nil {
		return err
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errs.New(errs.CodeValidationError, "invalid JSON request body", "send only supported structured fields (log_level, ipv6, dns, sniffer)", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errs.New(errs.CodeValidationError, "invalid JSON request body", "send a single JSON object", err)
	}
	return nil
}

type bearerRedactWriter struct {
	http.ResponseWriter
}

var jsonBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 1024))
	},
}

func writeOK(w http.ResponseWriter, status int, data any) {
	_, isBearer := w.(*bearerRedactWriter)
	dataBytes, err := json.Marshal(data)
	if err != nil {
		writeErr(w, err)
		return
	}
	buf := jsonBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	buf.WriteString(`{"ok":true,"data":`)
	if isBearer && data != nil {
		redact.RedactJSONInto(buf, dataBytes)
	} else {
		buf.Write(dataBytes)
	}
	buf.WriteString("}\n")

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
	if buf.Cap() <= 256*1024 {
		jsonBufPool.Put(buf)
	}
}

func writeErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	msg := "internal server error"
	hint := ""

	var appErr *errs.AppError
	if errors.As(err, &appErr) {
		code = appErr.Code
		msg = appErr.Message
		hint = appErr.Hint
		switch code {
		case errs.CodeUnauthorized:
			status = http.StatusUnauthorized
		case errs.CodeForbidden, errs.CodePasswordChangeReq:
			status = http.StatusForbidden
		case errs.CodeRateLimited:
			status = http.StatusTooManyRequests
		case errs.CodeNotFound:
			status = http.StatusNotFound
		case errs.CodeConflict, errs.CodePortInUse, errs.CodeQuotaExceeded, errs.CodeUserExpired:
			status = http.StatusConflict
		case errs.CodeValidationError, errs.CodeInvalidCert, errs.CodeInvalidConfig, errs.CodeUnsupportedSubTgt, errs.CodeConfigTestFailed:
			status = http.StatusBadRequest
		case errs.CodeMihomoUnavailable, errs.CodeMihomoNotFound, errs.CodeConfigReloadFail, errs.CodeConfigRollback:
			status = http.StatusBadGateway
		}
	} else {
		log.Printf("m-ui: unhandled error: %v", err)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      false,
		"error":   code,
		"message": msg,
		"hint":    hint,
	})
}
