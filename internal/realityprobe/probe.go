package realityprobe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultPerTargetTimeout = 4 * time.Second
	defaultScanTimeout      = 12 * time.Second
	defaultConcurrency      = 4
	defaultLatencyWindow    = 120 * time.Millisecond
	maxResponseHeaderBytes  = 64 * 1024
	maxTraceBodyBytes       = 4 * 1024

	DefaultDisclaimer = "Checks curated candidates for TLS 1.3/h2 handshake compatibility, redirects, and known CDN signals only; it does not guarantee protection against fallback traffic abuse."
)

var (
	ErrScanInProgress = errors.New("reality target scan already in progress")

	sharedCDNCNAMESuffixes = []string{
		".cloudflare.net",
		".cloudflare.com",
		".cloudflaressl.com",
		".fastly.net",
		".fastlylb.net",
		".akamaiedge.net",
		".akamai.net",
		".akamaized.net",
		".edgekey.net",
		".edgesuite.net",
		".cloudfront.net",
		".azureedge.net",
		".azurefd.net",
		".trafficmanager.net",
		".b-cdn.net",
		".bunnycdn.com",
		".alicdn.com",
		".tencent-cloud.net",
		".cdngslb.com",
		".netlify.app",
		".vercel-dns.com",
		".pages.dev",
	}

	sharedCDNServerTokens = []string{
		"cloudflare",
		"akamai",
		"cloudfront",
		"bunnycdn",
		"gcore",
		"incapsula",
		"imperva",
		"sucuri",
	}
)

type CandidateResult struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Dest       string `json:"dest"`
	Category   string `json:"category"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	TLSRTTMs   int64  `json:"tls_rtt_ms,omitempty"`
	TLSVersion string `json:"tls_version,omitempty"`
	ALPN       string `json:"alpn,omitempty"`
	KeyShare   string `json:"key_share,omitempty"`
}

type ScanReport struct {
	Selected        *CandidateResult  `json:"selected"`
	Candidates      []CandidateResult `json:"candidates"`
	Results         []CandidateResult `json:"results"`
	CheckedCount    int               `json:"checked_count"`
	EligibleCount   int               `json:"eligible_count"`
	CatalogVersion  int               `json:"catalog_version"`
	CatalogReviewed string            `json:"catalog_reviewed_at"`
	ScannedAt       string            `json:"scanned_at"`
	Disclaimer      string            `json:"disclaimer"`
}

type Resolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Scanner struct {
	catalog          Catalog
	resolver         Resolver
	rootCAs          *x509.CertPool
	perTargetTimeout time.Duration
	scanTimeout      time.Duration
	concurrency      int
	latencyWindow    time.Duration
	randIntn         func(n int) int
	nowFn            func() time.Time
	allowNonPublic   bool
	checkTrace       bool

	mu       sync.Mutex
	inFlight bool
}

func NewDefaultScanner() (*Scanner, error) {
	cat, err := LoadCatalog()
	if err != nil {
		return nil, err
	}
	return &Scanner{
		catalog:          cat,
		resolver:         net.DefaultResolver,
		perTargetTimeout: defaultPerTargetTimeout,
		scanTimeout:      defaultScanTimeout,
		concurrency:      defaultConcurrency,
		latencyWindow:    defaultLatencyWindow,
		randIntn:         cryptoRandIntn,
		nowFn:            time.Now,
		checkTrace:       true,
	}, nil
}

type funcFailResolver struct {
	fn func(ctx context.Context) error
}

func (f funcFailResolver) LookupCNAME(ctx context.Context, _ string) (string, error) {
	return "", f.fn(ctx)
}

func (f funcFailResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	return nil, f.fn(ctx)
}

// NewScannerForTest creates a scanner backed by a deterministic failing resolver for integration tests.
func NewScannerForTest(cat Catalog, failFn func(ctx context.Context) error) *Scanner {
	return &Scanner{
		catalog:          cat,
		resolver:         funcFailResolver{fn: failFn},
		perTargetTimeout: 3 * time.Second,
		scanTimeout:      5 * time.Second,
		concurrency:      1,
		latencyWindow:    defaultLatencyWindow,
		randIntn:         cryptoRandIntn,
		nowFn:            time.Now,
	}
}

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func MatchCDNCNAME(cname string) (string, bool) {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
	if norm == "" {
		return "", false
	}
	for _, suffix := range sharedCDNCNAMESuffixes {
		bare := strings.TrimPrefix(suffix, ".")
		if norm == bare || strings.HasSuffix(norm, suffix) {
			return "cdn_cname:" + bare, true
		}
	}
	return "", false
}

func DetectCDNHeaders(h http.Header) (string, bool) {
	if h.Get("Cf-Ray") != "" || h.Get("Cf-Cache-Status") != "" {
		return "cdn_header:cloudflare", true
	}
	if h.Get("X-Amz-Cf-Id") != "" || h.Get("X-Amz-Cf-Pop") != "" {
		return "cdn_header:cloudfront", true
	}
	if h.Get("X-Fastly-Request-Id") != "" || h.Get("Fastly-Restarts") != "" {
		return "cdn_header:fastly", true
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("X-Served-By"))), "cache-") &&
		(h.Get("X-Cache") != "" || h.Get("X-Timer") != "") {
		return "cdn_header:fastly", true
	}
	if h.Get("X-Akamai-Transformed") != "" || h.Get("Akamai-Grn") != "" || h.Get("X-Akamai-Request-Id") != "" {
		return "cdn_header:akamai", true
	}
	if h.Get("Cdn-Pullzone") != "" || h.Get("Cdn-Requestid") != "" {
		return "cdn_header:bunnycdn", true
	}
	server := strings.ToLower(strings.TrimSpace(h.Get("Server")))
	for _, token := range sharedCDNServerTokens {
		if strings.Contains(server, token) {
			return "cdn_server:" + token, true
		}
	}
	return "", false
}

func isCloudflareTraceBody(body string) bool {
	return strings.Contains(body, "fl=") &&
		strings.Contains(body, "colo=") &&
		strings.Contains(body, "visit_scheme=")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	default:
		return "unknown"
	}
}

func curveName(id tls.CurveID) string {
	switch id {
	case tls.X25519:
		return "X25519"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return id.String()
	}
}

func isAllowedKeyShare(id tls.CurveID) bool {
	return id == tls.X25519 || id == tls.X25519MLKEM768
}

func (s *Scanner) Scan(ctx context.Context) (ScanReport, error) {
	s.mu.Lock()
	if s.inFlight {
		s.mu.Unlock()
		return ScanReport{}, ErrScanInProgress
	}
	s.inFlight = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inFlight = false
		s.mu.Unlock()
	}()

	scanCtx, cancel := context.WithTimeout(ctx, s.scanTimeout)
	defer cancel()

	targets := s.catalog.EnabledTargets()
	results := make([]CandidateResult, len(targets))

	workers := s.concurrency
	if workers <= 0 {
		workers = defaultConcurrency
	}
	if workers > len(targets) && len(targets) > 0 {
		workers = len(targets)
	}

	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = s.probeTarget(scanCtx, targets[idx])
			}
		}()
	}
	wg.Wait()

	eligible := make([]CandidateResult, 0, len(results))
	for _, r := range results {
		if r.Status == "ok" {
			eligible = append(eligible, r)
		}
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		if eligible[i].TLSRTTMs != eligible[j].TLSRTTMs {
			return eligible[i].TLSRTTMs < eligible[j].TLSRTTMs
		}
		return eligible[i].Host < eligible[j].Host
	})

	selected := s.selectCandidate(eligible)
	return ScanReport{
		Selected:        selected,
		Candidates:      eligible,
		Results:         results,
		CheckedCount:    len(results),
		EligibleCount:   len(eligible),
		CatalogVersion:  s.catalog.Version,
		CatalogReviewed: s.catalog.ReviewedAt,
		ScannedAt:       s.nowFn().UTC().Format(time.RFC3339),
		Disclaimer:      DefaultDisclaimer,
	}, nil
}

func (s *Scanner) selectCandidate(eligible []CandidateResult) *CandidateResult {
	if len(eligible) == 0 {
		return nil
	}
	minRTT := eligible[0].TLSRTTMs
	windowMs := s.latencyWindow.Milliseconds()
	if windowMs <= 0 {
		windowMs = defaultLatencyWindow.Milliseconds()
	}
	threshold := minRTT + windowMs
	if doubled := minRTT * 2; doubled > threshold {
		threshold = doubled
	}
	poolSize := 0
	for _, c := range eligible {
		if c.TLSRTTMs <= threshold {
			poolSize++
		} else {
			break
		}
	}
	if poolSize <= 0 {
		poolSize = 1
	}
	pickFn := s.randIntn
	if pickFn == nil {
		pickFn = cryptoRandIntn
	}
	idx := pickFn(poolSize)
	if idx < 0 || idx >= poolSize {
		idx = 0
	}
	chosen := eligible[idx]
	return &chosen
}

func (s *Scanner) probeTarget(parent context.Context, target CatalogTarget) CandidateResult {
	res := CandidateResult{
		Host:     target.Host,
		Port:     target.Port,
		Dest:     net.JoinHostPort(target.Host, strconv.Itoa(target.Port)),
		Category: target.Category,
		Status:   "rejected",
	}

	ctx, cancel := context.WithTimeout(parent, s.perTargetTimeout)
	defer cancel()

	if ctx.Err() != nil {
		res.Reason = "timeout"
		return res
	}

	if cname, err := s.resolver.LookupCNAME(ctx, target.Host); err == nil {
		if reason, matched := MatchCDNCNAME(cname); matched {
			res.Reason = reason
			return res
		}
	}

	addrs, err := s.resolver.LookupNetIP(ctx, "ip", target.Host)
	if err != nil {
		if ctx.Err() != nil {
			res.Reason = "timeout"
		} else {
			res.Reason = "dns_error"
		}
		return res
	}

	var validIPs []netip.Addr
	if s.allowNonPublic {
		if len(addrs) == 0 {
			res.Reason = "dns_empty"
			return res
		}
		validIPs = addrs
	} else {
		validIPs, err = ValidateResolvedIPs(addrs)
		if err != nil {
			res.Reason = err.Error()
			return res
		}
	}

	pinnedIP := validIPs[0]
	for _, ip := range validIPs {
		if ip.Is4() {
			pinnedIP = ip
			break
		}
	}
	pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(target.Port))

	dialer := &net.Dialer{Timeout: s.perTargetTimeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, "tcp", pinnedAddr)
		},
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    s.perTargetTimeout,
		ResponseHeaderTimeout:  s.perTargetTimeout,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		DisableKeepAlives:      false,
		TLSClientConfig: &tls.Config{
			ServerName:         target.Host,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"h2"},
			RootCAs:            s.rootCAs,
			InsecureSkipVerify: false,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   s.perTargetTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var (
		traceMu   sync.Mutex
		hsStart   time.Time
		hsElapsed time.Duration
		hsState   tls.ConnectionState
		hasState  bool
	)
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			traceMu.Lock()
			hsStart = time.Now()
			traceMu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			traceMu.Lock()
			if !hsStart.IsZero() && hsElapsed == 0 {
				hsElapsed = time.Since(hsStart)
			}
			if err == nil && !hasState {
				hsState = state
				hasState = true
			}
			traceMu.Unlock()
		},
	}

	headURL := "https://" + net.JoinHostPort(target.Host, strconv.Itoa(target.Port)) + "/"
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodHead, headURL, nil)
	if err != nil {
		res.Reason = "request_error"
		return res
	}
	req.Host = target.Host

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			res.Reason = "timeout"
		} else {
			res.Reason = classifyProbeErr(err)
		}
		return res
	}
	_ = resp.Body.Close()

	traceMu.Lock()
	state := hsState
	okState := hasState
	elapsed := hsElapsed
	traceMu.Unlock()
	if !okState && resp.TLS != nil {
		state = *resp.TLS
		okState = true
	}
	if !okState {
		res.Reason = "tls_missing_state"
		return res
	}
	res.TLSRTTMs = elapsed.Milliseconds()
	res.TLSVersion = tlsVersionName(state.Version)
	res.ALPN = state.NegotiatedProtocol
	res.KeyShare = curveName(state.CurveID)

	if state.Version != tls.VersionTLS13 {
		res.Reason = "tls_version:" + res.TLSVersion
		return res
	}
	if state.NegotiatedProtocol != "h2" {
		res.Reason = "alpn:" + state.NegotiatedProtocol
		return res
	}
	if !isAllowedKeyShare(state.CurveID) {
		res.Reason = "key_share:" + res.KeyShare
		return res
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		res.Reason = "redirect:" + strconv.Itoa(resp.StatusCode)
		return res
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Reason = "http_status:" + strconv.Itoa(resp.StatusCode)
		return res
	}
	if reason, hit := DetectCDNHeaders(resp.Header); hit {
		res.Reason = reason
		return res
	}

	if s.checkTrace && s.hasCloudflareTrace(ctx, client, target) {
		res.Reason = "cdn_trace:cloudflare"
		return res
	}

	res.Status = "ok"
	return res
}

func (s *Scanner) hasCloudflareTrace(ctx context.Context, client *http.Client, target CatalogTarget) bool {
	traceURL := "https://" + net.JoinHostPort(target.Host, strconv.Itoa(target.Port)) + "/cdn-cgi/trace"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return false
	}
	req.Host = target.Host
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, maxTraceBodyBytes))
	if err != nil {
		return false
	}
	return isCloudflareTraceBody(string(buf))
}

func classifyProbeErr(err error) string {
	var certErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &invalidErr) {
		return "tls_cert_invalid"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "tls") || strings.Contains(msg, "certificate") || strings.Contains(msg, "protocol version") {
		return "tls_error"
	}
	return "connect_error"
}
