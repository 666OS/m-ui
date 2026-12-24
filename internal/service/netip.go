package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	echoRequestTimeout = 3 * time.Second
	maxEchoBodyBytes   = 128
	detectIPCacheTTL   = 30 * time.Second
)

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	docV6Prefix = netip.MustParsePrefix("2001:db8::/32")

	defaultEchoIPv4URLs = []string{
		"https://api4.ipify.org",
		"https://ipv4.icanhazip.com",
	}
	defaultEchoIPv6URLs = []string{
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
	}

	defaultIPDetector = newIPDetector()
)

type DetectedIPs struct {
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

func cloneDetectedIPs(in DetectedIPs) DetectedIPs {
	out := DetectedIPs{
		IPv4: make([]string, len(in.IPv4)),
		IPv6: make([]string, len(in.IPv6)),
	}
	copy(out.IPv4, in.IPv4)
	copy(out.IPv6, in.IPv6)
	return out
}

type ipDetector struct {
	ipv4URLs   []string
	ipv6URLs   []string
	timeout    time.Duration
	cacheTTL   time.Duration
	nowFn      func() time.Time
	localIPsFn func() (DetectedIPs, error)
	clientFn   func(network string, timeout time.Duration) *http.Client

	mu         sync.Mutex
	cached     DetectedIPs
	hasCached  bool
	cacheUntil time.Time
}

func newIPDetector() *ipDetector {
	return &ipDetector{
		ipv4URLs:   defaultEchoIPv4URLs,
		ipv6URLs:   defaultEchoIPv6URLs,
		timeout:    echoRequestTimeout,
		cacheTTL:   detectIPCacheTTL,
		nowFn:      time.Now,
		localIPsFn: DetectLocalPublicIPs,
		clientFn:   defaultEchoClient,
	}
}

func defaultEchoClient(network string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("redirect to non-https scheme rejected")
			}
			return nil
		},
	}
}

func parsePublicEchoIP(raw string, wantV6 bool) (string, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	addr = addr.Unmap()
	if !isPublicIP(addr) {
		return "", errors.New("non-public IP returned")
	}
	if wantV6 && !addr.Is6() {
		return "", errors.New("expected IPv6 address")
	}
	if !wantV6 && !addr.Is4() {
		return "", errors.New("expected IPv4 address")
	}
	return addr.String(), nil
}

func (d *ipDetector) fetchEchoIPFromURL(ctx context.Context, client *http.Client, rawURL string, wantV6 bool) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", errors.New("invalid echo provider URL")
	}
	reqCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEchoBodyBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxEchoBodyBytes {
		return "", errors.New("echo response too large")
	}
	return parsePublicEchoIP(string(body), wantV6)
}

func (d *ipDetector) fetchFirstEchoIP(ctx context.Context, urls []string, wantV6 bool) string {
	if len(urls) == 0 {
		return ""
	}
	network := "tcp4"
	if wantV6 {
		network = "tcp6"
	}
	client := d.clientFn(network, d.timeout)
	if client == nil {
		return ""
	}
	for _, rawURL := range urls {
		if ctx.Err() != nil {
			return ""
		}
		ip, err := d.fetchEchoIPFromURL(ctx, client, rawURL, wantV6)
		if err == nil && ip != "" {
			return ip
		}
	}
	return ""
}

func (d *ipDetector) detect(ctx context.Context) (DetectedIPs, error) {
	now := d.nowFn()
	d.mu.Lock()
	if d.hasCached && now.Before(d.cacheUntil) {
		out := cloneDetectedIPs(d.cached)
		d.mu.Unlock()
		return out, nil
	}
	d.mu.Unlock()

	var echoV4, echoV6 string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		echoV4 = d.fetchFirstEchoIP(ctx, d.ipv4URLs, false)
	}()
	go func() {
		defer wg.Done()
		echoV6 = d.fetchFirstEchoIP(ctx, d.ipv6URLs, true)
	}()
	wg.Wait()

	local, localErr := d.localIPsFn()
	out := DetectedIPs{
		IPv4: []string{},
		IPv6: []string{},
	}
	if echoV4 != "" {
		out.IPv4 = []string{echoV4}
	} else if localErr == nil && len(local.IPv4) > 0 {
		out.IPv4 = append(out.IPv4, local.IPv4...)
	}
	if echoV6 != "" {
		out.IPv6 = []string{echoV6}
	} else if localErr == nil && len(local.IPv6) > 0 {
		out.IPv6 = append(out.IPv6, local.IPv6...)
	}
	if echoV4 == "" && echoV6 == "" && localErr != nil {
		return out, localErr
	}

	if ctx.Err() == nil && d.cacheTTL > 0 {
		d.mu.Lock()
		d.cached = cloneDetectedIPs(out)
		d.hasCached = true
		d.cacheUntil = d.nowFn().Add(d.cacheTTL)
		d.mu.Unlock()
	}
	return out, nil
}

func DetectPublicIPs(ctx context.Context) (DetectedIPs, error) {
	return defaultIPDetector.detect(ctx)
}

func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is4() && cgnatPrefix.Contains(addr) {
		return false
	}
	if addr.Is6() && docV6Prefix.Contains(addr) {
		return false
	}
	return true
}

func classifyPublicIPs(addrs []netip.Addr) DetectedIPs {
	seen4 := map[string]struct{}{}
	seen6 := map[string]struct{}{}
	out := DetectedIPs{
		IPv4: []string{},
		IPv6: []string{},
	}
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !isPublicIP(addr) {
			continue
		}
		s := addr.String()
		if addr.Is4() {
			if _, ok := seen4[s]; !ok {
				seen4[s] = struct{}{}
				out.IPv4 = append(out.IPv4, s)
			}
		} else if addr.Is6() {
			if _, ok := seen6[s]; !ok {
				seen6[s] = struct{}{}
				out.IPv6 = append(out.IPv6, s)
			}
		}
	}
	sort.Strings(out.IPv4)
	sort.Strings(out.IPv6)
	return out
}

func DetectLocalPublicIPs() (DetectedIPs, error) {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return DetectedIPs{IPv4: []string{}, IPv6: []string{}}, errs.New(
			errs.CodeStoreError,
			fmt.Sprintf("failed to inspect local network interfaces: %v", err),
			"ensure AF_NETLINK is allowed in systemd RestrictAddressFamilies",
			err,
		)
	}
	addrs := make([]netip.Addr, 0, len(ifAddrs))
	for _, a := range ifAddrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
			addrs = append(addrs, addr)
		}
	}
	return classifyPublicIPs(addrs), nil
}
