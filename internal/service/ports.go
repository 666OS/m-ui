package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

const (
	portProtoTCP uint8 = 1 << iota
	portProtoUDP

	maxOSProbePorts = 256
	freePortMin     = 10000
	freePortMax     = 60000
	freePortRetries = 128
)

var (
	suggestPortProbeSem = make(chan struct{}, 4)

	ipv6ProbeOnce      sync.Once
	ipv6ProbeOK        bool
	defaultListenProbe = isIPv6BindAvailable
)

func isIPv6BindAvailable() bool {
	ipv6ProbeOnce.Do(func() {
		ln, err := net.Listen("tcp6", "[::]:0")
		if err != nil {
			return
		}
		_ = ln.Close()
		ipv6ProbeOK = true
	})
	return ipv6ProbeOK
}

func defaultListenAddrWithProbe(probe func() bool) string {
	if probe != nil && probe() {
		return "::"
	}
	return "0.0.0.0"
}

func DefaultListenAddr() string {
	return defaultListenAddrWithProbe(defaultListenProbe)
}

type portInterval struct {
	start int
	end   int
}

type InboundPortConflict struct {
	First  store.Inbound
	Second store.Inbound
	Port   int
}

func protoTransportMask(protoName string) uint8 {
	p, err := protocol.Get(protoName)
	if err != nil {
		return 0
	}
	switch p.Capabilities().Network {
	case "TCP":
		return portProtoTCP
	case "UDP":
		return portProtoUDP
	case "TCP+UDP":
		return portProtoTCP | portProtoUDP
	default:
		return 0
	}
}

func parseListenAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = "::"
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func listenAddrsOverlap(a, b string) bool {
	na := strings.TrimSpace(a)
	if na == "" {
		na = "::"
	}
	nb := strings.TrimSpace(b)
	if nb == "" {
		nb = "::"
	}
	aa, okA := parseListenAddr(na)
	ab, okB := parseListenAddr(nb)
	if !okA || !okB {
		return strings.EqualFold(na, nb)
	}
	if aa.IsUnspecified() {
		if aa.Is6() {
			return true
		}
		return ab.Is4() || (ab.Is6() && ab.IsUnspecified())
	}
	if ab.IsUnspecified() {
		if ab.Is6() {
			return true
		}
		return aa.Is4()
	}
	return aa == ab
}

func parsePortIntervals(port int, portSpec string) []portInterval {
	spec := strings.TrimSpace(portSpec)
	if spec == "" {
		if port >= 1 && port <= 65535 {
			return []portInterval{{start: port, end: port}}
		}
		return nil
	}
	var out []portInterval
	for _, seg := range strings.Split(strings.ReplaceAll(spec, "/", ","), ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if strings.Contains(seg, "-") {
			parts := strings.Split(seg, "-")
			if len(parts) == 2 {
				s, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
				e, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
				if err1 == nil && err2 == nil && s <= e {
					if s < 1 {
						s = 1
					}
					if e > 65535 {
						e = 65535
					}
					if s <= e {
						out = append(out, portInterval{start: s, end: e})
					}
				}
			}
			continue
		}
		if p, err := strconv.Atoi(seg); err == nil && p >= 1 && p <= 65535 {
			out = append(out, portInterval{start: p, end: p})
		}
	}
	return out
}

func intervalContains(intervals []portInterval, p int) bool {
	for _, iv := range intervals {
		if p >= iv.start && p <= iv.end {
			return true
		}
	}
	return false
}

func intervalsOverlap(a, b []portInterval) (bool, int) {
	for _, ia := range a {
		for _, ib := range b {
			lo := ia.start
			if ib.start > lo {
				lo = ib.start
			}
			hi := ia.end
			if ib.end < hi {
				hi = ib.end
			}
			if lo <= hi {
				return true, lo
			}
		}
	}
	return false, 0
}

func effectivePortExpr(in store.Inbound) string {
	if s := strings.TrimSpace(in.PortSpec); s != "" {
		return s
	}
	return strconv.Itoa(in.Port)
}

func inboundsPortConflict(a, b store.Inbound) (bool, int) {
	if !listenAddrsOverlap(a.Listen, b.Listen) {
		return false, 0
	}
	if protoTransportMask(a.Protocol)&protoTransportMask(b.Protocol) == 0 {
		return false, 0
	}
	return intervalsOverlap(
		parsePortIntervals(a.Port, a.PortSpec),
		parsePortIntervals(b.Port, b.PortSpec),
	)
}

func findInboundPortConflicts(inbounds []store.Inbound) []InboundPortConflict {
	var conflicts []InboundPortConflict
	for i := 0; i < len(inbounds); i++ {
		if !inbounds[i].Enabled {
			continue
		}
		for j := i + 1; j < len(inbounds); j++ {
			if !inbounds[j].Enabled {
				continue
			}
			if ok, port := inboundsPortConflict(inbounds[i], inbounds[j]); ok {
				conflicts = append(conflicts, InboundPortConflict{
					First:  inbounds[i],
					Second: inbounds[j],
					Port:   port,
				})
			}
		}
	}
	return conflicts
}

func (a *App) checkInboundInternalConflicts(ctx context.Context, candidate store.Inbound) error {
	existing, err := a.store.ListInbounds(ctx, true)
	if err != nil {
		return err
	}
	for _, other := range existing {
		if candidate.ID > 0 && other.ID == candidate.ID {
			continue
		}
		if ok, hitPort := inboundsPortConflict(candidate, other); ok {
			return errs.New(
				errs.CodePortInUse,
				fmt.Sprintf("port %d conflicts with inbound %q (%s %s:%s)", hitPort, other.Name, other.Protocol, other.Listen, effectivePortExpr(other)),
				"choose another port or adjust port_spec",
				nil,
			)
		}
	}
	return nil
}

func (a *App) probePortIntervals(listen, proto string, intervals, owned []portInterval, checked map[int]bool) error {
	if a.inbounds.portChecker == nil {
		return nil
	}
	probed := 0
	tryPort := func(p int) (bool, error) {
		if p < 1 || p > 65535 || intervalContains(owned, p) || checked[p] {
			return true, nil
		}
		if probed >= maxOSProbePorts {
			return false, nil
		}
		checked[p] = true
		probed++
		if err := a.inbounds.portChecker(listen, p, proto); err != nil {
			return false, err
		}
		return true, nil
	}
	for _, iv := range intervals {
		cont, err := tryPort(iv.start)
		if err != nil {
			return err
		}
		if !cont {
			return nil
		}
		if iv.end > iv.start {
			cont, err = tryPort(iv.end)
			if err != nil {
				return err
			}
			if !cont {
				return nil
			}
		}
		for p := iv.start + 1; p < iv.end; p++ {
			cont, err = tryPort(p)
			if err != nil {
				return err
			}
			if !cont {
				return nil
			}
		}
	}
	return nil
}

func (a *App) checkInboundPortCreate(ctx context.Context, in store.Inbound) error {
	if !in.Enabled {
		return nil
	}
	if err := a.checkInboundInternalConflicts(ctx, in); err != nil {
		return err
	}
	if a.inbounds.portChecker == nil {
		return nil
	}
	intervals := parsePortIntervals(in.Port, in.PortSpec)
	checked := map[int]bool{}
	if in.Port >= 1 && in.Port <= 65535 {
		checked[in.Port] = true
		if err := a.inbounds.portChecker(in.Listen, in.Port, in.Protocol); err != nil {
			return err
		}
	}
	return a.probePortIntervals(in.Listen, in.Protocol, intervals, nil, checked)
}

func (a *App) checkInboundPortUpdate(ctx context.Context, prev, next store.Inbound) error {
	if !next.Enabled {
		return nil
	}
	if err := a.checkInboundInternalConflicts(ctx, next); err != nil {
		return err
	}
	if a.inbounds.portChecker == nil {
		return nil
	}
	reenabling := !prev.Enabled && next.Enabled
	listenChanged := !listenAddrsOverlap(prev.Listen, next.Listen) || strings.TrimSpace(prev.Listen) != strings.TrimSpace(next.Listen)
	protoChanged := prev.Protocol != next.Protocol

	var owned []portInterval
	if prev.Enabled && !listenChanged && !protoChanged {
		owned = parsePortIntervals(prev.Port, prev.PortSpec)
	}
	checked := map[int]bool{}
	if (reenabling || next.Port != prev.Port || listenChanged || protoChanged) && next.Port >= 1 && next.Port <= 65535 {
		if !intervalContains(owned, next.Port) {
			checked[next.Port] = true
			if err := a.inbounds.portChecker(next.Listen, next.Port, next.Protocol); err != nil {
				return err
			}
		}
	}
	if !reenabling && next.PortSpec == prev.PortSpec && !listenChanged && !protoChanged {
		return nil
	}
	return a.probePortIntervals(next.Listen, next.Protocol, parsePortIntervals(next.Port, next.PortSpec), owned, checked)
}

func randomPortInRange(lo, hi int) (int, error) {
	span := hi - lo + 1
	n, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return 0, err
	}
	return lo + int(n.Int64()), nil
}

func (a *App) SuggestFreePort(ctx context.Context, protoName, listen string, excludeID int64, excludePort int) (int, error) {
	select {
	case suggestPortProbeSem <- struct{}{}:
		defer func() { <-suggestPortProbeSem }()
	default:
		return 0, errs.New(errs.CodeRateLimited, "too many concurrent port suggestion probes", "wait a moment and retry", nil)
	}
	proto, err := protocol.Get(protoName)
	if err != nil {
		return 0, err
	}
	listen = strings.TrimSpace(listen)
	if listen == "" {
		listen = DefaultListenAddr()
	}
	targetMask := protoTransportMask(proto.Name())

	inbounds, err := a.store.ListInbounds(ctx, true)
	if err != nil {
		return 0, err
	}

	var occupied [65536]uint8
	for _, other := range inbounds {
		if excludeID > 0 && other.ID == excludeID {
			continue
		}
		if !listenAddrsOverlap(other.Listen, listen) {
			continue
		}
		otherMask := protoTransportMask(other.Protocol)
		for _, iv := range parsePortIntervals(other.Port, other.PortSpec) {
			for p := iv.start; p <= iv.end; p++ {
				occupied[p] |= otherMask
			}
		}
	}

	isFree := func(p int) bool {
		if p < 1 || p > 65535 {
			return false
		}
		if occupied[p]&targetMask != 0 {
			return false
		}
		if a.inbounds.portChecker != nil && a.inbounds.portChecker(listen, p, proto.Name()) != nil {
			return false
		}
		return true
	}

	tried := make(map[int]bool, freePortRetries)
	if excludePort >= 1 && excludePort <= 65535 {
		tried[excludePort] = true
	}
	for i := 0; i < freePortRetries; i++ {
		p, err := randomPortInRange(freePortMin, freePortMax)
		if err != nil {
			return 0, errs.New(errs.CodeStoreError, "failed to generate random port", "retry the request", err)
		}
		if tried[p] {
			continue
		}
		tried[p] = true
		if isFree(p) {
			return p, nil
		}
	}

	probes := 0
	for p := freePortMin; p <= freePortMax && probes < freePortRetries; p++ {
		if tried[p] || occupied[p]&targetMask != 0 {
			continue
		}
		probes++
		if isFree(p) {
			return p, nil
		}
	}

	if excludePort >= freePortMin && excludePort <= freePortMax && isFree(excludePort) {
		return excludePort, nil
	}

	return 0, errs.New(
		errs.CodePortInUse,
		fmt.Sprintf("no free %s port available on %s in range %d-%d", proto.Capabilities().Network, listen, freePortMin, freePortMax),
		"choose a port manually or free an occupied listener",
		nil,
	)
}
