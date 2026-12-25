package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type tokenSnapshot struct {
	seq          uint64
	byHash       map[string]store.APIToken
	list         []store.APIToken
}

type subCacheKey struct {
	userID int64
	family string
	target string
	host   string
}

type subCacheEntry struct {
	body string
	etag string
}

type stateSnapshot struct {
	configSeq          uint64
	trafficSeq         uint64
	mustChangePassword bool
	publicHost         string
	publicHostIPv6     string
	inbounds           []store.Inbound
	inboundByID        map[int64]store.Inbound
	boundInboundIDs    map[int64]bool
	users              []store.User
	userByID           map[int64]store.User
	userBySubToken     map[string]store.User
	bindingsByUser     map[int64][]store.InboundUserRecord
	certMeta           []store.Certificate
	certRefByID        map[int64]*protocol.CertRef
	outboundsTotal     int
	outboundsEnabled   int
	proxyGroupCount    int
	rulesCount         int
	matchOutbound      string

	subMu    sync.Mutex
	subCache map[subCacheKey]subCacheEntry
}

func (a *App) loadTokenSnapshot(ctx context.Context) (*tokenSnapshot, error) {
	curSeq := a.store.TokenSeq()
	if snap := a.tokenCache.Load(); snap != nil && snap.seq == curSeq {
		return snap, nil
	}
	a.tokenCacheMu.Lock()
	defer a.tokenCacheMu.Unlock()
	curSeq = a.store.TokenSeq()
	if snap := a.tokenCache.Load(); snap != nil && snap.seq == curSeq {
		return snap, nil
	}
	list, err := a.store.ListAPITokens(ctx)
	if err != nil {
		return nil, err
	}
	byHash := make(map[string]store.APIToken, len(list))
	for _, t := range list {
		byHash[t.TokenHash] = t
	}
	snap := &tokenSnapshot{
		seq:    curSeq,
		byHash: byHash,
		list:   list,
	}
	a.tokenCache.Store(snap)
	return snap, nil
}

func (a *App) loadStateSnapshot(ctx context.Context) (*stateSnapshot, error) {
	cSeq := a.store.ConfigSeq()
	tSeq := a.store.TrafficSeq()
	if snap := a.stateCache.Load(); snap != nil && snap.configSeq == cSeq && snap.trafficSeq == tSeq {
		return snap, nil
	}
	a.stateCacheMu.Lock()
	defer a.stateCacheMu.Unlock()
	cSeq = a.store.ConfigSeq()
	tSeq = a.store.TrafficSeq()
	if prev := a.stateCache.Load(); prev != nil && prev.configSeq == cSeq && prev.trafficSeq == tSeq {
		return prev, nil
	}
	prev := a.stateCache.Load()

	var (
		mustChangeStr   string
		mustChangeOK    bool
		publicHost      string
		publicHostIPv6  string
		inbounds        []store.Inbound
		users           []store.User
		outbounds       []store.Outbound
		certMeta        []store.Certificate
		groupCount      int
		rulesCount      int
		matchOutbound   string
		allBindings     map[int64][]store.InboundUserRecord
		boundCounts     map[int64]int
		boundInboundIDs map[int64]bool
		snellOwners     map[int64]store.InboundOwner
		usages          map[string][]store.OutboundUsage
		err             error
	)

	if prev != nil && prev.configSeq == cSeq {
		users, err = a.store.ListUsers(ctx)
		if err != nil {
			return nil, err
		}
		inbounds, err = a.store.ListInbounds(ctx, false)
		if err != nil {
			return nil, err
		}
		inboundByID := make(map[int64]store.Inbound, len(inbounds))
		for i := range inbounds {
			if old, ok := prev.inboundByID[inbounds[i].ID]; ok {
				inbounds[i].UsedBy = old.UsedBy
				inbounds[i].BoundUsersCount = old.BoundUsersCount
				inbounds[i].ExclusiveOwner = old.ExclusiveOwner
			} else {
				inbounds[i].UsedBy = []store.OutboundUsage{}
			}
			inboundByID[inbounds[i].ID] = inbounds[i]
		}
		userByID := make(map[int64]store.User, len(users))
		userBySub := make(map[string]store.User, len(users))
		for i := range users {
			users[i].BoundCount = len(prev.bindingsByUser[users[i].ID])
			userByID[users[i].ID] = users[i]
			userBySub[users[i].SubToken] = users[i]
		}
		prev.subMu.Lock()
		copiedSub := make(map[subCacheKey]subCacheEntry, len(prev.subCache))
		for k, v := range prev.subCache {
			copiedSub[k] = v
		}
		prev.subMu.Unlock()

		next := &stateSnapshot{
			configSeq:          cSeq,
			trafficSeq:         tSeq,
			mustChangePassword: prev.mustChangePassword,
			publicHost:         prev.publicHost,
			publicHostIPv6:     prev.publicHostIPv6,
			inbounds:           inbounds,
			inboundByID:        inboundByID,
			boundInboundIDs:    prev.boundInboundIDs,
			users:              users,
			userByID:           userByID,
			userBySubToken:     userBySub,
			bindingsByUser:     prev.bindingsByUser,
			certMeta:           prev.certMeta,
			certRefByID:        prev.certRefByID,
			outboundsTotal:     prev.outboundsTotal,
			outboundsEnabled:   prev.outboundsEnabled,
			proxyGroupCount:    prev.proxyGroupCount,
			rulesCount:         prev.rulesCount,
			matchOutbound:      prev.matchOutbound,
			subCache:           copiedSub,
		}
		a.stateCache.Store(next)
		return next, nil
	}

	mustChangeStr, mustChangeOK, err = a.store.GetSetting(ctx, store.SettingMustChangePassword)
	if err != nil {
		return nil, err
	}
	publicHost, _, err = a.store.GetSetting(ctx, store.SettingPublicHost)
	if err != nil {
		return nil, err
	}
	publicHostIPv6, _, err = a.store.GetSetting(ctx, store.SettingPublicHostIPv6)
	if err != nil {
		return nil, err
	}
	inbounds, err = a.store.ListInbounds(ctx, false)
	if err != nil {
		return nil, err
	}
	users, err = a.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	outbounds, err = a.store.ListOutbounds(ctx, false)
	if err != nil {
		return nil, err
	}
	certMeta, err = a.store.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	groupCount, err = a.store.CountProxyGroups(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := loadRuleSet(ctx, a.store)
	if err != nil {
		return nil, err
	}
	rulesCount = len(rs.Rules)
	matchOutbound = rs.MatchOutbound

	usages, err = a.collectInboundUsages(ctx)
	if err != nil {
		return nil, err
	}
	snellOwners, err = a.store.ListSnellOwners(ctx)
	if err != nil {
		return nil, err
	}
	allBindings, err = a.loadAllInboundBindingsByUser(ctx)
	if err != nil {
		return nil, err
	}
	boundCounts = make(map[int64]int, len(inbounds))
	boundInboundIDs = make(map[int64]bool, len(inbounds))
	userEnabled := make(map[int64]bool, len(users))
	for _, u := range users {
		userEnabled[u.ID] = u.Enabled
	}
	for uid, recs := range allBindings {
		en := userEnabled[uid]
		for _, r := range recs {
			boundInboundIDs[r.InboundID] = true
			if en {
				boundCounts[r.InboundID]++
			}
		}
	}

	inboundByID := make(map[int64]store.Inbound, len(inbounds))
	for i := range inbounds {
		if refs, ok := usages[inbounds[i].Name]; ok {
			inbounds[i].UsedBy = refs
		} else {
			inbounds[i].UsedBy = []store.OutboundUsage{}
		}
		inbounds[i].BoundUsersCount = boundCounts[inbounds[i].ID]
		if owner, ok := snellOwners[inbounds[i].ID]; ok {
			o := owner
			inbounds[i].ExclusiveOwner = &o
		}
		inboundByID[inbounds[i].ID] = inbounds[i]
	}

	userByID := make(map[int64]store.User, len(users))
	userBySub := make(map[string]store.User, len(users))
	for i := range users {
		users[i].BoundCount = len(allBindings[users[i].ID])
		userByID[users[i].ID] = users[i]
		userBySub[users[i].SubToken] = users[i]
	}

	certRefByID := make(map[int64]*protocol.CertRef, len(certMeta))
	for _, c := range certMeta {
		certPath, keyPath := cert.CertFilePaths(a.paths.CertsDir, c.ID, c.FingerprintSHA256)
		certRefByID[c.ID] = &protocol.CertRef{
			ID:                c.ID,
			Source:            c.Source,
			SelfSigned:        c.Source == cert.SourceSelfSigned || cert.IsSelfSignedPEM(c.CertPEM),
			CertPath:          certPath,
			KeyPath:           keyPath,
			FingerprintSHA256: c.FingerprintSHA256,
			CommonName:        c.CommonName,
		}
	}

	obEnabled := 0
	for _, ob := range outbounds {
		if ob.Enabled {
			obEnabled++
		}
	}

	next := &stateSnapshot{
		configSeq:          cSeq,
		trafficSeq:         tSeq,
		mustChangePassword: mustChangeOK && mustChangeStr == "true",
		publicHost:         publicHost,
		publicHostIPv6:     publicHostIPv6,
		inbounds:           inbounds,
		inboundByID:        inboundByID,
		boundInboundIDs:    boundInboundIDs,
		users:              users,
		userByID:           userByID,
		userBySubToken:     userBySub,
		bindingsByUser:     allBindings,
		certMeta:           certMeta,
		certRefByID:        certRefByID,
		outboundsTotal:     len(outbounds),
		outboundsEnabled:   obEnabled,
		proxyGroupCount:    groupCount,
		rulesCount:         rulesCount,
		matchOutbound:      matchOutbound,
		subCache:           make(map[subCacheKey]subCacheEntry),
	}
	a.stateCache.Store(next)
	return next, nil
}

func (a *App) loadAllInboundBindingsByUser(ctx context.Context) (map[int64][]store.InboundUserRecord, error) {
	rows, err := a.store.ListAllInboundUserBindings(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64][]store.InboundUserRecord)
	for _, r := range rows {
		out[r.UserID] = append(out[r.UserID], r)
	}
	return out, nil
}

type SubscriptionResponse struct {
	Body     string
	ETag     string
	UserInfo string
	HasInfo  bool
}

func (a *App) RenderSubscriptionCached(ctx context.Context, token, target, fallbackHost, family string) (SubscriptionResponse, error) {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "", "base64", "raw":
	default:
		return SubscriptionResponse{}, errs.New(
			errs.CodeUnsupportedSubTgt,
			fmt.Sprintf("subscription target %q is not supported in Phase 1", target),
			"use default (base64) or target=raw for universal share links",
			nil,
		)
	}
	normFamily, err := NormalizeIPFamily(family)
	if err != nil {
		return SubscriptionResponse{}, err
	}
	snap, err := a.loadStateSnapshot(ctx)
	if err != nil {
		return SubscriptionResponse{}, err
	}
	user, ok := snap.userBySubToken[token]
	if !ok {
		return SubscriptionResponse{}, errs.New(errs.CodeNotFound, "subscription not found", "verify the subscription token or reset it from the panel", nil)
	}
	if !user.Enabled || isUserQuotaExceeded(user) || isUserExpired(user, time.Now().Unix()) {
		return SubscriptionResponse{Body: "", ETag: `"empty"`}, nil
	}
	var host string
	cacheable := true
	if normFamily == "ipv6" {
		valid, err := ValidatePublicHostIPv6(snap.publicHostIPv6)
		if err != nil {
			return SubscriptionResponse{}, err
		}
		if valid == "" {
			return SubscriptionResponse{}, errs.New(
				errs.CodeValidationError,
				"public_host_ipv6 is not configured",
				"configure Public Host (IPv6) in Settings or omit the family query parameter",
				nil,
			)
		}
		host = valid
	} else {
		normPub := NormalizePublicHost(snap.publicHost)
		cacheable = normPub != "" && normPub != "0.0.0.0"
		host = resolveHostFromPublic(snap.publicHost, fallbackHost)
	}

	var total, expire int64
	if user.QuotaBytes != nil && *user.QuotaBytes > 0 {
		total = *user.QuotaBytes
	}
	if user.ExpiresAt != nil && *user.ExpiresAt > 0 {
		expire = *user.ExpiresAt
	}
	userInfo := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", user.TrafficUp, user.TrafficDown, total, expire)

	key := subCacheKey{userID: user.ID, family: normFamily, target: target, host: host}
	if cacheable {
		snap.subMu.Lock()
		cached, hit := snap.subCache[key]
		snap.subMu.Unlock()
		if hit {
			return SubscriptionResponse{Body: cached.body, ETag: cached.etag, UserInfo: userInfo, HasInfo: true}, nil
		}
	}

	bindings := snap.bindingsByUser[user.ID]
	lines := make([]string, 0, len(bindings))
	for _, b := range bindings {
		in, ok := snap.inboundByID[b.InboundID]
		if !ok || !in.Enabled {
			continue
		}
		proto, err := protocol.Get(in.Protocol)
		if err != nil {
			continue
		}
		var certRef *protocol.CertRef
		if in.CertID != nil {
			certRef = snap.certRefByID[*in.CertID]
		}
		link, err := proto.ShareLink(protocol.Node{
			ID: in.ID, Name: in.Name, Protocol: in.Protocol, Listen: in.Listen, Port: in.Port, PortSpec: in.PortSpec, Enabled: in.Enabled, Cert: certRef, ConfigJSON: in.ConfigJSON,
		}, protocol.UserBinding{
			UserID: b.UserID, Username: b.Username, InboundKey: b.InboundKey, CredentialJSON: b.CredentialJSON,
		}, host)
		if err != nil || strings.TrimSpace(link) == "" {
			continue
		}
		lines = append(lines, link)
	}
	body := strings.Join(lines, "\n")
	if target != "raw" {
		body = base64.StdEncoding.EncodeToString([]byte(body))
	}
	sum := sha256.Sum256([]byte(body))
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`

	if cacheable {
		snap.subMu.Lock()
		if len(snap.subCache) < 4096 {
			snap.subCache[key] = subCacheEntry{body: body, etag: etag}
		}
		snap.subMu.Unlock()
	}
	return SubscriptionResponse{Body: body, ETag: etag, UserInfo: userInfo, HasInfo: true}, nil
}

func resolveHostFromPublic(publicHost, fallbackHost string) string {
	val := NormalizePublicHost(publicHost)
	if val != "" && val != "0.0.0.0" {
		return val
	}
	host := fallbackHost
	if idx := strings.LastIndexByte(host, ':'); idx > 0 {
		if strings.HasPrefix(host, "[") {
			if end := strings.IndexByte(host, ']'); end > 1 {
				host = host[1:end]
			}
		} else if strings.Count(host, ":") == 1 {
			host = host[:idx]
		}
	}
	host = NormalizePublicHost(host)
	if host == "" || host == "0.0.0.0" {
		return "127.0.0.1"
	}
	return host
}
