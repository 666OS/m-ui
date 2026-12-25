package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/666OS/m-ui/internal/auth"
	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
	"github.com/666OS/m-ui/internal/updater"
)

type ApplyStatus struct {
	LastApplied int64  `json:"last_applied_at"`
	LastError   string `json:"last_error,omitempty"`
}

type SystemStatus struct {
	MuiVersion     string      `json:"mui_version,omitempty"`
	MihomoRunning  bool        `json:"mihomo_running"`
	MihomoVersion  string      `json:"mihomo_version,omitempty"`
	MihomoMeta     bool        `json:"mihomo_meta"`
	InboundsCount  int         `json:"inbounds_count"`
	UsersCount     int         `json:"users_count"`
	OutboundsCount int         `json:"outbounds_count"`
	RulesCount     int         `json:"rules_count"`
	PublicHost     string      `json:"public_host"`
	PublicHostIPv6 string      `json:"public_host_ipv6"`
	DefaultListen  string      `json:"default_listen"`
	Apply          ApplyStatus `json:"apply"`
}

type LinkDetail struct {
	InboundID      int64  `json:"inbound_id"`
	InboundName    string `json:"inbound_name"`
	Protocol       string `json:"protocol"`
	Port           int    `json:"port"`
	InboundEnabled bool   `json:"inbound_enabled"`
	InboundKey     string `json:"inbound_key"`
	ShareLink      string `json:"share_link"`
}

type App struct {
	mu          sync.Mutex
	store       *store.Store
	paths       config.Paths
	pipeline    *mihomo.Pipeline
	controller  mihomo.Controller
	inbounds    *InboundService
	sessions    *auth.SessionStore
	collector   *TrafficCollector
	procInfoFn  func() mihomo.ProcessInfo
	restartFn   func(context.Context) error
	version     string
	applyStatus ApplyStatus

	trafficMu     sync.Mutex
	applyStatusMu sync.Mutex
	tokenMu       sync.Mutex

	tokenCacheMu  sync.Mutex
	tokenCache    atomic.Pointer[tokenSnapshot]
	tokenDirtyMu  sync.Mutex
	tokenLastUsed map[int64]int64

	stateCacheMu sync.Mutex
	stateCache   atomic.Pointer[stateSnapshot]

	lastAppliedSeq     uint64
	hasAppliedSeq      bool
	lastAppliedCfgSize int64
	lastAppliedCfgMod  int64

	enforceMu              sync.Mutex
	lastEnforcedTrafficSeq uint64
	lastEnforcedConfigSeq  uint64
	lastEnforcedAt         time.Time

	doctorMu         sync.Mutex
	doctorCached     DoctorReport
	doctorHasCached  bool
	doctorCacheUntil time.Time
	doctorAsync      bool
	doctorMeta       DoctorCache

	updatesMu         sync.Mutex
	updatesCached     updater.UpdatesReport
	updatesHasCached  bool
	updatesCacheUntil time.Time
}

func (a *App) WithVersion(v string) *App {
	if strings.TrimSpace(v) != "" {
		a.version = strings.TrimSpace(v)
	}
	return a
}

func (a *App) Version() string {
	if a.version == "" {
		return "dev"
	}
	return a.version
}

func (a *App) StreamLogs(ctx context.Context, level string, onEntry func(mihomo.LogEntry) error) error {
	ls, ok := a.controller.(mihomo.LogStreamer)
	if !ok || ls == nil {
		return errs.New(errs.CodeMihomoUnavailable, "mihomo log streamer is unavailable", "ensure mihomo is running under m-ui serve", nil)
	}
	return ls.StreamLogs(ctx, level, onEntry)
}

func NewApp(st *store.Store, paths config.Paths, pipeline *mihomo.Pipeline, controller mihomo.Controller) *App {
	return &App{
		store:      st,
		paths:      paths,
		pipeline:   pipeline,
		controller: controller,
		inbounds:   NewInboundService(st, paths, pipeline),
		sessions:   auth.NewSessionStore(),
		collector:  NewTrafficCollector(),
	}
}

func (a *App) Sessions() *auth.SessionStore { return a.sessions }

func (a *App) Collector() *TrafficCollector { return a.collector }

func (a *App) WithPortChecker(fn PortChecker) *App {
	a.inbounds.WithPortChecker(fn)
	return a
}

func (a *App) WithProcessInfo(fn func() mihomo.ProcessInfo) *App {
	a.procInfoFn = fn
	return a
}

func (a *App) WithRestart(fn func(context.Context) error) *App {
	a.restartFn = fn
	return a
}

func (a *App) RestartMihomo(ctx context.Context) (SystemStatus, error) {
	if a.restartFn == nil {
		return SystemStatus{}, errs.New(errs.CodeMihomoUnavailable, "mihomo restart is not available", "ensure mihomo is running under m-ui serve", nil)
	}
	if err := a.restartFn(ctx); err != nil {
		return SystemStatus{}, err
	}
	return a.SystemStatus(ctx)
}

func (a *App) EnsureAdminInitialized(ctx context.Context) (initialPassword string, created bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	_, exists, err := a.store.GetSetting(ctx, store.SettingAdminPasswordHash)
	if err != nil {
		return "", false, err
	}
	if exists {
		return "", false, nil
	}
	pw, err := auth.GenerateInitialPassword()
	if err != nil {
		return "", false, errs.New(errs.CodeStoreError, "failed to generate initial admin password", "retry startup", err)
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", false, err
	}
	if err := a.store.SetSetting(ctx, store.SettingAdminPasswordHash, hash); err != nil {
		return "", false, err
	}
	if err := a.store.SetSetting(ctx, store.SettingMustChangePassword, "true"); err != nil {
		return "", false, err
	}
	return pw, true, nil
}

func (a *App) MustChangePassword(ctx context.Context) (bool, error) {
	snap, err := a.loadStateSnapshot(ctx)
	if err != nil {
		return false, err
	}
	return snap.mustChangePassword, nil
}

func (a *App) Login(ctx context.Context, password string) (auth.Session, bool, error) {
	hash, ok, err := a.store.GetSetting(ctx, store.SettingAdminPasswordHash)
	if err != nil {
		return auth.Session{}, false, err
	}
	if !ok || !auth.VerifyPassword(hash, password) {
		return auth.Session{}, false, errs.New(errs.CodeUnauthorized, "invalid credentials", "check the admin password", nil)
	}
	sess, err := a.sessions.Create("admin", time.Now())
	if err != nil {
		return auth.Session{}, false, err
	}
	mustChange, err := a.MustChangePassword(ctx)
	if err != nil {
		return auth.Session{}, false, err
	}
	return sess, mustChange, nil
}

func (a *App) ChangePassword(ctx context.Context, keepSessionToken, currentPassword, newPassword string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	hash, ok, err := a.store.GetSetting(ctx, store.SettingAdminPasswordHash)
	if err != nil {
		return err
	}
	if !ok || !auth.VerifyPassword(hash, currentPassword) {
		return errs.New(errs.CodeUnauthorized, "current password is incorrect", "enter the current admin password", nil)
	}
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := a.store.SetSetting(ctx, store.SettingAdminPasswordHash, newHash); err != nil {
		return err
	}
	if err := a.store.SetSetting(ctx, store.SettingMustChangePassword, "false"); err != nil {
		return err
	}
	if a.paths.DataDir != "" {
		_ = os.Remove(filepath.Join(a.paths.DataDir, InitialAdminPasswordFile))
	}
	a.sessions.DeleteAllExcept(keepSessionToken)
	return nil
}

const InitialAdminPasswordFile = ".initial-admin-password"

func (a *App) BuildInitialConfigSpec(ctx context.Context) (mihomo.ConfigSpec, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.refreshAttributionIndexLocked(ctx)
	logLevel, ipv6, err := a.loadRuntimeSettings(ctx)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}
	return a.inbounds.BuildConfigSpec(ctx, logLevel, ipv6)
}

func (a *App) refreshAttributionIndexLocked(ctx context.Context) error {
	idx, err := a.store.BuildAttributionIndex(ctx)
	if err != nil {
		return err
	}
	sole, err := a.store.BuildSoleUserIndex(ctx)
	if err != nil {
		return err
	}
	a.collector.SetIndex(idx)
	a.collector.SetSoleUserIndex(sole)
	return nil
}

func (a *App) RefreshAttributionIndex(ctx context.Context) error {
	return a.refreshAttributionIndexLocked(ctx)
}

func (a *App) FlushTraffic(ctx context.Context) error {
	a.trafficMu.Lock()
	defer a.trafficMu.Unlock()
	userDeltas, inboundDeltas, dailyDelta := a.collector.DrainPendingAll()
	if len(userDeltas) == 0 && len(inboundDeltas) == 0 && dailyDelta.Up <= 0 && dailyDelta.Down <= 0 {
		return nil
	}
	date := time.Now().UTC().Format("2006-01-02")
	if err := a.store.FlushTrafficBatch(ctx, userDeltas, inboundDeltas, date, dailyDelta); err != nil {
		a.collector.RestorePendingAll(userDeltas, inboundDeltas, dailyDelta)
		return err
	}
	return nil
}

func (a *App) ResetUserTraffic(ctx context.Context, userID int64) (store.User, error) {
	a.trafficMu.Lock()
	defer a.trafficMu.Unlock()
	u, err := a.store.ResetUserTraffic(ctx, userID)
	if err != nil {
		return store.User{}, err
	}
	a.collector.ResetUser(userID)
	counts, err := a.store.ListUserBoundCounts(ctx)
	if err == nil {
		u.BoundCount = counts[u.ID]
	}
	return u, nil
}

func (a *App) SystemStatus(ctx context.Context) (SystemStatus, error) {
	snap, err := a.loadStateSnapshot(ctx)
	if err != nil {
		return SystemStatus{}, err
	}

	a.applyStatusMu.Lock()
	apply := a.applyStatus
	a.applyStatusMu.Unlock()

	st := SystemStatus{
		MuiVersion:     a.Version(),
		InboundsCount:  len(snap.inbounds),
		UsersCount:     len(snap.users),
		OutboundsCount: snap.outboundsTotal,
		RulesCount:     snap.rulesCount,
		PublicHost:     snap.publicHost,
		PublicHostIPv6: snap.publicHostIPv6,
		DefaultListen:  DefaultListenAddr(),
		Apply:          apply,
	}
	if a.controller != nil {
		if ver, err := a.controller.Version(ctx); err == nil {
			st.MihomoRunning = true
			st.MihomoVersion = ver.Version
			st.MihomoMeta = ver.Meta
		}
	}
	return st, nil
}

func (a *App) GetPublicHost(ctx context.Context) (string, error) {
	val, _, err := a.store.GetSetting(ctx, store.SettingPublicHost)
	return val, err
}

func (a *App) SetPublicHost(ctx context.Context, host string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	host = NormalizePublicHost(host)
	if err := a.store.SetSetting(ctx, store.SettingPublicHost, host); err != nil {
		return "", err
	}
	return host, nil
}

func (a *App) setApplyError(msg string) {
	a.applyStatusMu.Lock()
	a.applyStatus.LastError = msg
	a.applyStatusMu.Unlock()
}

func (a *App) applyLocked(ctx context.Context, reload bool) error {
	return a.applyLockedMode(ctx, reload, false)
}

func (a *App) applyLockedMode(ctx context.Context, reload, force bool) error {
	if a.pipeline == nil {
		_ = a.refreshAttributionIndexLocked(ctx)
		return nil
	}
	curSeq := a.store.ConfigSeq()
	if !force && a.hasAppliedSeq && a.lastAppliedSeq == curSeq && a.pipeline.LastHash() != "" {
		if info, err := os.Stat(a.paths.ConfigPath); err == nil &&
			info.Size() == a.lastAppliedCfgSize &&
			info.ModTime().UnixNano() == a.lastAppliedCfgMod {
			return nil
		}
	}
	logLevel, ipv6, err := a.loadRuntimeSettings(ctx)
	if err != nil {
		a.setApplyError(err.Error())
		return err
	}
	spec, err := a.inbounds.BuildConfigSpec(ctx, logLevel, ipv6)
	if err != nil {
		a.setApplyError(err.Error())
		return err
	}
	_, err = a.pipeline.ApplySpec(ctx, spec, reload)
	if err != nil {
		a.setApplyError(err.Error())
		return err
	}
	a.lastAppliedSeq = curSeq
	a.hasAppliedSeq = true
	if info, statErr := os.Stat(a.paths.ConfigPath); statErr == nil {
		a.lastAppliedCfgSize = info.Size()
		a.lastAppliedCfgMod = info.ModTime().UnixNano()
	}
	a.applyStatusMu.Lock()
	a.applyStatus.LastApplied = time.Now().Unix()
	a.applyStatus.LastError = ""
	a.applyStatusMu.Unlock()
	_ = a.refreshAttributionIndexLocked(ctx)
	return nil
}

func (a *App) ForceApply(ctx context.Context) (ApplyStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.applyLockedMode(ctx, true, true)
	a.applyStatusMu.Lock()
	st := a.applyStatus
	a.applyStatusMu.Unlock()
	return st, err
}

func (a *App) ListCertificates(ctx context.Context) ([]store.Certificate, error) {
	items, err := a.store.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	usages, err := a.store.ListCertificateUsages(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if u, ok := usages[items[i].ID]; ok {
			items[i].UsedBy = u
		} else {
			items[i].UsedBy = []store.CertUsage{}
		}
	}
	return items, nil
}

type RotateCertInput struct {
	Mode       string `json:"mode"`
	CommonName string `json:"common_name,omitempty"`
	ValidDays  int    `json:"valid_days,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
}

type RotateCertResult struct {
	store.Certificate
	Rotated               bool `json:"rotated"`
	AffectedInboundsCount int  `json:"affected_inbounds_count"`
}

func (a *App) RotateCertificate(ctx context.Context, id int64, input RotateCertInput) (RotateCertResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	prev, err := a.store.GetCertificate(ctx, id)
	if err != nil {
		return RotateCertResult{}, err
	}
	usagesMap, err := a.store.ListCertificateUsages(ctx)
	if err != nil {
		return RotateCertResult{}, err
	}
	usedBy := usagesMap[id]
	if usedBy == nil {
		usedBy = []store.CertUsage{}
	}

	var nextData cert.CertData
	switch strings.ToLower(strings.TrimSpace(input.Mode)) {
	case cert.SourceSelfSigned:
		cn := strings.TrimSpace(input.CommonName)
		if cn == "" {
			cn = prev.CommonName
		}
		validDays := input.ValidDays
		if validDays <= 0 {
			validDays = cert.DefaultValidDays
		}
		nextData, err = cert.GenerateSelfSigned(prev.Name, cn, validDays, time.Now())
	case "import":
		nextData, err = cert.ValidateAndParsePEM(prev.Name, input.CertPEM, input.KeyPEM)
	default:
		err = errs.New(errs.CodeValidationError, fmt.Sprintf("unsupported rotate mode %q", input.Mode), "use 'self_signed' or 'import'", nil)
	}
	if err != nil {
		return RotateCertResult{}, err
	}

	oldFP8 := cert.ShortFingerprint(prev.FingerprintSHA256)
	newFP8 := cert.ShortFingerprint(nextData.FingerprintSHA256)
	changedFP := newFP8 != oldFP8

	if _, _, err := cert.MaterializeFiles(a.paths.CertsDir, id, nextData.CertPEM, nextData.KeyPEM); err != nil {
		return RotateCertResult{}, err
	}

	next := store.Certificate{
		ID:                prev.ID,
		Name:              prev.Name,
		Source:            nextData.Source,
		CertPEM:           nextData.CertPEM,
		KeyPEM:            nextData.KeyPEM,
		FingerprintSHA256: nextData.FingerprintSHA256,
		CommonName:        nextData.CommonName,
		ExpiresAt:         nextData.ExpiresAt,
		CreatedAt:         prev.CreatedAt,
		UsedBy:            usedBy,
	}
	updated, err := a.store.UpdateCertificate(ctx, next)
	if err != nil {
		if changedFP {
			cert.RemoveCertFiles(a.paths.CertsDir, id, nextData.FingerprintSHA256)
		} else if _, _, rbFileErr := cert.MaterializeFiles(a.paths.CertsDir, id, prev.CertPEM, prev.KeyPEM); rbFileErr != nil {
			return RotateCertResult{}, errs.New(
				errs.CodeConfigRollback,
				fmt.Sprintf("certificate DB update failed (%v) and certificate file rollback failed (%v)", err, rbFileErr),
				"inspect certs directory and restart m-ui",
				err,
			)
		}
		return RotateCertResult{}, err
	}

	hasEnabled := false
	for _, u := range usedBy {
		if u.Enabled {
			hasEnabled = true
			break
		}
	}
	if hasEnabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if _, rbErr := a.store.UpdateCertificate(ctx, prev); rbErr != nil {
				return RotateCertResult{}, errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and certificate DB rollback failed (%v)", err, rbErr),
					"inspect database and restart m-ui",
					err,
				)
			}
			if changedFP {
				cert.RemoveCertFiles(a.paths.CertsDir, id, nextData.FingerprintSHA256)
			} else if _, _, rbFileErr := cert.MaterializeFiles(a.paths.CertsDir, id, prev.CertPEM, prev.KeyPEM); rbFileErr != nil {
				return RotateCertResult{}, errs.New(
					errs.CodeConfigRollback,
					fmt.Sprintf("reload failed (%v) and certificate file rollback failed (%v)", err, rbFileErr),
					"inspect certs directory and restart m-ui",
					err,
				)
			}
			return RotateCertResult{}, err
		}
	}

	if changedFP {
		cert.RemoveCertFiles(a.paths.CertsDir, id, prev.FingerprintSHA256)
	}

	updated.UsedBy = usedBy
	return RotateCertResult{
		Certificate:           updated,
		Rotated:               true,
		AffectedInboundsCount: len(usedBy),
	}, nil
}

func (a *App) GenerateSelfSignedCert(ctx context.Context, name, commonName string, validDays int) (store.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inbounds.GenerateSelfSignedCert(ctx, name, commonName, validDays)
}

func (a *App) ImportCert(ctx context.Context, name, certPEM, keyPEM string) (store.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inbounds.ImportCert(ctx, name, certPEM, keyPEM)
}

func (a *App) DeleteCertificate(ctx context.Context, id int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	prev, err := a.store.GetCertificate(ctx, id)
	if err != nil {
		return err
	}
	if err := a.store.DeleteCertificate(ctx, id); err != nil {
		return err
	}
	cert.RemoveCertFiles(a.paths.CertsDir, id, prev.FingerprintSHA256)
	return nil
}

func (a *App) attachInboundUsages(ctx context.Context, in *store.Inbound) error {
	usages, err := a.collectInboundUsages(ctx)
	if err != nil {
		return err
	}
	if refs, ok := usages[in.Name]; ok {
		in.UsedBy = refs
	} else {
		in.UsedBy = []store.OutboundUsage{}
	}
	return nil
}

func (a *App) ListInbounds(ctx context.Context) ([]store.Inbound, error) {
	snap, err := a.loadStateSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(snap.inbounds), nil
}

func (a *App) GetInbound(ctx context.Context, id int64) (store.Inbound, error) {
	in, err := a.store.GetInbound(ctx, id)
	if err != nil {
		return store.Inbound{}, err
	}
	if err := a.attachInboundUsages(ctx, &in); err != nil {
		return store.Inbound{}, err
	}
	boundCounts, err := a.store.ListEnabledInboundUserCounts(ctx)
	if err != nil {
		return store.Inbound{}, err
	}
	in.BoundUsersCount = boundCounts[in.ID]
	if in.Protocol == protocol.TypeSnell {
		if owners, err := a.store.ListSnellOwners(ctx); err == nil {
			if owner, ok := owners[in.ID]; ok {
				o := owner
				in.ExclusiveOwner = &o
			}
		}
	}
	return in, nil
}

func fillMissingCreateDefaults(protoName, configJSON string) (string, error) {
	raw := strings.TrimSpace(configJSON)
	if raw == "" {
		return configJSON, nil
	}
	var env protocol.SemanticConfigV2
	if err := json.Unmarshal([]byte(raw), &env); err != nil || env.SchemaVersion != protocol.SemanticSchemaVersion {
		return configJSON, nil
	}
	changed := false
	if env.Security.Mode == protocol.SecurityReality {
		if env.Security.Reality == nil {
			env.Security.Reality = &protocol.RealitySpec{}
			changed = true
		}
		if strings.TrimSpace(env.Security.Reality.PrivateKey) == "" {
			priv, pub, err := protocol.GenerateRealityKeypair()
			if err != nil {
				return "", err
			}
			env.Security.Reality.PrivateKey = priv
			env.Security.Reality.PublicKey = pub
			changed = true
		}
		if len(env.Security.Reality.ShortIDs) == 0 {
			sid, err := protocol.RandomHex(8)
			if err != nil {
				return "", err
			}
			env.Security.Reality.ShortIDs = []string{sid}
			changed = true
		}
	}
	if protoName == protocol.TypeSS2022 {
		opts := map[string]any{}
		if len(env.Options) > 0 {
			if err := json.Unmarshal(env.Options, &opts); err != nil {
				return configJSON, nil
			}
		}
		cipher, _ := opts["cipher"].(string)
		if strings.TrimSpace(cipher) == "" {
			cipher = protocol.SS2022AES256
			opts["cipher"] = cipher
			changed = true
		}
		psk, _ := opts["server_psk"].(string)
		if strings.TrimSpace(psk) == "" {
			if keyLen, err := protocol.SS2022KeyBytes(cipher); err == nil {
				generated, err := protocol.RandomBase64Key(keyLen)
				if err != nil {
					return "", err
				}
				opts["server_psk"] = generated
				changed = true
			}
		}
		if changed {
			rawOpts, err := json.Marshal(opts)
			if err != nil {
				return "", err
			}
			env.Options = rawOpts
		}
	}
	if !changed {
		return configJSON, nil
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (a *App) CreateInbound(ctx context.Context, in store.Inbound) (store.Inbound, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if strings.TrimSpace(in.Listen) == "" {
		in.Listen = DefaultListenAddr()
	}
	proto, err := protocol.Get(in.Protocol)
	if err != nil {
		return store.Inbound{}, err
	}
	if in.ConfigJSON == "" {
		in.ConfigJSON, err = proto.Defaults()
		if err != nil {
			return store.Inbound{}, err
		}
	} else {
		in.ConfigJSON, err = fillMissingCreateDefaults(in.Protocol, in.ConfigJSON)
		if err != nil {
			return store.Inbound{}, err
		}
	}

	var autoCert *store.Certificate
	cleanupAutoCert := func() {
		if autoCert == nil {
			return
		}
		_ = a.store.DeleteCertificate(ctx, autoCert.ID)
		cert.RemoveCertFiles(a.paths.CertsDir, autoCert.ID, autoCert.FingerprintSHA256)
	}

	if in.CertID == nil && proto.Capabilities().RequiresCertForTLS {
		if ir, irErr := protocol.DecodeNodeSpec(protocol.Node{Protocol: in.Protocol, ConfigJSON: in.ConfigJSON}); irErr == nil && ir.Security.Mode == protocol.SecurityTLS {
			existingCerts, listErr := a.store.ListCertificates(ctx)
			if listErr != nil {
				return store.Inbound{}, listErr
			}
			if len(existingCerts) == 0 {
				cn := cert.DefaultCommonName
				if val, ok, err := a.store.GetSetting(ctx, store.SettingPublicHost); err == nil && ok {
					host := strings.Trim(strings.TrimSpace(NormalizePublicHost(val)), "[]")
					if host != "" && net.ParseIP(host) == nil && !strings.EqualFold(strings.TrimSuffix(host, "."), cert.DefaultCommonName) {
						cn = host
					}
				}
				rec, genErr := a.inbounds.GenerateSelfSignedCert(ctx, "cert-1", cn, cert.DefaultValidDays)
				if genErr != nil && cn != "localhost" {
					rec, genErr = a.inbounds.GenerateSelfSignedCert(ctx, "cert-1", "localhost", cert.DefaultValidDays)
				}
				if genErr != nil {
					return store.Inbound{}, genErr
				}
				autoCert = &rec
				id := rec.ID
				in.CertID = &id
			}
		}
	}

	certRef, err := a.inbounds.resolveCertRef(ctx, in.CertID)
	if err != nil {
		cleanupAutoCert()
		return store.Inbound{}, err
	}
	if err := proto.ValidateNode(protocol.Node{
		Name: in.Name, Protocol: in.Protocol, Listen: in.Listen, Port: in.Port, PortSpec: in.PortSpec, Enabled: in.Enabled, Cert: certRef, ConfigJSON: in.ConfigJSON,
	}, nil); err != nil {
		cleanupAutoCert()
		return store.Inbound{}, err
	}
	if err := a.checkInboundPortCreate(ctx, in); err != nil {
		cleanupAutoCert()
		return store.Inbound{}, err
	}

	created, err := a.store.CreateInbound(ctx, in)
	if err != nil {
		cleanupAutoCert()
		return store.Inbound{}, err
	}
	if created.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.store.DeleteInbound(ctx, created.ID); rbErr != nil {
				return store.Inbound{}, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and inbound rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
			}
			cleanupAutoCert()
			return store.Inbound{}, err
		}
	}
	return created, nil
}

func (a *App) UpdateInbound(ctx context.Context, in store.Inbound) (store.Inbound, error) {
	a.mu.Lock()

	prev, err := a.store.GetInbound(ctx, in.ID)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	if in.Listen == "" {
		in.Listen = prev.Listen
	}
	if in.Protocol == "" {
		in.Protocol = prev.Protocol
	}
	if in.ConfigJSON == "" {
		in.ConfigJSON = prev.ConfigJSON
	}
	if in.Name != prev.Name {
		if err := a.ensureInboundNotReferenced(ctx, prev.Name, "rename"); err != nil {
			a.mu.Unlock()
			return store.Inbound{}, err
		}
	}
	if prev.Enabled && !in.Enabled {
		if err := a.ensureInboundNotReferenced(ctx, prev.Name, "disable"); err != nil {
			a.mu.Unlock()
			return store.Inbound{}, err
		}
	}

	proto, err := protocol.Get(in.Protocol)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	certRef, err := a.inbounds.resolveCertRef(ctx, in.CertID)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	userRecs, err := a.store.ListEnabledInboundUsers(ctx, in.ID)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	bindings := toProtocolBindings(userRecs)
	if err := proto.ValidateNode(protocol.Node{
		ID: in.ID, Name: in.Name, Protocol: in.Protocol, Listen: in.Listen, Port: in.Port, PortSpec: in.PortSpec, Enabled: in.Enabled, Cert: certRef, ConfigJSON: in.ConfigJSON,
	}, bindings); err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	if err := a.checkInboundPortUpdate(ctx, prev, in); err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}

	updated, err := a.store.UpdateInbound(ctx, in)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.UpdateInbound(ctx, prev); rbErr != nil {
			a.mu.Unlock()
			return store.Inbound{}, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and DB rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
		}
		a.mu.Unlock()
		return store.Inbound{}, err
	}

	var kickIDs []string
	if prev.Enabled && (!in.Enabled || in.Name != prev.Name || in.Port != prev.Port || in.PortSpec != prev.PortSpec || in.Listen != prev.Listen || inboundSecurityChanged(prev, in)) {
		kickIDs = a.collector.ActiveConnIDsByInbound(prev.Name)
	}
	_ = a.attachInboundUsages(ctx, &updated)
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return updated, nil
}

func (a *App) SetInboundEnabled(ctx context.Context, id int64, enabled bool) (store.Inbound, error) {
	a.mu.Lock()
	prev, err := a.store.GetInbound(ctx, id)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	if prev.Enabled == enabled {
		if err := a.attachInboundUsages(ctx, &prev); err != nil {
			a.mu.Unlock()
			return store.Inbound{}, err
		}
		a.mu.Unlock()
		return prev, nil
	}
	if prev.Enabled && !enabled {
		if err := a.ensureInboundNotReferenced(ctx, prev.Name, "disable"); err != nil {
			a.mu.Unlock()
			return store.Inbound{}, err
		}
	}
	next := prev
	next.Enabled = enabled
	if enabled {
		if err := a.checkInboundPortUpdate(ctx, prev, next); err != nil {
			a.mu.Unlock()
			return store.Inbound{}, err
		}
	}

	updated, err := a.store.UpdateInbound(ctx, next)
	if err != nil {
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.UpdateInbound(ctx, prev); rbErr != nil {
			a.mu.Unlock()
			return store.Inbound{}, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and DB rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
		}
		a.mu.Unlock()
		return store.Inbound{}, err
	}
	var kickIDs []string
	if !enabled {
		kickIDs = a.collector.ActiveConnIDsByInbound(prev.Name)
	}
	_ = a.attachInboundUsages(ctx, &updated)
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return updated, nil
}

func (a *App) DeleteInbound(ctx context.Context, id int64) error {
	a.mu.Lock()
	prev, err := a.store.GetInbound(ctx, id)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if err := a.ensureInboundNotReferenced(ctx, prev.Name, "delete"); err != nil {
		a.mu.Unlock()
		return err
	}
	bindings, err := a.store.ListAllInboundUsers(ctx, id)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if err := a.store.DeleteInbound(ctx, id); err != nil {
		a.mu.Unlock()
		return err
	}
	if prev.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.store.RestoreInbound(ctx, prev, bindings); rbErr != nil {
				a.mu.Unlock()
				return errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and inbound restore failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
			}
			a.mu.Unlock()
			return err
		}
	}
	kickIDs := a.collector.ActiveConnIDsByInbound(prev.Name)
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return nil
}

func validateUserLimits(quotaBytes, expiresAt *int64) (*int64, *int64, error) {
	var q, e *int64
	if quotaBytes != nil {
		if *quotaBytes < 0 {
			return nil, nil, errs.New(errs.CodeValidationError, "quota_bytes must be >= 0", "use 0 or null for unlimited quota", nil)
		}
		if *quotaBytes > 0 {
			v := *quotaBytes
			q = &v
		}
	}
	if expiresAt != nil {
		if *expiresAt < 0 {
			return nil, nil, errs.New(errs.CodeValidationError, "expires_at must be >= 0", "use 0 or null for no expiration", nil)
		}
		if *expiresAt > 0 {
			v := *expiresAt
			e = &v
		}
	}
	return q, e, nil
}

func isUserQuotaExceeded(u store.User) bool {
	return u.QuotaBytes != nil && *u.QuotaBytes > 0 && u.TrafficUp+u.TrafficDown >= *u.QuotaBytes
}

func isUserExpired(u store.User, now int64) bool {
	return u.ExpiresAt != nil && *u.ExpiresAt > 0 && now >= *u.ExpiresAt
}

func checkUserReenableAllowed(u store.User, now int64) error {
	if isUserQuotaExceeded(u) {
		return errs.New(
			errs.CodeQuotaExceeded,
			fmt.Sprintf("user %q has exceeded its traffic quota", u.Username),
			"Reset traffic or increase or clear the traffic quota before enabling.",
			nil,
		)
	}
	if isUserExpired(u, now) {
		return errs.New(
			errs.CodeUserExpired,
			fmt.Sprintf("user %q has expired", u.Username),
			"Extend or clear the expiration date before enabling.",
			nil,
		)
	}
	return nil
}

func (a *App) kickConnections(ctx context.Context, ids []string) {
	if a.controller == nil || len(ids) == 0 {
		return
	}
	if len(ids) <= 2 {
		for _, id := range ids {
			_ = a.controller.DeleteConnection(ctx, id)
		}
		return
	}
	workers := 16
	if len(ids) < workers {
		workers = len(ids)
	}
	ch := make(chan string, len(ids))
	for _, id := range ids {
		ch <- id
	}
	close(ch)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for id := range ch {
				_ = a.controller.DeleteConnection(ctx, id)
			}
		}()
	}
	wg.Wait()
}

func (a *App) ListUsers(ctx context.Context) ([]store.User, error) {
	snap, err := a.loadStateSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(snap.users), nil
}

func (a *App) GetUser(ctx context.Context, id int64) (store.User, []store.InboundUserRecord, error) {
	u, err := a.store.GetUser(ctx, id)
	if err != nil {
		return store.User{}, nil, err
	}
	b, err := a.store.ListUserInboundBindings(ctx, id)
	if err != nil {
		return store.User{}, nil, err
	}
	return u, b, nil
}

func (a *App) CreateUser(ctx context.Context, username, note string, enabled bool) (store.User, error) {
	return a.CreateUserWithLimits(ctx, username, note, enabled, nil, nil)
}

func (a *App) CreateUserWithLimits(ctx context.Context, username, note string, enabled bool, quotaBytes, expiresAt *int64) (store.User, error) {
	q, e, err := validateUserLimits(quotaBytes, expiresAt)
	if err != nil {
		return store.User{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.store.CreateUserWithLimits(ctx, strings.TrimSpace(username), note, enabled, q, e)
}

type UserUpdateInput struct {
	ID          int64
	Username    string
	Note        string
	Enabled     bool
	SetQuota    bool
	QuotaBytes  *int64
	SetExpires  bool
	ExpiresAt   *int64
	ResetDay    *int
	SetInbounds bool
	InboundIDs  []int64
}

func (a *App) UpdateUser(ctx context.Context, id int64, username, note string, enabled bool) (store.User, error) {
	return a.UpdateUserWithLimits(ctx, id, username, note, enabled, false, nil, false, nil)
}

func (a *App) UpdateUserWithLimits(
	ctx context.Context,
	id int64,
	username, note string,
	enabled bool,
	setQuota bool, quotaBytes *int64,
	setExpires bool, expiresAt *int64,
) (store.User, error) {
	return a.UpdateUserAtomic(ctx, UserUpdateInput{
		ID:         id,
		Username:   username,
		Note:       note,
		Enabled:    enabled,
		SetQuota:   setQuota,
		QuotaBytes: quotaBytes,
		SetExpires: setExpires,
		ExpiresAt:  expiresAt,
	})
}

func (a *App) UpdateUserAtomic(ctx context.Context, in UserUpdateInput) (store.User, error) {
	if in.ResetDay != nil && (*in.ResetDay < 0 || *in.ResetDay > 31) {
		return store.User{}, errs.New(errs.CodeValidationError, "reset_day must be between 0 and 31", "use 0 to disable monthly reset or 1..31 for day of month (UTC)", nil)
	}
	a.mu.Lock()
	prev, err := a.store.GetUser(ctx, in.ID)
	if err != nil {
		a.mu.Unlock()
		return store.User{}, err
	}
	next := prev
	if in.Username != "" {
		next.Username = strings.TrimSpace(in.Username)
	}
	next.Note = in.Note
	next.Enabled = in.Enabled
	if next.Username != prev.Username {
		if err := a.ensureUserNotReferenced(ctx, prev.Username, "rename"); err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
	}

	if in.SetQuota {
		q, _, err := validateUserLimits(in.QuotaBytes, nil)
		if err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
		next.QuotaBytes = q
	}
	if in.SetExpires {
		_, e, err := validateUserLimits(nil, in.ExpiresAt)
		if err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
		next.ExpiresAt = e
	}
	if in.ResetDay != nil {
		next.ResetDay = *in.ResetDay
		if prev.ResetDay == 0 && *in.ResetDay > 0 && prev.LastResetAt == 0 {
			next.LastResetAt = time.Now().UTC().Unix()
		}
	}

	if next.Enabled {
		if err := checkUserReenableAllowed(next, time.Now().Unix()); err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
		next.DisabledReason = ""
	} else if prev.Enabled {
		next.DisabledReason = "manual"
	}

	var (
		prevBindings []store.InboundUserRecord
		nextBindings []store.InboundUserRecord
		removedNames []string
	)
	if in.SetInbounds {
		prevBindings, err = a.store.ListUserInboundBindings(ctx, in.ID)
		if err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
		nextBindings, removedNames, err = a.buildNextUserBindingsLocked(ctx, in.ID, next.Username, prevBindings, in.InboundIDs)
		if err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
	}

	updated, err := a.store.UpdateUserWithBindingsTx(ctx, next, in.SetInbounds, nextBindings)
	if err != nil {
		a.mu.Unlock()
		return store.User{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.UpdateUserWithBindingsTx(ctx, prev, in.SetInbounds, prevBindings); rbErr != nil {
			a.mu.Unlock()
			return store.User{}, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and DB rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
		}
		a.mu.Unlock()
		return store.User{}, err
	}
	var kickIDs []string
	if !next.Enabled || next.Username != prev.Username {
		kickIDs = a.collector.ActiveConnIDsByUser(in.ID)
	} else if len(removedNames) > 0 {
		kickIDs = a.collector.ActiveConnIDsByUserAndInbounds(in.ID, removedNames)
	}
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return updated, nil
}

func (a *App) SetUserEnabled(ctx context.Context, id int64, enabled bool) (store.User, error) {
	a.mu.Lock()
	prev, err := a.store.GetUser(ctx, id)
	if err != nil {
		a.mu.Unlock()
		return store.User{}, err
	}
	if enabled {
		if err := checkUserReenableAllowed(prev, time.Now().Unix()); err != nil {
			a.mu.Unlock()
			return store.User{}, err
		}
	}
	next := prev
	next.Enabled = enabled
	if enabled {
		next.DisabledReason = ""
	} else {
		next.DisabledReason = "manual"
	}

	updated, err := a.store.UpdateUser(ctx, next)
	if err != nil {
		a.mu.Unlock()
		return store.User{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		if _, rbErr := a.store.UpdateUser(ctx, prev); rbErr != nil {
			a.mu.Unlock()
			return store.User{}, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and DB rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
		}
		a.mu.Unlock()
		return store.User{}, err
	}
	var kickIDs []string
	if !enabled {
		kickIDs = a.collector.ActiveConnIDsByUser(id)
	}
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return updated, nil
}

func (a *App) ResetUserSubToken(ctx context.Context, id int64) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.store.ResetUserSubToken(ctx, id)
}

func (a *App) DeleteUser(ctx context.Context, id int64) error {
	a.mu.Lock()
	prev, err := a.store.GetUser(ctx, id)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if err := a.ensureUserNotReferenced(ctx, prev.Username, "delete"); err != nil {
		a.mu.Unlock()
		return err
	}
	bindings, err := a.store.ListUserInboundBindings(ctx, id)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if err := a.store.DeleteUser(ctx, id); err != nil {
		a.mu.Unlock()
		return err
	}
	if prev.Enabled {
		if err := a.applyLocked(ctx, true); err != nil {
			if rbErr := a.store.RestoreUser(ctx, prev, bindings); rbErr != nil {
				a.mu.Unlock()
				return errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and user restore failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
			}
			a.mu.Unlock()
			return err
		}
	}
	kickIDs := a.collector.ActiveConnIDsByUser(id)
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return nil
}

func (a *App) SetUserResetDay(ctx context.Context, id int64, resetDay int) (store.User, error) {
	if resetDay < 0 || resetDay > 31 {
		return store.User{}, errs.New(errs.CodeValidationError, "reset_day must be between 0 and 31", "use 0 to disable monthly reset or 1..31 for day of month (UTC)", nil)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	prev, err := a.store.GetUser(ctx, id)
	if err != nil {
		return store.User{}, err
	}
	next := prev
	next.ResetDay = resetDay
	if prev.ResetDay == 0 && resetDay > 0 && prev.LastResetAt == 0 {
		next.LastResetAt = time.Now().UTC().Unix()
	}
	return a.store.UpdateUser(ctx, next)
}

func daysInMonthUTC(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func monthlyResetBoundary(now time.Time, resetDay int) (time.Time, bool) {
	if resetDay <= 0 || resetDay > 31 {
		return time.Time{}, false
	}
	nowUTC := now.UTC()
	day := resetDay
	if maxDay := daysInMonthUTC(nowUTC.Year(), nowUTC.Month()); day > maxDay {
		day = maxDay
	}
	candidate := time.Date(nowUTC.Year(), nowUTC.Month(), day, 0, 0, 0, 0, time.UTC)
	if !nowUTC.Before(candidate) {
		return candidate, true
	}
	prevMonth := time.Date(nowUTC.Year(), nowUTC.Month()-1, 1, 0, 0, 0, 0, time.UTC)
	prevDay := resetDay
	if maxPrev := daysInMonthUTC(prevMonth.Year(), prevMonth.Month()); prevDay > maxPrev {
		prevDay = maxPrev
	}
	return time.Date(prevMonth.Year(), prevMonth.Month(), prevDay, 0, 0, 0, 0, time.UTC), true
}

func (a *App) EnforceLimits(ctx context.Context) ([]int64, error) {
	return a.enforceLimitsWithTime(ctx, true, time.Now().UTC())
}

func (a *App) MaybeEnforceLimits(ctx context.Context) ([]int64, error) {
	now := time.Now().UTC()
	cSeq := a.store.ConfigSeq()
	tSeq := a.store.TrafficSeq()
	a.enforceMu.Lock()
	unchanged := a.lastEnforcedAt.Year() > 1 &&
		a.lastEnforcedConfigSeq == cSeq &&
		a.lastEnforcedTrafficSeq == tSeq &&
		now.Sub(a.lastEnforcedAt) < time.Minute &&
		now.Day() == a.lastEnforcedAt.Day()
	a.enforceMu.Unlock()
	if unchanged {
		return nil, nil
	}
	ids, err := a.enforceLimitsWithTime(ctx, true, now)
	if err == nil {
		a.enforceMu.Lock()
		a.lastEnforcedConfigSeq = cSeq
		a.lastEnforcedTrafficSeq = tSeq
		a.lastEnforcedAt = now
		a.enforceMu.Unlock()
	}
	return ids, err
}

func (a *App) EnforceStartupLimits(ctx context.Context) ([]int64, error) {
	return a.enforceLimitsWithTime(ctx, false, time.Now().UTC())
}

func (a *App) enforceLimitsWithTime(ctx context.Context, reloadRuntime bool, nowTime time.Time) ([]int64, error) {
	now := nowTime.Unix()

	a.mu.Lock()
	users, err := a.store.ListUsers(ctx)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}

	var resets []store.MonthlyResetItem
	var prevResetUsers []store.User
	restoredSet := map[int64]bool{}
	for i := range users {
		u := &users[i]
		if u.ResetDay <= 0 || isUserExpired(*u, now) {
			continue
		}
		boundary, ok := monthlyResetBoundary(nowTime, u.ResetDay)
		if !ok || u.LastResetAt >= boundary.Unix() {
			continue
		}
		prevResetUsers = append(prevResetUsers, *u)
		restore := !u.Enabled && u.DisabledReason == "quota"
		resets = append(resets, store.MonthlyResetItem{UserID: u.ID, Restore: restore})
		u.TrafficUp = 0
		u.TrafficDown = 0
		u.LastResetAt = now
		if restore {
			u.Enabled = true
			u.DisabledReason = ""
			restoredSet[u.ID] = true
		}
	}
	if len(resets) > 0 {
		if err := a.store.ApplyMonthlyResetBatch(ctx, resets, now); err != nil {
			a.mu.Unlock()
			return nil, err
		}
	}

	var disableIDs []int64
	disableReasons := map[int64]string{}
	var kickIDs []string
	for _, u := range users {
		if !u.Enabled {
			continue
		}
		expired := isUserExpired(u, now)
		overQuota := isUserQuotaExceeded(u)
		if expired || overQuota {
			disableIDs = append(disableIDs, u.ID)
			if expired {
				disableReasons[u.ID] = "expired"
			} else {
				disableReasons[u.ID] = "quota"
			}
			if reloadRuntime {
				kickIDs = append(kickIDs, a.collector.ActiveConnIDsByUser(u.ID)...)
			}
		}
	}
	if len(disableIDs) > 0 {
		if err := a.store.DisableUsersWithReasonBatch(ctx, disableReasons); err != nil {
			if len(prevResetUsers) > 0 {
				if rbErr := a.store.RestoreUsersStateBatch(ctx, prevResetUsers); rbErr != nil {
					a.mu.Unlock()
					return nil, errs.New(errs.CodeConfigRollback, fmt.Sprintf("disable failed (%v) and reset rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
				}
			}
			a.mu.Unlock()
			return nil, err
		}
	}
	needReload := reloadRuntime && (len(disableIDs) > 0 || len(restoredSet) > 0)
	if needReload {
		if err := a.applyLocked(ctx, true); err != nil {
			var rbErrs []string
			if len(disableIDs) > 0 {
				if rbErr := a.store.EnableUsersBatch(ctx, disableIDs); rbErr != nil {
					rbErrs = append(rbErrs, rbErr.Error())
				}
			}
			if len(prevResetUsers) > 0 {
				if rbErr := a.store.RestoreUsersStateBatch(ctx, prevResetUsers); rbErr != nil {
					rbErrs = append(rbErrs, rbErr.Error())
				}
			}
			if len(rbErrs) > 0 {
				a.mu.Unlock()
				return nil, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and user rollback failed (%s)", err, strings.Join(rbErrs, "; ")), "inspect database and restart m-ui", err)
			}
			a.mu.Unlock()
			return nil, err
		}
	}
	for _, it := range resets {
		a.collector.ResetUser(it.UserID)
	}
	a.mu.Unlock()

	if reloadRuntime && len(kickIDs) > 0 {
		a.kickConnections(ctx, kickIDs)
	}
	return disableIDs, nil
}

func (a *App) SubscriptionUserInfo(ctx context.Context, token string) (string, bool, error) {
	u, err := a.store.GetUserBySubToken(ctx, token)
	if err != nil {
		return "", false, err
	}
	if !u.Enabled || isUserQuotaExceeded(u) || isUserExpired(u, time.Now().Unix()) {
		return "", false, nil
	}
	var total, expire int64
	if u.QuotaBytes != nil && *u.QuotaBytes > 0 {
		total = *u.QuotaBytes
	}
	if u.ExpiresAt != nil && *u.ExpiresAt > 0 {
		expire = *u.ExpiresAt
	}
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", u.TrafficUp, u.TrafficDown, total, expire), true, nil
}

func (a *App) buildNextUserBindingsLocked(
	ctx context.Context,
	userID int64,
	username string,
	prevBindings []store.InboundUserRecord,
	inboundIDs []int64,
) ([]store.InboundUserRecord, []string, error) {
	prevMap := make(map[int64]store.InboundUserRecord, len(prevBindings))
	for _, b := range prevBindings {
		prevMap[b.InboundID] = b
	}

	want := make(map[int64]struct{}, len(inboundIDs))
	for _, id := range inboundIDs {
		want[id] = struct{}{}
	}

	var removedNames []string
	for id := range prevMap {
		if _, keep := want[id]; !keep {
			if in, err := a.store.GetInbound(ctx, id); err == nil {
				removedNames = append(removedNames, in.Name)
			}
		}
	}

	nextBindings := make([]store.InboundUserRecord, 0, len(want))
	for id := range want {
		if existing, ok := prevMap[id]; ok {
			if existing.Username != username {
				in, err := a.store.GetInbound(ctx, id)
				if err != nil {
					return nil, nil, err
				}
				existing.Username = username
				if in.Protocol != protocol.TypeTUIC {
					existing.InboundKey = username
				}
			}
			nextBindings = append(nextBindings, existing)
			continue
		}
		in, err := a.store.GetInbound(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		if in.Protocol == protocol.TypeSnell {
			boundIDs, err := a.store.ListInboundUserIDs(ctx, id)
			if err != nil {
				return nil, nil, err
			}
			for _, uid := range boundIDs {
				if uid != userID {
					return nil, nil, errs.New(
						errs.CodeConflict,
						"snell inbound is already bound to another user",
						"unbind the existing user or create another snell inbound",
						nil,
					)
				}
			}
		}
		proto, err := protocol.Get(in.Protocol)
		if err != nil {
			return nil, nil, err
		}
		inKey, credJSON, err := proto.GenerateCredential(username, in.ConfigJSON)
		if err != nil {
			return nil, nil, err
		}
		nextBindings = append(nextBindings, store.InboundUserRecord{
			InboundID:      id,
			UserID:         userID,
			Username:       username,
			InboundKey:     inKey,
			CredentialJSON: credJSON,
		})
	}
	return nextBindings, removedNames, nil
}

func (a *App) ReplaceUserInbounds(ctx context.Context, userID int64, inboundIDs []int64) ([]store.InboundUserRecord, error) {
	a.mu.Lock()

	user, err := a.store.GetUser(ctx, userID)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	prevBindings, err := a.store.ListUserInboundBindings(ctx, userID)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	nextBindings, removedNames, err := a.buildNextUserBindingsLocked(ctx, userID, user.Username, prevBindings, inboundIDs)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}

	if err := a.store.ReplaceUserInboundBindingsTx(ctx, userID, nextBindings); err != nil {
		a.mu.Unlock()
		return nil, err
	}

	if err := a.applyLocked(ctx, true); err != nil {
		if rbErr := a.store.ReplaceUserInboundBindingsTx(ctx, userID, prevBindings); rbErr != nil {
			a.mu.Unlock()
			return nil, errs.New(errs.CodeConfigRollback, fmt.Sprintf("reload failed (%v) and binding rollback failed (%v)", err, rbErr), "inspect database and restart m-ui", err)
		}
		a.mu.Unlock()
		return nil, err
	}

	bindings, err := a.store.ListUserInboundBindings(ctx, userID)
	kickIDs := a.collector.ActiveConnIDsByUserAndInbounds(userID, removedNames)
	a.mu.Unlock()
	a.kickConnections(ctx, kickIDs)
	return bindings, err
}

func (a *App) resolveHost(ctx context.Context, fallbackHost string) string {
	val, _, _ := a.store.GetSetting(ctx, store.SettingPublicHost)
	val = NormalizePublicHost(val)
	if val != "" && val != "0.0.0.0" {
		return val
	}
	host := fallbackHost
	if h, _, err := net.SplitHostPort(fallbackHost); err == nil {
		host = h
	}
	host = NormalizePublicHost(host)
	if host == "" || host == "0.0.0.0" {
		return "127.0.0.1"
	}
	return host
}

func (a *App) resolveHostForFamily(ctx context.Context, fallbackHost, family string) (string, error) {
	norm, err := NormalizeIPFamily(family)
	if err != nil {
		return "", err
	}
	if norm == "ipv6" {
		raw, _, err := a.store.GetSetting(ctx, store.SettingPublicHostIPv6)
		if err != nil {
			return "", err
		}
		valid, err := ValidatePublicHostIPv6(raw)
		if err != nil {
			return "", err
		}
		if valid == "" {
			return "", errs.New(
				errs.CodeValidationError,
				"public_host_ipv6 is not configured",
				"configure Public Host (IPv6) in Settings or omit the family query parameter",
				nil,
			)
		}
		return valid, nil
	}
	return a.resolveHost(ctx, fallbackHost), nil
}

func (a *App) UserLinks(ctx context.Context, userID int64, fallbackHost string) ([]LinkDetail, error) {
	return a.UserLinksForFamily(ctx, userID, fallbackHost, "")
}

func (a *App) UserLinksForFamily(ctx context.Context, userID int64, fallbackHost, family string) ([]LinkDetail, error) {
	host, err := a.resolveHostForFamily(ctx, fallbackHost, family)
	if err != nil {
		return nil, err
	}
	bindings, err := a.store.ListUserInboundBindings(ctx, userID)
	if err != nil {
		return nil, err
	}
	inbounds, err := a.store.ListInbounds(ctx, false)
	if err != nil {
		return nil, err
	}
	inboundByID := make(map[int64]store.Inbound, len(inbounds))
	for _, in := range inbounds {
		inboundByID[in.ID] = in
	}
	certCache := make(map[int64]*protocol.CertRef)
	out := make([]LinkDetail, 0, len(bindings))
	for _, b := range bindings {
		in, ok := inboundByID[b.InboundID]
		if !ok {
			continue
		}
		proto, err := protocol.Get(in.Protocol)
		if err != nil {
			continue
		}
		var certRef *protocol.CertRef
		if in.CertID != nil {
			if cached, hit := certCache[*in.CertID]; hit {
				certRef = cached
			} else {
				resolved, _ := a.inbounds.resolveCertRef(ctx, in.CertID)
				certCache[*in.CertID] = resolved
				certRef = resolved
			}
		}
		link, err := proto.ShareLink(protocol.Node{
			ID: in.ID, Name: in.Name, Protocol: in.Protocol, Listen: in.Listen, Port: in.Port, PortSpec: in.PortSpec, Enabled: in.Enabled, Cert: certRef, ConfigJSON: in.ConfigJSON,
		}, protocol.UserBinding{
			UserID: b.UserID, Username: b.Username, InboundKey: b.InboundKey, CredentialJSON: b.CredentialJSON,
		}, host)
		if err != nil {
			continue
		}
		out = append(out, LinkDetail{
			InboundID:      in.ID,
			InboundName:    in.Name,
			Protocol:       in.Protocol,
			Port:           in.Port,
			InboundEnabled: in.Enabled,
			InboundKey:     b.InboundKey,
			ShareLink:      link,
		})
	}
	return out, nil
}

func (a *App) RenderSubscription(ctx context.Context, token, target, fallbackHost string) (string, error) {
	return a.RenderSubscriptionForFamily(ctx, token, target, fallbackHost, "")
}

func (a *App) RenderSubscriptionForFamily(ctx context.Context, token, target, fallbackHost, family string) (string, error) {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "", "base64", "raw":
	default:
		return "", errs.New(
			errs.CodeUnsupportedSubTgt,
			fmt.Sprintf("subscription target %q is not supported in Phase 1", target),
			"use default (base64) or target=raw for universal share links",
			nil,
		)
	}

	user, err := a.store.GetUserBySubToken(ctx, token)
	if err != nil {
		return "", err
	}
	if !user.Enabled || isUserQuotaExceeded(user) || isUserExpired(user, time.Now().Unix()) {
		return "", nil
	}
	links, err := a.UserLinksForFamily(ctx, user.ID, fallbackHost, family)
	if err != nil {
		return "", err
	}
	lines := make([]string, 0, len(links))
	for _, l := range links {
		if l.InboundEnabled && strings.TrimSpace(l.ShareLink) != "" {
			lines = append(lines, l.ShareLink)
		}
	}
	raw := strings.Join(lines, "\n")
	if target == "raw" {
		return raw, nil
	}
	return base64.StdEncoding.EncodeToString([]byte(raw)), nil
}

func toProtocolBindings(recs []store.InboundUserRecord) []protocol.UserBinding {
	out := make([]protocol.UserBinding, 0, len(recs))
	for _, r := range recs {
		out = append(out, protocol.UserBinding{
			UserID:         r.UserID,
			Username:       r.Username,
			InboundKey:     r.InboundKey,
			CredentialJSON: r.CredentialJSON,
		})
	}
	return out
}

func inboundOptionsChanged(prevRaw, nextRaw json.RawMessage) bool {
	p := bytes.TrimSpace(prevRaw)
	n := bytes.TrimSpace(nextRaw)
	if len(p) == 0 && len(n) == 0 {
		return false
	}
	var pv, nv any
	if json.Unmarshal(p, &pv) != nil || json.Unmarshal(n, &nv) != nil {
		return !bytes.Equal(p, n)
	}
	return !reflect.DeepEqual(pv, nv)
}

func inboundSecurityChanged(prev, next store.Inbound) bool {
	if (prev.CertID == nil) != (next.CertID == nil) {
		return true
	}
	if prev.CertID != nil && next.CertID != nil && *prev.CertID != *next.CertID {
		return true
	}
	prevIR, err1 := protocol.DecodeNodeSpec(protocol.Node{Protocol: prev.Protocol, ConfigJSON: prev.ConfigJSON})
	nextIR, err2 := protocol.DecodeNodeSpec(protocol.Node{Protocol: next.Protocol, ConfigJSON: next.ConfigJSON})
	if err1 != nil || err2 != nil {
		return prev.ConfigJSON != next.ConfigJSON
	}
	if prevIR.Security.Mode != nextIR.Security.Mode ||
		!slices.Equal(prevIR.Security.ALPN, nextIR.Security.ALPN) ||
		!reflect.DeepEqual(prevIR.Security.Reality, nextIR.Security.Reality) ||
		prevIR.Transport != nextIR.Transport ||
		inboundOptionsChanged(prevIR.Options, nextIR.Options) {
		return true
	}
	return false
}
