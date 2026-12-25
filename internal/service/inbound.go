package service

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/666OS/m-ui/internal/cert"
	"github.com/666OS/m-ui/internal/config"
	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/mihomo"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

type PortChecker func(listen string, port int, proto string) error

func DefaultPortChecker(listen string, port int, proto string) error {
	addr := net.JoinHostPort(listen, fmt.Sprintf("%d", port))
	checkTCP, checkUDP := false, false
	if p, err := protocol.Get(proto); err == nil {
		netType := p.Capabilities().Network
		checkTCP = netType == "TCP" || netType == "TCP+UDP"
		checkUDP = netType == "UDP" || netType == "TCP+UDP"
	}

	if checkTCP {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return errs.New(errs.CodePortInUse, fmt.Sprintf("TCP port %d on %s is already in use", port, listen), "choose another port or stop the conflicting process", err)
		}
		_ = ln.Close()
	}
	if checkUDP {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return errs.New(errs.CodePortInUse, fmt.Sprintf("UDP port %d on %s is already in use", port, listen), "choose another port or stop the conflicting process", err)
		}
		_ = pc.Close()
	}
	return nil
}

type InboundService struct {
	store       *store.Store
	paths       config.Paths
	pipeline    *mihomo.Pipeline
	portChecker PortChecker
}

func NewInboundService(st *store.Store, paths config.Paths, pipeline *mihomo.Pipeline) *InboundService {
	return &InboundService{
		store:       st,
		paths:       paths,
		pipeline:    pipeline,
		portChecker: DefaultPortChecker,
	}
}

func (s *InboundService) WithPortChecker(fn PortChecker) *InboundService {
	s.portChecker = fn
	return s
}

func (s *InboundService) GenerateSelfSignedCert(ctx context.Context, name, commonName string, validDays int) (store.Certificate, error) {
	data, err := cert.GenerateSelfSigned(name, commonName, validDays, time.Now())
	if err != nil {
		return store.Certificate{}, err
	}
	rec, err := s.store.CreateCertificate(ctx, store.Certificate{
		Name:              data.Name,
		Source:            data.Source,
		CertPEM:           data.CertPEM,
		KeyPEM:            data.KeyPEM,
		FingerprintSHA256: data.FingerprintSHA256,
		CommonName:        data.CommonName,
		ExpiresAt:         data.ExpiresAt,
	})
	if err != nil {
		return store.Certificate{}, err
	}
	if _, _, err := cert.MaterializeFiles(s.paths.CertsDir, rec.ID, rec.CertPEM, rec.KeyPEM); err != nil {
		_ = s.store.DeleteCertificate(ctx, rec.ID)
		return store.Certificate{}, err
	}
	return rec, nil
}

func (s *InboundService) ImportCert(ctx context.Context, name, certPEM, keyPEM string) (store.Certificate, error) {
	data, err := cert.ValidateAndParsePEM(name, certPEM, keyPEM)
	if err != nil {
		return store.Certificate{}, err
	}
	rec, err := s.store.CreateCertificate(ctx, store.Certificate{
		Name:              data.Name,
		Source:            data.Source,
		CertPEM:           data.CertPEM,
		KeyPEM:            data.KeyPEM,
		FingerprintSHA256: data.FingerprintSHA256,
		CommonName:        data.CommonName,
		ExpiresAt:         data.ExpiresAt,
	})
	if err != nil {
		return store.Certificate{}, err
	}
	if _, _, err := cert.MaterializeFiles(s.paths.CertsDir, rec.ID, rec.CertPEM, rec.KeyPEM); err != nil {
		_ = s.store.DeleteCertificate(ctx, rec.ID)
		return store.Certificate{}, err
	}
	return rec, nil
}

func (s *InboundService) resolveCertRef(ctx context.Context, certID *int64) (*protocol.CertRef, error) {
	if certID == nil {
		return nil, nil
	}
	rec, err := s.store.GetCertificate(ctx, *certID)
	if err != nil {
		return nil, err
	}
	certPath, keyPath, err := cert.MaterializeFiles(s.paths.CertsDir, rec.ID, rec.CertPEM, rec.KeyPEM)
	if err != nil {
		return nil, err
	}
	return &protocol.CertRef{
		ID:                rec.ID,
		Source:            rec.Source,
		SelfSigned:        rec.Source == cert.SourceSelfSigned || cert.IsSelfSignedPEM(rec.CertPEM),
		CertPath:          certPath,
		KeyPath:           keyPath,
		FingerprintSHA256: rec.FingerprintSHA256,
		CommonName:        rec.CommonName,
	}, nil
}

func (s *InboundService) BuildConfigSpec(ctx context.Context, logLevel string, ipv6 bool) (mihomo.ConfigSpec, error) {
	return s.buildConfigSpec(ctx, logLevel, ipv6, nil)
}

func (s *InboundService) BuildConfigSpecWithSystem(ctx context.Context, logLevel string, ipv6 bool, sysCfg SystemConfig) (mihomo.ConfigSpec, error) {
	return s.buildConfigSpec(ctx, logLevel, ipv6, &sysCfg)
}

func (s *InboundService) buildConfigSpec(ctx context.Context, logLevel string, ipv6 bool, overrideSys *SystemConfig) (mihomo.ConfigSpec, error) {
	inbounds, err := s.store.ListInbounds(ctx, true)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}
	allBindings, err := s.store.ListAllEnabledInboundUsers(ctx)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}
	certRefCache := make(map[int64]*protocol.CertRef)
	referencedCertIDs := make(map[int64]bool)
	for _, in := range inbounds {
		if in.CertID != nil {
			referencedCertIDs[*in.CertID] = true
		}
	}
	if len(referencedCertIDs) > 0 {
		if certs, err := s.store.ListCertificates(ctx); err == nil {
			for _, rec := range certs {
				if !referencedCertIDs[rec.ID] {
					continue
				}
				certPath, keyPath, mErr := cert.MaterializeFiles(s.paths.CertsDir, rec.ID, rec.CertPEM, rec.KeyPEM)
				if mErr != nil {
					continue
				}
				certRefCache[rec.ID] = &protocol.CertRef{
					ID:                rec.ID,
					Source:            rec.Source,
					SelfSigned:        rec.Source == cert.SourceSelfSigned || cert.IsSelfSignedPEM(rec.CertPEM),
					CertPath:          certPath,
					KeyPath:           keyPath,
					FingerprintSHA256: rec.FingerprintSHA256,
					CommonName:        rec.CommonName,
				}
			}
		}
	}

	listeners := make([]map[string]any, 0, len(inbounds))
	for _, in := range inbounds {
		proto, err := protocol.Get(in.Protocol)
		if err != nil {
			return mihomo.ConfigSpec{}, err
		}
		var certRef *protocol.CertRef
		if in.CertID != nil {
			if cached, ok := certRefCache[*in.CertID]; ok {
				certRef = cached
			} else {
				certRef, err = s.resolveCertRef(ctx, in.CertID)
				if err != nil {
					return mihomo.ConfigSpec{}, err
				}
				certRefCache[*in.CertID] = certRef
			}
		}
		userRecs := allBindings[in.ID]
		if len(userRecs) == 0 {
			continue
		}
		bindings := make([]protocol.UserBinding, 0, len(userRecs))
		for _, r := range userRecs {
			bindings = append(bindings, protocol.UserBinding{
				UserID:         r.UserID,
				Username:       r.Username,
				InboundKey:     r.InboundKey,
				CredentialJSON: r.CredentialJSON,
			})
		}
		listener, err := proto.BuildListener(protocol.Node{
			ID:         in.ID,
			Name:       in.Name,
			Protocol:   in.Protocol,
			Listen:     in.Listen,
			Port:       in.Port,
			PortSpec:   in.PortSpec,
			Enabled:    in.Enabled,
			Cert:       certRef,
			ConfigJSON: in.ConfigJSON,
		}, bindings)
		if err != nil {
			return mihomo.ConfigSpec{}, err
		}
		listeners = append(listeners, listener)
	}

	outbounds, err := s.store.ListOutbounds(ctx, true)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}
	proxies := make([]map[string]any, 0, len(outbounds))
	for _, ob := range outbounds {
		spec, err := outboundToSpec(ob)
		if err != nil {
			return mihomo.ConfigSpec{}, err
		}
		entry, err := protocol.CompileOutboundProxy(spec)
		if err != nil {
			return mihomo.ConfigSpec{}, err
		}
		proxies = append(proxies, entry)
	}

	groupSpecs, _, err := loadProxyGroupSpecs(ctx, s.store)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}

	providerSpecs, err := loadRuleProviderSpecs(ctx, s.store)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}

	ruleSet, err := loadRuleSet(ctx, s.store)
	if err != nil {
		return mihomo.ConfigSpec{}, err
	}

	var sysCfg SystemConfig
	if overrideSys != nil {
		sysCfg = *overrideSys
	} else {
		sysCfg, err = loadSystemConfig(ctx, s.store)
		if err != nil {
			return mihomo.ConfigSpec{}, err
		}
	}

	return mihomo.ConfigSpec{
		SocketPath:        s.paths.SocketPath,
		LogLevel:          logLevel,
		IPv6:              ipv6,
		TCPConcurrent:     sysCfg.Runtime.TCPConcurrent,
		KeepAliveIdle:     sysCfg.Runtime.KeepAliveIdle,
		KeepAliveInterval: sysCfg.Runtime.KeepAliveInterval,
		GeoAutoUpdate:     sysCfg.Runtime.GeoAutoUpdate,
		GeoUpdateInterval: sysCfg.Runtime.GeoUpdateInterval,
		Listeners:         listeners,
		Proxies:           proxies,
		Groups:            compileProxyGroups(groupSpecs),
		RuleProviders:     protocol.CompileRuleProviders(providerSpecs),
		Rules:             protocol.CompileRules(ruleSet.Rules, ruleSet.MatchOutbound),
		DNS:               protocol.CompileDNS(sysCfg.DNS),
		Sniffer:           protocol.CompileSniffer(sysCfg.Sniffer),
	}, nil
}
