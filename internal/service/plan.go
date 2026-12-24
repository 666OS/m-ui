package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
	"github.com/666OS/m-ui/internal/plan"
	"github.com/666OS/m-ui/internal/protocol"
	"github.com/666OS/m-ui/internal/store"
)

const (
	lastApplyMarkerFile = ".last-apply-snapshot"
	maxPlanChangesAuto  = 20
)

type PlanApplyResult struct {
	DryRun       bool             `json:"dry_run"`
	Applied      bool             `json:"applied"`
	PreflightOK  bool             `json:"preflight_ok"`
	SnapshotName string           `json:"snapshot_name,omitempty"`
	Diff         plan.DiffSummary `json:"diff"`
}

type PlanUndoResult struct {
	RestoredSnapshot string `json:"restored_snapshot"`
	Reloaded         bool   `json:"reloaded"`
}

func (a *App) lastApplyMarkerPath() string {
	return filepath.Join(a.paths.BackupsDir, lastApplyMarkerFile)
}

func (a *App) writeLastApplySnapshot(name string) error {
	if err := os.MkdirAll(a.paths.BackupsDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(a.lastApplyMarkerPath(), []byte(strings.TrimSpace(name)+"\n"), 0o600)
}

func (a *App) readLastApplySnapshot() (string, error) {
	b, err := os.ReadFile(a.lastApplyMarkerPath())
	if err != nil {
		return "", errs.New(errs.CodeNotFound, "no automatic apply snapshot found", "run 'm-ui apply -f <file>' first before using undo", err)
	}
	name := strings.TrimSpace(string(b))
	if name == "" || !backupNameRe.MatchString(name) {
		return "", errs.New(errs.CodeNotFound, "last apply snapshot reference is missing or invalid", "use 'm-ui restore --file <backup.db>' instead", nil)
	}
	full := filepath.Join(a.paths.BackupsDir, name)
	if _, err := os.Stat(full); err != nil {
		return "", errs.New(errs.CodeNotFound, fmt.Sprintf("snapshot file %q no longer exists", name), "use 'm-ui restore --file <backup.db>' instead", err)
	}
	return name, nil
}

func parseConfigMap(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

func encodeConfigMap(m map[string]any) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func exportStateFromStore(ctx context.Context, st *store.Store) (plan.StateDocument, error) {
	inbounds, err := st.ListInbounds(ctx, false)
	if err != nil {
		return plan.StateDocument{}, err
	}
	inboundNameByID := make(map[int64]string, len(inbounds))
	inEntries := make([]plan.InboundEntry, 0, len(inbounds))
	for _, in := range inbounds {
		inboundNameByID[in.ID] = in.Name
		inEntries = append(inEntries, plan.InboundEntry{
			Name:     in.Name,
			Protocol: in.Protocol,
			Listen:   in.Listen,
			Port:     in.Port,
			PortSpec: in.PortSpec,
			Enabled:  in.Enabled,
			CertID:   in.CertID,
			Config:   parseConfigMap(in.ConfigJSON),
		})
	}

	users, err := st.ListUsers(ctx)
	if err != nil {
		return plan.StateDocument{}, err
	}
	uEntries := make([]plan.UserEntry, 0, len(users))
	for _, u := range users {
		bindings, err := st.ListUserInboundBindings(ctx, u.ID)
		if err != nil {
			return plan.StateDocument{}, err
		}
		boundNames := make([]string, 0, len(bindings))
		for _, b := range bindings {
			if name, ok := inboundNameByID[b.InboundID]; ok {
				boundNames = append(boundNames, name)
			}
		}
		uEntries = append(uEntries, plan.UserEntry{
			Username:   u.Username,
			Enabled:    u.Enabled,
			Note:       u.Note,
			SubToken:   u.SubToken,
			QuotaBytes: u.QuotaBytes,
			ExpiresAt:  u.ExpiresAt,
			Inbounds:   boundNames,
		})
	}

	outbounds, err := st.ListOutbounds(ctx, false)
	if err != nil {
		return plan.StateDocument{}, err
	}
	obEntries := make([]plan.OutboundEntry, 0, len(outbounds))
	for _, ob := range outbounds {
		obEntries = append(obEntries, plan.OutboundEntry{
			Name:    ob.Name,
			Type:    ob.Type,
			Server:  ob.Server,
			Port:    ob.Port,
			Enabled: ob.Enabled,
			Note:    ob.Note,
			Config:  parseConfigMap(ob.ConfigJSON),
		})
	}

	groups, err := st.ListProxyGroups(ctx)
	if err != nil {
		return plan.StateDocument{}, err
	}
	grpEntries := make([]plan.ProxyGroupEntry, 0, len(groups))
	for _, g := range groups {
		spec, err := groupRowToSpec(g)
		if err != nil {
			return plan.StateDocument{}, err
		}
		grpEntries = append(grpEntries, plan.ProxyGroupEntry{
			Name:              spec.Name,
			Type:              spec.Type,
			Proxies:           spec.Proxies,
			ProxyGroupOptions: spec.ProxyGroupOptions,
		})
	}

	rs, err := loadRuleSet(ctx, st)
	if err != nil {
		return plan.StateDocument{}, err
	}

	publicHost, _, err := st.GetSetting(ctx, store.SettingPublicHost)
	if err != nil {
		return plan.StateDocument{}, err
	}
	logLevel := DefaultLogLevel
	if raw, ok, err := st.GetSetting(ctx, store.SettingLogLevel); err == nil && ok && strings.TrimSpace(raw) != "" {
		if valid, err := ValidateLogLevel(raw); err == nil {
			logLevel = valid
		}
	}
	ipv6 := DefaultIPv6
	if raw, ok, err := st.GetSetting(ctx, store.SettingIPv6); err == nil && ok {
		ipv6 = parseBoolSetting(raw, DefaultIPv6)
	}
	sysCfg, err := loadSystemConfig(ctx, st)
	if err != nil {
		return plan.StateDocument{}, err
	}

	return plan.Normalize(plan.StateDocument{
		SchemaVersion: plan.SchemaVersion,
		Users:         uEntries,
		Inbounds:      inEntries,
		Outbounds:     obEntries,
		ProxyGroups:   grpEntries,
		Rules: plan.RuleSetEntry{
			Items:         rs.Rules,
			MatchOutbound: rs.MatchOutbound,
		},
		SystemConfig: plan.SystemConfigEntry{
			PublicHost: publicHost,
			LogLevel:   logLevel,
			IPv6:       ipv6,
			DNS:        sysCfg.DNS,
			Sniffer:    sysCfg.Sniffer,
		},
	}), nil
}

func (a *App) ExportState(ctx context.Context, reveal bool) (plan.StateDocument, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	doc, err := exportStateFromStore(ctx, a.store)
	if err != nil {
		return plan.StateDocument{}, "", err
	}
	if !reveal {
		doc = plan.RedactDocument(doc)
	}
	y, err := plan.MarshalYAML(doc)
	if err != nil {
		return plan.StateDocument{}, "", errs.New(errs.CodeStoreError, "failed to encode state YAML", "retry export", err)
	}
	return doc, string(y), nil
}

func (a *App) applyDocumentToStore(ctx context.Context, st *store.Store, doc plan.StateDocument) error {
	logLevel := doc.SystemConfig.LogLevel
	if strings.TrimSpace(logLevel) == "" {
		logLevel = DefaultLogLevel
	}
	logLevel, err := ValidateLogLevel(logLevel)
	if err != nil {
		return err
	}
	normDNS, err := protocol.NormalizeAndValidateDNS(doc.SystemConfig.DNS)
	if err != nil {
		return err
	}
	normSniffer, err := protocol.NormalizeAndValidateSniffer(doc.SystemConfig.Sniffer)
	if err != nil {
		return err
	}
	dnsBytes, _ := json.Marshal(normDNS)
	snifferBytes, _ := json.Marshal(normSniffer)
	if err := st.SetSetting(ctx, store.SettingPublicHost, strings.TrimSpace(doc.SystemConfig.PublicHost)); err != nil {
		return err
	}
	if err := st.SetSetting(ctx, store.SettingLogLevel, logLevel); err != nil {
		return err
	}
	if err := st.SetSetting(ctx, store.SettingIPv6, strconv.FormatBool(doc.SystemConfig.IPv6)); err != nil {
		return err
	}
	if err := st.SetSetting(ctx, store.SettingDNSJSON, string(dnsBytes)); err != nil {
		return err
	}
	if err := st.SetSetting(ctx, store.SettingSnifferJSON, string(snifferBytes)); err != nil {
		return err
	}

	existingObs, err := st.ListOutbounds(ctx, false)
	if err != nil {
		return err
	}
	obByName := make(map[string]store.Outbound, len(existingObs))
	for _, ob := range existingObs {
		obByName[ob.Name] = ob
	}
	wantOb := make(map[string]struct{}, len(doc.Outbounds))
	for _, entry := range doc.Outbounds {
		wantOb[entry.Name] = struct{}{}
		cfgStr, err := encodeConfigMap(entry.Config)
		if err != nil {
			return err
		}
		obModel := store.Outbound{
			Name:       entry.Name,
			Type:       entry.Type,
			Server:     entry.Server,
			Port:       entry.Port,
			Enabled:    entry.Enabled,
			Note:       entry.Note,
			ConfigJSON: cfgStr,
		}
		norm, err := normalizeOutboundRecord(obModel)
		if err != nil {
			return err
		}
		if cur, ok := obByName[entry.Name]; ok {
			norm.ID = cur.ID
			if _, err := st.UpdateOutbound(ctx, norm); err != nil {
				return err
			}
		} else {
			if _, err := st.CreateOutbound(ctx, norm); err != nil {
				return err
			}
		}
	}

	inSvc := NewInboundService(st, a.paths, a.pipeline)
	existingIns, err := st.ListInbounds(ctx, false)
	if err != nil {
		return err
	}
	inByName := make(map[string]store.Inbound, len(existingIns))
	for _, in := range existingIns {
		inByName[in.Name] = in
	}
	wantIn := make(map[string]struct{}, len(doc.Inbounds))
	finalInboundIDByName := make(map[string]int64, len(doc.Inbounds))
	for _, entry := range doc.Inbounds {
		wantIn[entry.Name] = struct{}{}
		cfgStr, err := encodeConfigMap(entry.Config)
		if err != nil {
			return err
		}
		port := entry.Port
		portSpec := strings.TrimSpace(entry.PortSpec)
		if portSpec != "" {
			first, err := protocol.FirstPortFromSpec(portSpec)
			if err != nil {
				return err
			}
			port = first
		}
		inModel := store.Inbound{
			Name:       entry.Name,
			Protocol:   entry.Protocol,
			Listen:     entry.Listen,
			Port:       port,
			PortSpec:   portSpec,
			Enabled:    entry.Enabled,
			CertID:     entry.CertID,
			ConfigJSON: cfgStr,
		}
		certRef, err := inSvc.resolveCertRef(ctx, inModel.CertID)
		if err != nil {
			return err
		}
		p, err := protocol.Get(inModel.Protocol)
		if err != nil {
			return err
		}
		if err := p.ValidateNode(protocol.Node{
			Name:       inModel.Name,
			Protocol:   inModel.Protocol,
			Listen:     inModel.Listen,
			Port:       inModel.Port,
			PortSpec:   inModel.PortSpec,
			Enabled:    inModel.Enabled,
			Cert:       certRef,
			ConfigJSON: inModel.ConfigJSON,
		}, nil); err != nil {
			return err
		}
		if cur, ok := inByName[entry.Name]; ok {
			inModel.ID = cur.ID
			upd, err := st.UpdateInbound(ctx, inModel)
			if err != nil {
				return err
			}
			finalInboundIDByName[upd.Name] = upd.ID
		} else {
			created, err := st.CreateInbound(ctx, inModel)
			if err != nil {
				return err
			}
			finalInboundIDByName[created.Name] = created.ID
		}
	}

	existingUsers, err := st.ListUsers(ctx)
	if err != nil {
		return err
	}
	userByName := make(map[string]store.User, len(existingUsers))
	for _, u := range existingUsers {
		userByName[u.Username] = u
	}
	wantUsers := make(map[string]struct{}, len(doc.Users))
	for _, entry := range doc.Users {
		wantUsers[entry.Username] = struct{}{}
		var uid int64
		if cur, ok := userByName[entry.Username]; ok {
			uid = cur.ID
			cur.Username = entry.Username
			cur.Note = entry.Note
			cur.Enabled = entry.Enabled
			cur.QuotaBytes = entry.QuotaBytes
			cur.ExpiresAt = entry.ExpiresAt
			if _, err := st.UpdateUser(ctx, cur); err != nil {
				return err
			}
		} else {
			created, err := st.CreateUserWithLimits(ctx, entry.Username, entry.Note, entry.Enabled, entry.QuotaBytes, entry.ExpiresAt)
			if err != nil {
				return err
			}
			uid = created.ID
		}
		ids := make([]int64, 0, len(entry.Inbounds))
		for _, inName := range entry.Inbounds {
			inID, ok := finalInboundIDByName[inName]
			if !ok {
				return errs.New(errs.CodeValidationError, fmt.Sprintf("user %q references unknown inbound %q", entry.Username, inName), "ensure every bound inbound exists in target YAML", nil)
			}
			ids = append(ids, inID)
		}
		curBindings, err := st.ListUserInboundBindings(ctx, uid)
		if err != nil {
			return err
		}
		existingByIn := make(map[int64]store.InboundUserRecord, len(curBindings))
		for _, b := range curBindings {
			existingByIn[b.InboundID] = b
		}
		newBindings := make([]store.InboundUserRecord, 0, len(ids))
		for _, inID := range ids {
			if prev, ok := existingByIn[inID]; ok {
				newBindings = append(newBindings, prev)
				continue
			}
			inRec, err := st.GetInbound(ctx, inID)
			if err != nil {
				return err
			}
			p, err := protocol.Get(inRec.Protocol)
			if err != nil {
				return err
			}
			key, credJSON, err := p.GenerateCredential(entry.Username, inRec.ConfigJSON)
			if err != nil {
				return err
			}
			newBindings = append(newBindings, store.InboundUserRecord{
				UserID:         uid,
				InboundID:      inID,
				InboundKey:     key,
				CredentialJSON: credJSON,
			})
		}
		if err := st.ReplaceUserInboundBindingsTx(ctx, uid, newBindings); err != nil {
			return err
		}
	}

	for _, u := range existingUsers {
		if _, keep := wantUsers[u.Username]; !keep {
			if err := st.DeleteUser(ctx, u.ID); err != nil {
				return err
			}
		}
	}
	for _, in := range existingIns {
		if _, keep := wantIn[in.Name]; !keep {
			if err := st.DeleteInbound(ctx, in.ID); err != nil {
				return err
			}
		}
	}

	existingGrps, err := st.ListProxyGroups(ctx)
	if err != nil {
		return err
	}
	grpByName := make(map[string]store.ProxyGroup, len(existingGrps))
	for _, g := range existingGrps {
		grpByName[g.Name] = g
	}
	wantGrps := make(map[string]struct{}, len(doc.ProxyGroups))
	for _, entry := range doc.ProxyGroups {
		wantGrps[entry.Name] = struct{}{}
	}
	for _, g := range existingGrps {
		if _, keep := wantGrps[g.Name]; !keep {
			if err := st.DeleteProxyGroup(ctx, g.ID); err != nil {
				return err
			}
		}
	}
	enabledObs := make(map[string]struct{})
	for _, ob := range doc.Outbounds {
		if ob.Enabled {
			enabledObs[ob.Name] = struct{}{}
		}
	}
	for _, entry := range doc.ProxyGroups {
		otherGroups := make(map[string][]string, len(doc.ProxyGroups))
		for _, g := range doc.ProxyGroups {
			if g.Name != entry.Name {
				otherGroups[g.Name] = g.Proxies
			}
		}
		norm, err := protocol.NormalizeAndValidateProxyGroup(protocol.ProxyGroupSpec{
			Name:              entry.Name,
			Type:              entry.Type,
			Proxies:           entry.Proxies,
			ProxyGroupOptions: entry.ProxyGroupOptions,
		}, protocol.GroupRefs{
			Outbounds: enabledObs,
			Groups:    otherGroups,
		})
		if err != nil {
			return err
		}
		row, err := groupSpecToRow(norm)
		if err != nil {
			return err
		}
		if cur, ok := grpByName[entry.Name]; ok {
			row.ID = cur.ID
			if _, err := st.UpdateProxyGroup(ctx, row); err != nil {
				return err
			}
		} else {
			if _, err := st.CreateProxyGroup(ctx, row); err != nil {
				return err
			}
		}
	}

	matchOut := strings.TrimSpace(doc.Rules.MatchOutbound)
	if matchOut == "" {
		matchOut = protocol.TargetDirect
	}
	enabledRouteTargets := make(map[string]struct{}, len(enabledObs)+len(doc.ProxyGroups))
	for k := range enabledObs {
		enabledRouteTargets[k] = struct{}{}
	}
	for _, g := range doc.ProxyGroups {
		enabledRouteTargets[g.Name] = struct{}{}
	}
	inNames := make(map[string]struct{}, len(doc.Inbounds))
	for _, in := range doc.Inbounds {
		inNames[in.Name] = struct{}{}
	}
	uNames := make(map[string]struct{}, len(doc.Users))
	for _, u := range doc.Users {
		uNames[u.Username] = struct{}{}
	}
	normRules, err := protocol.NormalizeAndValidateRules(doc.Rules.Items, protocol.RuleRefs{
		Outbounds: enabledRouteTargets,
		Inbounds:  inNames,
		Users:     uNames,
	})
	if err != nil {
		return err
	}
	normMatch, err := protocol.ValidateRuleOutbound(matchOut, enabledRouteTargets)
	if err != nil {
		return err
	}
	if err := st.ReplaceRules(ctx, toStoreRules(normRules), normMatch); err != nil {
		return err
	}

	for _, ob := range existingObs {
		if _, keep := wantOb[ob.Name]; !keep {
			if err := st.DeleteOutbound(ctx, ob.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *App) preflightTarget(ctx context.Context, target plan.StateDocument) error {
	tmpFile, err := os.CreateTemp("", "m-ui-plan-preflight-*.db")
	if err != nil {
		return errs.New(errs.CodeStoreError, "failed to create temp preflight database", "check temp directory permissions", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)
	defer os.Remove(tmpPath + "-wal")
	defer os.Remove(tmpPath + "-shm")

	if err := a.store.VacuumInto(ctx, tmpPath); err != nil {
		return err
	}
	tmpStore, err := store.Open(ctx, tmpPath)
	if err != nil {
		return err
	}
	defer tmpStore.Close()

	if err := a.applyDocumentToStore(ctx, tmpStore, target); err != nil {
		return err
	}
	if a.pipeline == nil {
		return nil
	}
	logLevel := target.SystemConfig.LogLevel
	if strings.TrimSpace(logLevel) == "" {
		logLevel = DefaultLogLevel
	}
	spec, err := NewInboundService(tmpStore, a.paths, a.pipeline).BuildConfigSpec(ctx, logLevel, target.SystemConfig.IPv6)
	if err != nil {
		return err
	}
	_, err = a.pipeline.ValidateSpec(ctx, spec)
	return err
}

func (a *App) ApplyPlan(ctx context.Context, yamlBody string, dryRun, yes bool) (PlanApplyResult, error) {
	target, err := plan.ParseYAML([]byte(yamlBody))
	if err != nil {
		return PlanApplyResult{}, err
	}
	if redactedPaths := plan.ContainsRedacted(target); len(redactedPaths) > 0 {
		return PlanApplyResult{}, errs.New(
			errs.CodeValidationError,
			fmt.Sprintf("state YAML contains redacted placeholders at: %s", strings.Join(redactedPaths, ", ")),
			"export full plaintext state with 'm-ui export --reveal' before applying",
			nil,
		)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	current, err := exportStateFromStore(ctx, a.store)
	if err != nil {
		return PlanApplyResult{}, err
	}
	diff := plan.Diff(current, target)

	if err := a.preflightTarget(ctx, target); err != nil {
		return PlanApplyResult{
			DryRun:      dryRun,
			Applied:     false,
			PreflightOK: false,
			Diff:        diff,
		}, err
	}

	if dryRun {
		return PlanApplyResult{
			DryRun:      true,
			Applied:     false,
			PreflightOK: true,
			Diff:        diff,
		}, nil
	}

	if !yes && (diff.TotalDeletes > 0 || diff.TotalChanges > maxPlanChangesAuto) {
		return PlanApplyResult{
				DryRun:      false,
				Applied:     false,
				PreflightOK: true,
				Diff:        diff,
			}, errs.New(
				"confirmation_required",
				fmt.Sprintf("plan requires confirmation (%d change(s), %d delete(s))", diff.TotalChanges, diff.TotalDeletes),
				"re-run with --yes after reviewing --dry-run output",
				nil,
			)
	}

	snap, err := a.saveSnapshotLocked(ctx)
	if err != nil {
		return PlanApplyResult{}, err
	}
	snapPath := filepath.Join(a.paths.BackupsDir, snap.Name)

	if err := a.applyDocumentToStore(ctx, a.store, target); err != nil {
		_ = a.store.RestoreFromSnapshot(ctx, snapPath)
		return PlanApplyResult{PreflightOK: true, SnapshotName: snap.Name, Diff: diff}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		_ = a.store.RestoreFromSnapshot(ctx, snapPath)
		_ = a.applyLocked(ctx, true)
		return PlanApplyResult{PreflightOK: true, SnapshotName: snap.Name, Diff: diff}, err
	}
	if err := a.writeLastApplySnapshot(snap.Name); err != nil {
		return PlanApplyResult{}, err
	}
	return PlanApplyResult{
		DryRun:       false,
		Applied:      true,
		PreflightOK:  true,
		SnapshotName: snap.Name,
		Diff:         diff,
	}, nil
}

func (a *App) UndoLastApply(ctx context.Context) (PlanUndoResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	snapName, err := a.readLastApplySnapshot()
	if err != nil {
		return PlanUndoResult{}, err
	}
	snapPath := filepath.Join(a.paths.BackupsDir, snapName)
	if err := a.store.RestoreFromSnapshot(ctx, snapPath); err != nil {
		return PlanUndoResult{}, err
	}
	if err := a.applyLocked(ctx, true); err != nil {
		return PlanUndoResult{}, err
	}
	return PlanUndoResult{
		RestoredSnapshot: snapName,
		Reloaded:         true,
	}, nil
}
