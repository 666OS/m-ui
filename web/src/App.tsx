import { Component, type ErrorInfo, lazy, type ReactNode, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, Certificate, Inbound, Outbound, OutboundSchema, ProtocolMeta, ProxyGroup, RuleSet, SystemStatus, User } from "./api";
import { createLatestGuard } from "./latest";
import { LangSwitch, useI18n } from "./i18n";
import { ThemePreference, useTheme } from "./theme";
import { BrandMark } from "./BrandMark";
import PasswordField from "./PasswordField";
import {
  CertificatesIcon,
  ConfigIcon,
  InboundsIcon,
  LogsIcon,
  OutboundsIcon,
  OverviewIcon,
  ProxyGroupsIcon,
  RulesIcon,
  SettingsIcon,
  UsersIcon,
} from "./NavIcons";
import OverviewView from "./OverviewView";
import { nextSequentialName } from "./naming";
import { dateInputToUnix, gbInputToBytes } from "./usage";

const CertificatesView = lazy(() => import("./CertificatesView"));
const ConfigView = lazy(() => import("./ConfigView"));
const InboundDrawer = lazy(() => import("./InboundDrawer"));
const InboundsView = lazy(() => import("./InboundsView"));
const LogsView = lazy(() => import("./LogsView"));
const OutboundDrawer = lazy(() => import("./OutboundDrawer"));
const OutboundsView = lazy(() => import("./OutboundsView"));
const ProxyGroupDrawer = lazy(() => import("./ProxyGroupDrawer"));
const ProxyGroupsView = lazy(() => import("./ProxyGroupsView"));
const RulesView = lazy(() => import("./RulesView"));
const UsersView = lazy(() => import("./UsersView"));
const McpTray = lazy(() => import("./SettingsOps").then((m) => ({ default: m.McpTray })));
const UpdatesTray = lazy(() => import("./SettingsOps").then((m) => ({ default: m.UpdatesTray })));
const BackupsTray = lazy(() => import("./SettingsOps").then((m) => ({ default: m.BackupsTray })));
const AboutTray = lazy(() => import("./SettingsOps").then((m) => ({ default: m.AboutTray })));

class ChunkErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { hasError: boolean }> {
  state = { hasError: false };
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  componentDidCatch(_err: Error, _info: ErrorInfo) {}
  componentDidUpdate(prevProps: { resetKey?: string }) {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false });
    }
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="banner banner-danger" role="alert">
          <span className="banner-text">Failed to load view chunk.</span>
          <button type="button" className="btn btn-secondary btn-xs" onClick={() => this.setState({ hasError: false })}>
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

type Tab = "overview" | "inbounds" | "users" | "outbounds" | "proxy-groups" | "rules" | "certificates" | "config" | "logs" | "settings";

function MenuIcon() {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <line x1="4" y1="6" x2="20" y2="6" />
      <line x1="4" y1="12" x2="20" y2="12" />
      <line x1="4" y1="18" x2="20" y2="18" />
    </svg>
  );
}

export default function App() {
  const { t } = useI18n();
  const { theme, setTheme } = useTheme();
  const [authChecked, setAuthChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [mustChange, setMustChange] = useState(false);

  const [loginPassword, setLoginPassword] = useState("");
  const [loginErr, setLoginErr] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);

  const [curPassword, setCurPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwErr, setPwErr] = useState("");
  const [pwBusy, setPwBusy] = useState(false);

  const [tab, setTab] = useState<Tab>("overview");
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [proxyGroups, setProxyGroups] = useState<ProxyGroup[]>([]);
  const [ruleSet, setRuleSet] = useState<RuleSet>({ rules: [], match_outbound: "DIRECT" });
  const [protocolMetas, setProtocolMetas] = useState<ProtocolMeta[]>([]);
  const [outboundSchema, setOutboundSchema] = useState<OutboundSchema | null>(null);
  const [certs, setCerts] = useState<Certificate[]>([]);
  const [users, setUsers] = useState<User[]>([]);

  const [globalErr, setGlobalErr] = useState("");
  const [sysErr, setSysErr] = useState("");
  const [toast, setToast] = useState("");
  const [overviewHeaderNode, setOverviewHeaderNode] = useState<HTMLDivElement | null>(null);
  const [configHeaderNode, setConfigHeaderNode] = useState<HTMLDivElement | null>(null);
  const [rulesHeaderNode, setRulesHeaderNode] = useState<HTMLDivElement | null>(null);
  const [logsHeaderNode, setLogsHeaderNode] = useState<HTMLDivElement | null>(null);
  const [muiVersion, setMuiVersion] = useState("");
  const refreshGuardRef = useRef(createLatestGuard());
  const tabGuardRef = useRef(createLatestGuard());

  const [editingInbound, setEditingInbound] = useState<Inbound | null>(null);
  const [inboundDrawerOpen, setInboundDrawerOpen] = useState(false);

  const [editingOutbound, setEditingOutbound] = useState<Outbound | null>(null);
  const [outboundDrawerOpen, setOutboundDrawerOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<ProxyGroup | null>(null);
  const [groupDrawerOpen, setGroupDrawerOpen] = useState(false);

  const [showCreateUser, setShowCreateUser] = useState(false);
  const [certCreateSignal, setCertCreateSignal] = useState(0);
  const [newUserName, setNewUserName] = useState("");
  const [newUserNote, setNewUserNote] = useState("");
  const [newUserQuotaGB, setNewUserQuotaGB] = useState("");
  const [newUserExpires, setNewUserExpires] = useState("");
  const [createUserErr, setCreateUserErr] = useState("");
  const [createUserBusy, setCreateUserBusy] = useState(false);
  const [publicHostInput, setPublicHostInput] = useState("");
  const [publicHostIPv6Input, setPublicHostIPv6Input] = useState("");
  const [hostBusy, setHostBusy] = useState(false);
  const [restartBusy, setRestartBusy] = useState(false);
  const [detectBusy, setDetectBusy] = useState(false);
  const [detectedIPs, setDetectedIPs] = useState<{ ipv4: string[]; ipv6: string[] } | null>(null);
  const [showChangePwModal, setShowChangePwModal] = useState(false);

  const openCreateUserModal = useCallback(() => {
    setNewUserName(nextSequentialName("user", users.map((u) => u.username)));
    setNewUserNote("");
    setNewUserQuotaGB("");
    setNewUserExpires("");
    setCreateUserErr("");
    setShowCreateUser(true);
  }, [users]);

  const closeCreateUserModal = useCallback(() => {
    setShowCreateUser(false);
    setNewUserQuotaGB("");
    setNewUserExpires("");
    setCreateUserErr("");
  }, []);

  const closeChangePwModal = useCallback(() => {
    setShowChangePwModal(false);
    setCurPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setPwErr("");
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (showChangePwModal) {
        closeChangePwModal();
      } else if (showCreateUser) {
        closeCreateUserModal();
      } else if (drawerOpen) {
        setDrawerOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [showChangePwModal, showCreateUser, drawerOpen, closeCreateUserModal, closeChangePwModal]);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? "" : cur)), 2200);
  }, []);

  const refreshData = useCallback(async () => {
    tabGuardRef.current.cancel();
    const { seq, signal } = refreshGuardRef.current.begin();
    try {
      const [st, settings, inbs, obs, pgs, rs, cs, us, schemas, obSchema] = await Promise.all([
        api.status(signal),
        api.getSettings(signal),
        api.listInbounds(signal),
        api.listOutbounds(signal),
        api.listProxyGroups(signal),
        api.getRules(signal),
        api.listCerts(signal),
        api.listUsers(signal),
        api.protocolSchemas(signal),
        api.outboundSchemas(signal),
      ]);
      if (!refreshGuardRef.current.isCurrent(seq, signal)) return;
      setStatus(st);
      setPublicHostInput(settings.public_host ?? st.public_host ?? "");
      setPublicHostIPv6Input(settings.public_host_ipv6 ?? st.public_host_ipv6 ?? "");
      setInbounds(inbs);
      setOutbounds(obs);
      setProxyGroups(pgs);
      setRuleSet(rs);
      setCerts(cs);
      setUsers(us);
      setProtocolMetas(schemas);
      setOutboundSchema(obSchema);
      setGlobalErr("");
    } catch (e) {
      if (!refreshGuardRef.current.isCurrent(seq, signal)) return;
      if (e instanceof ApiError && e.code === "password_change_required") {
        setMustChange(true);
        return;
      }
      if (e instanceof ApiError && e.code === "unauthorized") {
        setAuthenticated(false);
        return;
      }
      setGlobalErr(e instanceof ApiError ? e.message : t("app.loadPanelErr"));
    }
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        const me = await api.me();
        setAuthenticated(true);
        setMustChange(me.must_change_password);
      } catch {
        setAuthenticated(false);
      } finally {
        setAuthChecked(true);
      }
    })();
  }, []);

  useEffect(() => {
    if (authenticated && !mustChange) {
      void refreshData();
    }
  }, [authenticated, mustChange, refreshData]);

  useEffect(() => {
    return () => {
      refreshGuardRef.current.cancel();
      tabGuardRef.current.cancel();
    };
  }, []);

  useEffect(() => {
    if (!authenticated || mustChange) return;
    if (
      tab !== "inbounds" &&
      tab !== "users" &&
      tab !== "outbounds" &&
      tab !== "proxy-groups" &&
      tab !== "rules"
    ) {
      return;
    }

    let cancelled = false;
    let inFlight = false;

    const pull = async () => {
      if (cancelled || inFlight) return;
      if (document.visibilityState !== "visible") return;
      inFlight = true;
      const { seq, signal } = tabGuardRef.current.begin();
      try {
        if (tab === "inbounds") {
          const list = await api.listInbounds(signal);
          if (!cancelled && tabGuardRef.current.isCurrent(seq, signal)) setInbounds(list);
        } else if (tab === "users") {
          const list = await api.listUsers(signal);
          if (!cancelled && tabGuardRef.current.isCurrent(seq, signal)) setUsers(list);
        } else if (tab === "outbounds") {
          const list = await api.listOutbounds(signal);
          if (!cancelled && tabGuardRef.current.isCurrent(seq, signal)) setOutbounds(list);
        } else if (tab === "proxy-groups") {
          const [pgs, obs] = await Promise.all([api.listProxyGroups(signal), api.listOutbounds(signal)]);
          if (!cancelled && tabGuardRef.current.isCurrent(seq, signal)) {
            setProxyGroups(pgs);
            setOutbounds(obs);
          }
        } else if (tab === "rules") {
          const [rs, obs, pgs] = await Promise.all([
            api.getRules(signal),
            api.listOutbounds(signal),
            api.listProxyGroups(signal),
          ]);
          if (!cancelled && tabGuardRef.current.isCurrent(seq, signal)) {
            setRuleSet(rs);
            setOutbounds(obs);
            setProxyGroups(pgs);
          }
        }
      } catch {
      } finally {
        inFlight = false;
      }
    };

    void pull();
    const shouldPoll = tab === "inbounds" || tab === "users";
    const timer = shouldPoll
      ? window.setInterval(() => {
          void pull();
        }, 5000)
      : undefined;
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void pull();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      cancelled = true;
      tabGuardRef.current.cancel();
      if (timer !== undefined) window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [authenticated, mustChange, tab]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr("");
    setLoginBusy(true);
    try {
      const sess = await api.login(loginPassword);
      if (sess.must_change_password) {
        setCurPassword(loginPassword);
      } else {
        setCurPassword("");
      }
      setLoginPassword("");
      setAuthenticated(true);
      setMustChange(sess.must_change_password);
    } catch (err) {
      setLoginErr(err instanceof ApiError ? err.message : t("auth.signInFailed"));
    } finally {
      setLoginBusy(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent, fromModal = false) => {
    e.preventDefault();
    setPwErr("");
    if (newPassword !== confirmPassword) {
      setPwErr(t("auth.passwordMismatch"));
      return;
    }
    setPwBusy(true);
    try {
      await api.changePassword(curPassword, newPassword);
      setMustChange(false);
      setCurPassword("");
      setNewPassword("");
      setConfirmPassword("");
      if (fromModal) {
        setShowChangePwModal(false);
      }
      showToast(t("settings.passwordUpdated"));
    } catch (err) {
      setPwErr(err instanceof ApiError ? err.message : t("app.updatePasswordErr"));
    } finally {
      setPwBusy(false);
    }
  };

  const handleLogout = async () => {
    refreshGuardRef.current.cancel();
    tabGuardRef.current.cancel();
    await api.logout().catch(() => {});
    setAuthenticated(false);
    setMustChange(false);
    setCurPassword("");
    setNewPassword("");
    setConfirmPassword("");
    setStatus(null);
    setInbounds([]);
    setOutbounds([]);
    setProxyGroups([]);
    setRuleSet({ rules: [], match_outbound: "DIRECT" });
    setUsers([]);
  };

  const handleRetryApply = async () => {
    setSysErr("");
    try {
      await api.apply();
      await refreshData();
      showToast(t("settings.configApplied"));
    } catch (e) {
      const msg = e instanceof ApiError ? e.message : t("app.applyFailed");
      if (tab === "settings") {
        setSysErr(msg);
      } else {
        setGlobalErr(msg);
      }
    }
  };

  const handleRestartKernel = async () => {
    setSysErr("");
    setRestartBusy(true);
    try {
      const next = await api.restart();
      setStatus(next);
      await refreshData();
      showToast(t("settings.restartOk"));
    } catch (e) {
      const msg = e instanceof ApiError ? e.message : t("settings.restartErr");
      setSysErr(msg);
      showToast(msg);
    } finally {
      setRestartBusy(false);
    }
  };

  const handleDetectIP = async () => {
    setSysErr("");
    setDetectBusy(true);
    try {
      const res = await api.detectIP();
      setDetectedIPs(res);
    } catch (err) {
      setSysErr(err instanceof ApiError ? err.message : t("app.detectIpsErr"));
    } finally {
      setDetectBusy(false);
    }
  };

  const isPublicHostDirty =
    publicHostInput.trim() !== (status?.public_host ?? "").trim() ||
    publicHostIPv6Input.trim() !== (status?.public_host_ipv6 ?? "").trim();

  const handleSavePublicHost = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isPublicHostDirty) return;
    setSysErr("");
    setHostBusy(true);
    try {
      await api.setSettings({
        public_host: publicHostInput.trim(),
        public_host_ipv6: publicHostIPv6Input.trim(),
      });
      await refreshData();
      showToast(t("settings.publicHostSaved"));
    } catch (err) {
      setSysErr(err instanceof ApiError ? err.message : t("app.saveSettingsErr"));
    } finally {
      setHostBusy(false);
    }
  };

  if (!authChecked) {
    return (
      <div className="center-page">
        <div className="center-shell">
          <div className="tray">
            <div className="tray-body pad muted text-sm">{t("app.loading")}</div>
          </div>
        </div>
      </div>
    );
  }

  if (!authenticated) {
    return (
      <div className="center-page">
        <div className="center-shell">
          <div className="login-brand-hero">
            <BrandMark size={104} />
            <span className="login-brand-title">m-ui</span>
          </div>
          <div className="tray">
            <div className="tray-head">
              <span className="login-card-title">{t("auth.signIn")}</span>
              <LangSwitch compact />
            </div>
            <form className="tray-body pad stack" onSubmit={handleLogin} aria-busy={loginBusy}>
              {loginErr && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">{loginErr}</span>
                </div>
              )}
              <div className="field">
                <label htmlFor="login-password">{t("auth.adminPassword")}</label>
                <input
                  id="login-password"
                  type="password"
                  required
                  autoFocus
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary is-block" disabled={loginBusy}>
                {loginBusy ? t("auth.signingIn") : t("auth.signIn")}
              </button>
            </form>
          </div>
        </div>
      </div>
    );
  }

  if (mustChange) {
    return (
      <div className="center-page">
        <div className="center-shell">
          <div className="tray">
            <div className="tray-head">
              <span className="brand-mark">
                <BrandMark size={20} />
                m-ui
              </span>
              <div className="row" style={{ gap: 6 }}>
                <LangSwitch compact />
                <span className="badge badge-warn">{t("auth.actionRequired")}</span>
              </div>
            </div>
            <form className="tray-body pad stack" onSubmit={(e) => handlePasswordChange(e, false)} aria-busy={pwBusy}>
              <div className="banner banner-info">
                <span className="banner-text">{t("auth.changeInitialHint")}</span>
              </div>
              {pwErr && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">{pwErr}</span>
                </div>
              )}
              <PasswordField
                id="force-cur"
                label={t("auth.currentPassword")}
                autoComplete="current-password"
                required
                value={curPassword}
                onChange={setCurPassword}
              />
              <PasswordField
                id="force-new"
                label={t("auth.newPasswordHint")}
                autoComplete="new-password"
                required
                minLength={8}
                value={newPassword}
                onChange={setNewPassword}
              />
              <PasswordField
                id="force-confirm"
                label={t("auth.confirmPassword")}
                autoComplete="new-password"
                required
                minLength={8}
                invalid={pwErr === t("auth.passwordMismatch")}
                value={confirmPassword}
                onChange={setConfirmPassword}
              />
              <button type="submit" className="btn btn-primary is-block" disabled={pwBusy}>
                {pwBusy ? t("auth.updating") : t("auth.updatePassword")}
              </button>
              <button type="button" className="btn btn-secondary" onClick={handleLogout}>
                {t("shell.signOut")}
              </button>
            </form>
          </div>
        </div>
      </div>
    );
  }

  const coreState = status?.apply?.last_error
    ? { label: t("shell.error"), cls: "is-err" }
    : status?.mihomo_running
      ? { label: t("shell.running"), cls: "is-ok" }
      : { label: t("shell.stopped"), cls: "is-warn" };

  return (
    <div className="shell">
      {drawerOpen && <div className="sidebar-scrim" onClick={() => setDrawerOpen(false)} />}

      <aside className={`sidebar ${drawerOpen ? "is-open" : ""}`} aria-label={t("nav.primary")}>
        <div className="sidebar-brand">
          <span className="brand-mark sidebar-brand-mark">
            <BrandMark size={40} />
            m-ui
          </span>
        </div>

        <nav className="nav-group" aria-label={t("nav.dashboard")}>
          <button
            type="button"
            className={`nav-item ${tab === "overview" ? "is-active" : ""}`}
            onClick={() => {
              setTab("overview");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <OverviewIcon />
              {t("nav.overview")}
            </span>
            {status && !status.mihomo_running && (
              <span className="nav-alert-dot" role="img" aria-label={t("shell.kernel", { state: coreState.label })} title={t("shell.kernel", { state: coreState.label })} />
            )}
          </button>
        </nav>

        <nav className="nav-group" aria-label={t("nav.access")}>
          <div className="nav-label">{t("nav.access")}</div>
          <button
            type="button"
            className={`nav-item ${tab === "inbounds" ? "is-active" : ""}`}
            onClick={() => {
              setTab("inbounds");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <InboundsIcon />
              {t("nav.inbounds")}
            </span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === "users" ? "is-active" : ""}`}
            onClick={() => {
              setTab("users");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <UsersIcon />
              {t("nav.users")}
            </span>
          </button>
        </nav>

        <nav className="nav-group" aria-label={t("nav.routing")}>
          <div className="nav-label">{t("nav.routing")}</div>
          <button
            type="button"
            className={`nav-item ${tab === "outbounds" ? "is-active" : ""}`}
            onClick={() => {
              setTab("outbounds");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <OutboundsIcon />
              {t("nav.outbounds")}
            </span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === "proxy-groups" ? "is-active" : ""}`}
            onClick={() => {
              setTab("proxy-groups");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <ProxyGroupsIcon />
              {t("nav.proxyGroups")}
            </span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === "rules" ? "is-active" : ""}`}
            onClick={() => {
              setTab("rules");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <RulesIcon />
              {t("nav.rules")}
            </span>
          </button>
        </nav>

        <nav className="nav-group" aria-label={t("nav.system")}>
          <div className="nav-label">{t("nav.system")}</div>
          <button
            type="button"
            className={`nav-item ${tab === "config" ? "is-active" : ""}`}
            onClick={() => {
              setTab("config");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <ConfigIcon />
              {t("nav.config")}
            </span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === "logs" ? "is-active" : ""}`}
            onClick={() => {
              setTab("logs");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <LogsIcon />
              {t("nav.logs")}
            </span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === "certificates" ? "is-active" : ""}`}
            onClick={() => {
              setTab("certificates");
              setCertCreateSignal(0);
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <CertificatesIcon />
              {t("nav.certificates")}
            </span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === "settings" ? "is-active" : ""}`}
            onClick={() => {
              setTab("settings");
              setCertCreateSignal(0);
              setSysErr("");
              setDrawerOpen(false);
            }}
          >
            <span className="nav-item-label">
              <SettingsIcon />
              {t("nav.settings")}
            </span>
          </button>
        </nav>

      </aside>

      <div className="main-area">
        <header className="mobile-topbar">
          <button
            type="button"
            className="mobile-menu-btn"
            aria-label={t("nav.openMenu")}
            onClick={() => setDrawerOpen(true)}
          >
            <MenuIcon />
          </button>
          <span className="brand-mark mobile-brand">
            <BrandMark size={30} />
            m-ui
          </span>
        </header>

        <main className="main-content">
          <div
            className={`page-head${tab === "config" || tab === "settings" || tab === "logs" ? " is-stacked" : ""}`}
          >
            <h1 className="page-title">
              {tab === "overview"
                ? t("nav.overview")
                : tab === "inbounds"
                  ? t("nav.inbounds")
                  : tab === "users"
                    ? t("nav.users")
                    : tab === "outbounds"
                      ? t("nav.outbounds")
                      : tab === "proxy-groups"
                        ? t("nav.proxyGroups")
                        : tab === "rules"
                          ? t("nav.rules")
                          : tab === "certificates"
                            ? t("nav.certificates")
                            : tab === "config"
                              ? t("nav.config")
                              : tab === "logs"
                                ? t("nav.logs")
                                : t("nav.settings")}
            </h1>
            {tab === "overview" && (
              <div className="page-head-slot" ref={setOverviewHeaderNode} />
            )}
            {tab === "rules" && (
              <div className="page-head-slot" ref={setRulesHeaderNode} />
            )}
            {tab === "logs" && (
              <div className="page-head-slot" ref={setLogsHeaderNode} />
            )}
            {tab === "config" && (
              <div className="page-head-slot" ref={setConfigHeaderNode} />
            )}
            {tab === "settings" && (
              <div className="page-head-actions cols-2">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => {
                    setCurPassword("");
                    setNewPassword("");
                    setConfirmPassword("");
                    setPwErr("");
                    setShowChangePwModal(true);
                  }}
                >
                  {t("settings.changePassword")}
                </button>
                <button type="button" className="btn btn-secondary" onClick={handleLogout}>
                  {t("shell.signOut")}
                </button>
              </div>
            )}
            {tab === "outbounds" && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setEditingOutbound(null);
                  setOutboundDrawerOpen(true);
                }}
              >
                {t("outbounds.new")}
              </button>
            )}
            {tab === "proxy-groups" && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setEditingGroup(null);
                  setGroupDrawerOpen(true);
                }}
              >
                {t("groups.new")}
              </button>
            )}
            {tab === "certificates" && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setCertCreateSignal((n) => n + 1)}
              >
                {t("certs.new")}
              </button>
            )}
            {tab === "inbounds" && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setEditingInbound(null);
                  setInboundDrawerOpen(true);
                }}
              >
                {t("overview.newInbound")}
              </button>
            )}
            {tab === "users" && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={openCreateUserModal}
              >
                {t("overview.newUser")}
              </button>
            )}
          </div>

          {(globalErr || status?.apply?.last_error) && tab !== "settings" && (
            <div className="banner banner-danger" role="alert">
              <span className="banner-text">{globalErr || status?.apply?.last_error}</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={handleRetryApply}>
                {t("config.reloadConfig")}
              </button>
            </div>
          )}

          {tab === "overview" && (
            <OverviewView
              headerActionsContainer={overviewHeaderNode}
              outbounds={outbounds}
              proxyGroups={proxyGroups}
              onNavigate={(t) => {
                setTab(t);
                setCertCreateSignal(0);
                setDrawerOpen(false);
              }}
              onRestart={handleRestartKernel}
              restartBusy={restartBusy}
            />
          )}

          <ChunkErrorBoundary resetKey={tab}>
          <Suspense fallback={null}>
          {tab === "inbounds" && (
            <InboundsView
              inbounds={inbounds}
              onCreate={() => {
                setEditingInbound(null);
                setInboundDrawerOpen(true);
              }}
              onEdit={(inb) => {
                setEditingInbound(inb);
                setInboundDrawerOpen(true);
              }}
              onRefresh={refreshData}
              onToast={showToast}
              onError={setGlobalErr}
            />
          )}

          {tab === "users" && (
            <>
              {inbounds.length === 0 ? (
                <div className="empty-shell">
                  <div className="tray">
                    <div className="tray-body pad stack">
                      <strong>{t("app.createInboundFirst")}</strong>
                      <p className="text-sm muted" style={{ margin: 0 }}>
                        {t("app.createInboundFirstDesc")}
                      </p>
                      <button
                        type="button"
                        className="btn btn-primary is-block"
                        onClick={() => {
                          setTab("inbounds");
                          setEditingInbound(null);
                          setInboundDrawerOpen(true);
                        }}
                      >
                        {t("overview.newInbound")}
                      </button>
                    </div>
                  </div>
                </div>
              ) : users.length === 0 ? (
                <div className="empty-shell">
                  <div className="tray">
                    <div className="tray-body pad stack">
                      <ol className="steps-list">
                        <li className="step-item is-done">
                          <span className="step-num">1</span>
                          <span>{t("app.inboundCreated")}</span>
                        </li>
                        <li className="step-item is-current">
                          <span className="step-num">2</span>
                          <span>{t("inbounds.step2")}</span>
                        </li>
                        <li className="step-item">
                          <span className="step-num">3</span>
                          <span>{t("inbounds.step3")}</span>
                        </li>
                      </ol>
                      <button
                        type="button"
                        className="btn btn-primary is-block"
                        onClick={openCreateUserModal}
                      >
                        {t("overview.newUser")}
                      </button>
                    </div>
                  </div>
                </div>
              ) : (
                <UsersView
                  users={users}
                  inbounds={inbounds}
                  publicHost={status?.public_host ?? ""}
                  publicHostIPv6={status?.public_host_ipv6 ?? ""}
                  onOpenSettings={() => {
                    setTab("settings");
                    setSysErr("");
                  }}
                  onRefresh={refreshData}
                  onToast={showToast}
                  onError={setGlobalErr}
                />
              )}
            </>
          )}

          {tab === "outbounds" && (
            <OutboundsView
              outbounds={outbounds}
              outboundSchema={outboundSchema}
              onEdit={(ob) => {
                setEditingOutbound(ob);
                setOutboundDrawerOpen(true);
              }}
              onRefresh={refreshData}
              onToast={showToast}
              onError={setGlobalErr}
            />
          )}

          {tab === "proxy-groups" && (
            <ProxyGroupsView
              groups={proxyGroups}
              outbounds={outbounds}
              onCreate={() => {
                setEditingGroup(null);
                setGroupDrawerOpen(true);
              }}
              onEdit={(g) => {
                setEditingGroup(g);
                setGroupDrawerOpen(true);
              }}
              onRefresh={refreshData}
              onToast={showToast}
              onError={setGlobalErr}
            />
          )}

          {tab === "rules" && (
            <RulesView
              headerActionsContainer={rulesHeaderNode}
              ruleSet={ruleSet}
              outbounds={outbounds}
              proxyGroups={proxyGroups}
              inbounds={inbounds}
              users={users}
              onRefresh={refreshData}
              onToast={showToast}
              onError={setGlobalErr}
            />
          )}

          {tab === "certificates" && (
            <CertificatesView
              certs={certs}
              publicHost={status?.public_host}
              openCreateSignal={certCreateSignal}
              onRefresh={refreshData}
              onToast={showToast}
              onError={setGlobalErr}
            />
          )}

          {tab === "config" && (
            <ConfigView
              headerActionsContainer={configHeaderNode}
              onRefresh={refreshData}
              onToast={showToast}
            />
          )}

          {tab === "logs" && (
            <LogsView headerActionsContainer={logsHeaderNode} onToast={showToast} />
          )}

          {tab === "settings" && (
            <div className="stack">
              {(sysErr || status?.apply?.last_error) && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">{sysErr || status?.apply?.last_error}</span>
                  <button type="button" className="btn btn-secondary btn-xs" onClick={handleRetryApply}>
                    {t("config.reloadConfig")}
                  </button>
                </div>
              )}

              <div className="settings-grid grid-equal">
              <div className="tray">
                <div className="tray-head">{t("settings.general")}</div>
                <div className="tray-body">
                  <dl className="kv-list">
                    <div className="kv-row">
                      <dt>
                        <label htmlFor="settings-language">{t("settings.language")}</label>
                      </dt>
                      <dd style={{ minWidth: 160 }}>
                        <LangSwitch id="settings-language" />
                      </dd>
                    </div>
                    <div className="kv-row">
                      <dt>
                        <label htmlFor="settings-theme">{t("settings.theme")}</label>
                      </dt>
                      <dd style={{ minWidth: 160 }}>
                        <select
                          id="settings-theme"
                          aria-label={t("settings.theme")}
                          value={theme}
                          onChange={(e) => setTheme(e.target.value as ThemePreference)}
                        >
                          <option value="system">{t("settings.themeSystem")}</option>
                          <option value="light">{t("settings.themeLight")}</option>
                          <option value="dark">{t("settings.themeDark")}</option>
                        </select>
                      </dd>
                    </div>
                  </dl>
                </div>
              </div>

              <div className="tray">
                <div className="tray-head">
                  <span>{t("settings.publicHost")}</span>
                  <button
                    type="submit"
                    form="settings-public-host-form"
                    className="btn btn-secondary btn-xs"
                    disabled={hostBusy || !isPublicHostDirty}
                  >
                    {hostBusy ? t("settings.savingHost") : t("settings.savePublicHost")}
                  </button>
                </div>
                <form id="settings-public-host-form" className="tray-body pad stack" onSubmit={handleSavePublicHost} aria-busy={hostBusy}>
                  <div className="field">
                    <label htmlFor="settings-public-host">{t("settings.publicDomainOrIp")}</label>
                    <div className="input-with-btn">
                      <input
                        id="settings-public-host"
                        type="text"
                        placeholder="vps.example.com"
                        value={publicHostInput}
                        onChange={(e) => setPublicHostInput(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={detectBusy}
                        onClick={handleDetectIP}
                      >
                        {detectBusy ? t("settings.detecting") : t("settings.detect")}
                      </button>
                    </div>
                    {detectedIPs && detectedIPs.ipv4.length > 0 && (
                      <div className="row" style={{ marginTop: 4 }}>
                        {detectedIPs.ipv4.map((ip) => (
                          <button
                            key={ip}
                            type="button"
                            className="btn btn-secondary btn-xs mono"
                            onClick={() => setPublicHostInput(ip)}
                          >
                            IPv4: {ip}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="field">
                    <label htmlFor="settings-public-host-ipv6">{t("settings.publicHostIpv6")}</label>
                    <input
                      id="settings-public-host-ipv6"
                      type="text"
                      className="mono"
                      placeholder="2001:db8::10"
                      value={publicHostIPv6Input}
                      onChange={(e) => setPublicHostIPv6Input(e.target.value)}
                    />
                    {detectedIPs && detectedIPs.ipv6.length > 0 && (
                      <div className="row" style={{ marginTop: 4 }}>
                        {detectedIPs.ipv6.map((ip) => (
                          <button
                            key={ip}
                            type="button"
                            className="btn btn-secondary btn-xs mono"
                            onClick={() => setPublicHostIPv6Input(ip)}
                          >
                            IPv6: {ip}
                          </button>
                        ))}
                      </div>
                    )}
                    <span className="field-hint">{t("settings.publicHostIpv6Hint")}</span>
                  </div>
                  {detectedIPs && detectedIPs.ipv4.length === 0 && detectedIPs.ipv6.length === 0 && (
                    <span className="field-hint">
                      {t("settings.noPublicIp")}
                    </span>
                  )}
                </form>
                <div className="tray-foot">
                  <span>{t("settings.publicHostHint")}</span>
                </div>
              </div>

              <McpTray onToast={showToast} />

              <UpdatesTray
                onToast={showToast}
                onReport={(r) => setMuiVersion(r.mui?.current || "")}
                initialMuiVersion={status?.mui_version}
                initialMihomoVersion={status?.mihomo_version}
              />
              <BackupsTray onToast={showToast} />
              <AboutTray version={muiVersion || status?.mui_version} />
              </div>

            </div>
          )}
          </Suspense>
          </ChunkErrorBoundary>
        </main>
      </div>

      <ChunkErrorBoundary resetKey={`${inboundDrawerOpen}-${outboundDrawerOpen}-${groupDrawerOpen}`}>
      <Suspense fallback={null}>
      {inboundDrawerOpen && (
        <InboundDrawer
          inbound={editingInbound}
          existingInbounds={inbounds}
          protocolMetas={protocolMetas}
          certs={certs}
          publicHost={status?.public_host}
          defaultListen={status?.default_listen}
          detectedIPs={detectedIPs}
          onCertsChanged={async () => {
            const cs = await api.listCerts();
            setCerts(cs);
          }}
          onManageCerts={() => {
            setInboundDrawerOpen(false);
            setEditingInbound(null);
            setCertCreateSignal(0);
            setTab("certificates");
          }}
          onSaved={async (msg) => {
            setInboundDrawerOpen(false);
            setEditingInbound(null);
            await refreshData();
            showToast(msg);
          }}
          onClose={() => {
            setInboundDrawerOpen(false);
            setEditingInbound(null);
          }}
        />
      )}

      {outboundDrawerOpen && (
        <OutboundDrawer
          outbound={editingOutbound}
          existingOutbounds={outbounds}
          outboundSchema={outboundSchema}
          onSchemaLoaded={setOutboundSchema}
          onSaved={async (msg) => {
            setOutboundDrawerOpen(false);
            setEditingOutbound(null);
            await refreshData();
            showToast(msg);
          }}
          onClose={() => {
            setOutboundDrawerOpen(false);
            setEditingOutbound(null);
          }}
        />
      )}

      {groupDrawerOpen && (
        <ProxyGroupDrawer
          group={editingGroup}
          outbounds={outbounds}
          groups={proxyGroups}
          onSaved={async (msg) => {
            setGroupDrawerOpen(false);
            setEditingGroup(null);
            await refreshData();
            showToast(msg);
          }}
          onClose={() => {
            setGroupDrawerOpen(false);
            setEditingGroup(null);
          }}
        />
      )}
      </Suspense>
      </ChunkErrorBoundary>

      {showCreateUser && (
        <div
          className="backdrop is-center"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-user-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) closeCreateUserModal();
          }}
        >
          <form
            className="tray modal-tray"
            style={{ maxWidth: 420 }}
            aria-busy={createUserBusy}
            onSubmit={async (e) => {
              e.preventDefault();
              setCreateUserErr("");
              setCreateUserBusy(true);
              try {
                await api.createUser(newUserName.trim(), newUserNote.trim(), true, {
                  quota_bytes: gbInputToBytes(newUserQuotaGB),
                  expires_at: dateInputToUnix(newUserExpires),
                });
                setNewUserName("");
                setNewUserNote("");
                closeCreateUserModal();
                await refreshData();
                showToast(t("app.userCreated"));
              } catch (err) {
                setCreateUserErr(err instanceof ApiError ? err.message : t("app.createUserErr"));
              } finally {
                setCreateUserBusy(false);
              }
            }}
          >
            <div className="tray-head">
              <span id="create-user-title">{t("overview.newUser")}</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={closeCreateUserModal}>
                {t("common.close")}
              </button>
            </div>
            <div className="tray-body pad stack">
              {createUserErr && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">{createUserErr}</span>
                </div>
              )}
              <div className="field">
                <label htmlFor="create-username">{t("app.username")}</label>
                <input
                  id="create-username"
                  type="text"
                  required
                  autoFocus
                  onFocus={(e) => e.target.select()}
                  value={newUserName}
                  onChange={(e) => setNewUserName(e.target.value)}
                  placeholder={nextSequentialName("user", users.map((u) => u.username))}
                />
              </div>
              <div className="field">
                <label htmlFor="create-note">{t("app.note")}</label>
                <input
                  id="create-note"
                  type="text"
                  value={newUserNote}
                  onChange={(e) => setNewUserNote(e.target.value)}
                  placeholder={t("app.optional")}
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="create-quota">{t("app.trafficQuotaGb")}</label>
                  <input
                    id="create-quota"
                    type="number"
                    min="0"
                    step="any"
                    value={newUserQuotaGB}
                    onChange={(e) => setNewUserQuotaGB(e.target.value)}
                    placeholder={t("users.unlimited")}
                  />
                </div>
                <div className="field">
                  <label htmlFor="create-expires">{t("users.expirationDate")}</label>
                  <input
                    id="create-expires"
                    type="date"
                    value={newUserExpires}
                    onChange={(e) => setNewUserExpires(e.target.value)}
                  />
                  <span className="field-hint">{t("users.leaveEmptyNever")}</span>
                </div>
              </div>
              <button type="submit" className="btn btn-primary is-block" disabled={createUserBusy}>
                {createUserBusy ? t("users.creating") : t("users.createUser")}
              </button>
            </div>
          </form>
        </div>
      )}

      {showChangePwModal && (
        <div
          className="backdrop is-center"
          role="dialog"
          aria-modal="true"
          aria-labelledby="pw-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              closeChangePwModal();
            }
          }}
        >
          <form className="tray modal-tray" onSubmit={(e) => handlePasswordChange(e, true)} aria-busy={pwBusy}>
            <div className="tray-head">
              <span id="pw-modal-title">{t("settings.changePassword")}</span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={closeChangePwModal}
              >
                {t("common.close")}
              </button>
            </div>
            <div className="tray-body pad stack">
              {pwErr && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">{pwErr}</span>
                </div>
              )}
              <PasswordField
                id="mod-cur-pw"
                label={t("auth.currentPassword")}
                autoComplete="current-password"
                required
                value={curPassword}
                onChange={setCurPassword}
              />
              <PasswordField
                id="mod-new-pw"
                label={t("settings.newPassword")}
                autoComplete="new-password"
                required
                minLength={8}
                value={newPassword}
                onChange={setNewPassword}
              />
              <PasswordField
                id="mod-confirm-pw"
                label={t("auth.confirmPassword")}
                autoComplete="new-password"
                required
                minLength={8}
                invalid={pwErr === t("auth.passwordMismatch")}
                value={confirmPassword}
                onChange={setConfirmPassword}
              />
              <button type="submit" className="btn btn-primary is-block" disabled={pwBusy}>
                {pwBusy ? t("auth.updating") : t("auth.updatePassword")}
              </button>
            </div>
          </form>
        </div>
      )}

      <div className={`toast ${toast ? "is-visible" : ""}`} role="status" aria-live="polite">
        {toast}
      </div>
    </div>
  );
}
