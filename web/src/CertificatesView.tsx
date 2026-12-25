import { useEffect, useRef, useState } from "react";
import { api, ApiError, Certificate } from "./api";
import { useI18n } from "./i18n";
import UsagePopover, { formatUsageCount } from "./UsagePopover";
import SelfSignedCertFields, {
  isIPLiteralHost,
  SELF_SIGNED_DEFAULT_DAYS,
  validateSelfSignedInputs,
} from "./SelfSignedCertFields";
import { nextSequentialName } from "./naming";

interface CertificatesViewProps {
  certs: Certificate[];
  publicHost?: string;
  openCreateSignal: number;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export function certExpiryState(expiresAt: number): { label: string; cls: string; textCls: string } {
  const diffDays = (expiresAt * 1000 - Date.now()) / (1000 * 60 * 60 * 24);
  if (diffDays <= 0) return { label: "Expired", cls: "badge-danger", textCls: "is-danger" };
  if (diffDays <= 30) return { label: "Expiring soon", cls: "badge-warn", textCls: "is-warn" };
  return { label: "Valid", cls: "badge-ok", textCls: "is-valid" };
}

function shortFP(fp: string): string {
  return fp.length > 23 ? `${fp.slice(0, 14)}…${fp.slice(-8)}` : fp;
}

export default function CertificatesView({
  certs,
  publicHost,
  openCreateSignal,
  onRefresh,
  onToast,
  onError,
}: CertificatesViewProps) {
  const { t } = useI18n();
  const [showCreate, setShowCreate] = useState(false);
  const [createMode, setCreateMode] = useState<"self_signed" | "import">("self_signed");
  const [name, setName] = useState("");
  const [cn, setCN] = useState("");
  const [validDays, setValidDays] = useState(SELF_SIGNED_DEFAULT_DAYS);
  const [certPEM, setCertPEM] = useState("");
  const [keyPEM, setKeyPEM] = useState("");
  const [createErr, setCreateErr] = useState("");
  const [createBusy, setCreateBusy] = useState(false);
  const createAlertRef = useRef<HTMLDivElement>(null);

  const [rotating, setRotating] = useState<Certificate | null>(null);
  const [rotateMode, setRotateMode] = useState<"self_signed" | "import">("self_signed");
  const [rotCN, setRotCN] = useState("");
  const [rotDays, setRotDays] = useState(SELF_SIGNED_DEFAULT_DAYS);
  const [rotCertPEM, setRotCertPEM] = useState("");
  const [rotKeyPEM, setRotKeyPEM] = useState("");
  const [rotErr, setRotErr] = useState("");
  const [rotBusy, setRotBusy] = useState(false);
  const rotAlertRef = useRef<HTMLDivElement>(null);

  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [showBulkRotate, setShowBulkRotate] = useState(false);
  const [bulkRotateBusy, setBulkRotateBusy] = useState(false);
  const [bulkRotateErr, setBulkRotateErr] = useState("");

  const ipSelfSignedCerts = certs.filter(
    (c) => c.source === "self_signed" && isIPLiteralHost(c.common_name)
  );
  const bulkAffectedNames = Array.from(
    new Set(ipSelfSignedCerts.flatMap((c) => (c.used_by ?? []).map((u) => u.name)))
  );

  useEffect(() => {
    if (openCreateSignal > 0) {
      setCreateErr("");
      setName(nextSequentialName("cert", certs.map((c) => c.name)));
      setCN((publicHost ?? "").trim());
      setShowCreate(true);
    }
  }, [openCreateSignal]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (showBulkRotate && !bulkRotateBusy) {
        setShowBulkRotate(false);
        setBulkRotateErr("");
      } else if (rotating) {
        setRotating(null);
        setRotErr("");
      } else if (showCreate) {
        setShowCreate(false);
        setCreateErr("");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [rotating, showCreate, showBulkRotate, bulkRotateBusy]);

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onToast(t("certs.fpCopied"));
    } catch {
      onError(t("certs.clipboardErr"));
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateErr("");
    setCreateBusy(true);
    try {
      const finalName = name.trim() || nextSequentialName("cert", certs.map((c) => c.name));
      if (createMode === "self_signed") {
        const checked = validateSelfSignedInputs(cn, validDays, t);
        if (checked.error) {
          setCreateErr(checked.error);
          setCreateBusy(false);
          requestAnimationFrame(() => createAlertRef.current?.focus());
          return;
        }
        await api.createSelfSignedCert(finalName, checked.cn, checked.validDays);
      } else {
        await api.importCert(finalName, certPEM, keyPEM);
      }
      setName("");
      setCertPEM("");
      setKeyPEM("");
      setShowCreate(false);
      await onRefresh();
      onToast(t("certs.createdToast"));
    } catch (err) {
      setCreateErr(err instanceof ApiError ? err.message : t("certs.createErr"));
      requestAnimationFrame(() => createAlertRef.current?.focus());
    } finally {
      setCreateBusy(false);
    }
  };

  const openRotate = (c: Certificate) => {
    setRotating(c);
    setRotateMode(c.source === "imported" ? "import" : "self_signed");
    setRotCN(c.common_name);
    setRotDays(SELF_SIGNED_DEFAULT_DAYS);
    setRotCertPEM("");
    setRotKeyPEM("");
    setRotErr("");
  };

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rotating) return;
    setRotErr("");
    setRotBusy(true);
    try {
      if (rotateMode === "self_signed") {
        const checked = validateSelfSignedInputs(rotCN || rotating.common_name, rotDays, t);
        if (checked.error) {
          setRotErr(checked.error);
          setRotBusy(false);
          requestAnimationFrame(() => rotAlertRef.current?.focus());
          return;
        }
        await api.rotateCert(rotating.id, {
          mode: "self_signed",
          common_name: checked.cn,
          valid_days: checked.validDays,
        });
      } else {
        await api.rotateCert(rotating.id, {
          mode: "import",
          cert_pem: rotCertPEM,
          key_pem: rotKeyPEM,
        });
      }
      setRotating(null);
      await onRefresh();
      onToast(t("certs.rotatedToast"));
    } catch (err) {
      setRotErr(err instanceof ApiError ? err.message : t("certs.rotateErr"));
      requestAnimationFrame(() => rotAlertRef.current?.focus());
    } finally {
      setRotBusy(false);
    }
  };

  const handleBulkRotateToLocalhost = async () => {
    const targets = [...ipSelfSignedCerts];
    if (targets.length === 0 || bulkRotateBusy) return;
    setBulkRotateBusy(true);
    setBulkRotateErr("");
    let succeeded = 0;
    const failures: string[] = [];
    for (const target of targets) {
      try {
        await api.rotateCert(target.id, {
          mode: "self_signed",
          common_name: "localhost",
          valid_days: Number(SELF_SIGNED_DEFAULT_DAYS),
        });
        succeeded += 1;
      } catch (err) {
        const msg = err instanceof ApiError ? err.message : t("certs.rotateErr");
        failures.push(`${target.name}: ${msg}`);
      }
    }
    try {
      await onRefresh();
    } finally {
      setBulkRotateBusy(false);
    }
    if (failures.length === 0) {
      setShowBulkRotate(false);
      onToast(t("certs.ipCnRotateDone", { count: succeeded }));
    } else {
      const summary = t("certs.ipCnRotatePartial", {
        ok: succeeded,
        failed: failures.length,
        details: failures.join("; "),
      });
      setBulkRotateErr(summary);
      onError(summary);
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await api.deleteCert(id);
      await onRefresh();
      onToast(t("certs.deletedToast"));
    } catch (err) {
      onError(err instanceof ApiError ? err.message : t("certs.deleteErr"));
    } finally {
      setConfirmDeleteId(null);
    }
  };

  return (
    <>
      {certs.length === 0 ? (
        <div className="empty-shell">
          <div className="tray">
            <div className="tray-body pad stack">
              <div>
                <strong style={{ fontSize: 16 }}>{t("certs.emptyTitle")}</strong>
                <p className="text-sm muted" style={{ margin: "4px 0 0" }}>
                  {t("certs.emptyDesc")}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-primary is-block"
                onClick={() => {
                  setCreateErr("");
                  setName(nextSequentialName("cert", certs.map((c) => c.name)));
                  setCN((publicHost ?? "").trim());
                  setShowCreate(true);
                }}
              >
                {t("certs.new")}
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div className="stack">
          {ipSelfSignedCerts.length > 0 && (
            <div className="banner banner-warn" role="status">
              <span className="banner-text">
                {t("certs.ipCnBanner", { count: ipSelfSignedCerts.length })}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={bulkRotateBusy}
                onClick={() => {
                  setBulkRotateErr("");
                  setShowBulkRotate(true);
                }}
              >
                {t("certs.ipCnRotateBtn")}
              </button>
            </div>
          )}
          <div className="tray">
          <div className="tray-body">
            <div className="table-wrap inbound-desktop-table">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{t("common.name")}</th>
                    <th>{t("certs.source")}</th>
                    <th>{t("certs.commonName")}</th>
                    <th>{t("certs.expires")}</th>
                    <th>SHA-256</th>
                    <th>{t("common.usedBy")}</th>
                    <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {certs.map((c) => {
                    const exp = certExpiryState(c.expires_at);
                    const expLabel =
                      exp.label === "Expired"
                        ? t("certs.expired")
                        : exp.label === "Expiring soon"
                          ? t("certs.expiringSoon")
                          : t("certs.valid");
                    const refs = c.used_by ?? [];
                    const usedNames = refs.map((u) => u.name).join(", ");
                    const inUse = refs.length > 0;
                    const usageItems = refs.map((u) => ({
                      key: String(u.id),
                      label: u.name,
                      kind: "inbound",
                    }));
                    return (
                      <tr key={c.id}>
                        <td className="cert-nowrap" style={{ fontWeight: 550 }}>{c.name}</td>
                        <td className="cert-nowrap text-xs muted">
                          {c.source === "self_signed" ? t("certs.selfSigned") : t("certs.imported")}
                        </td>
                        <td className="mono cert-nowrap">{c.common_name}</td>
                        <td className="cert-nowrap">
                          <div className="row-nowrap" style={{ gap: 8 }}>
                            <span className="mono tabular text-xs">{new Date(c.expires_at * 1000).toISOString().slice(0, 10)}</span>
                            <span className={`cert-status-text ${exp.textCls}`}>{expLabel}</span>
                          </div>
                        </td>
                        <td className="cert-nowrap">
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            title={c.fingerprint_sha256}
                            onClick={() => handleCopy(c.fingerprint_sha256)}
                          >
                            {t("common.copy")}
                          </button>
                        </td>
                        <td>
                          <UsagePopover
                            items={usageItems}
                            title={t("certs.usedByTitle")}
                            countLabel={formatUsageCount(usageItems, t("certs.refSingular"), t("certs.refPlural"), t)}
                          />
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <div className="cert-actions-cell">
                            <button type="button" className="btn btn-secondary btn-xs" onClick={() => openRotate(c)}>
                              {t("certs.rotate")}
                            </button>
                            {confirmDeleteId === c.id ? (
                              <>
                                <button type="button" className="btn btn-danger btn-xs" onClick={() => handleDelete(c.id)}>
                                  {t("common.confirm")}
                                </button>
                                <button type="button" className="btn btn-secondary btn-xs" onClick={() => setConfirmDeleteId(null)}>
                                  {t("common.cancel")}
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                disabled={inUse}
                                title={inUse ? t("certs.inUseBy", { names: usedNames }) : t("certs.deleteTitle")}
                                onClick={() => setConfirmDeleteId(c.id)}
                              >
                                {t("common.delete")}
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="inbound-mobile-list">
              {certs.map((c) => {
                const exp = certExpiryState(c.expires_at);
                const expLabel =
                  exp.label === "Expired"
                    ? t("certs.expired")
                    : exp.label === "Expiring soon"
                      ? t("certs.expiringSoon")
                      : t("certs.valid");
                const refs = c.used_by ?? [];
                const usedNames = refs.map((u) => u.name).join(", ");
                const inUse = refs.length > 0;
                const usageItems = refs.map((u) => ({
                  key: String(u.id),
                  label: u.name,
                  kind: "inbound",
                }));
                return (
                  <div key={c.id} className="inbound-card">
                    <div className="inbound-card-row1">
                      <span className="inbound-card-name">{c.name}</span>
                      <span className={`cert-status-text ${exp.textCls}`}>{expLabel}</span>
                    </div>
                    <div className="inbound-card-row2">
                      <span className="text-xs muted">{c.source === "self_signed" ? t("certs.selfSigned") : t("certs.imported")}</span>
                      <span className="mono text-xs">{c.common_name}</span>
                      <span className="mono tabular text-xs muted">{new Date(c.expires_at * 1000).toISOString().slice(0, 10)}</span>
                    </div>
                    <div className="inbound-card-row2">
                      <span className="mono text-xs muted" title={c.fingerprint_sha256}>{shortFP(c.fingerprint_sha256)}</span>
                      <button type="button" className="btn btn-secondary btn-xs" onClick={() => handleCopy(c.fingerprint_sha256)}>
                        {t("common.copy")}
                      </button>
                      <UsagePopover
                        items={usageItems}
                        title={t("certs.usedByTitle")}
                        countLabel={formatUsageCount(usageItems, t("certs.refSingular"), t("certs.refPlural"), t)}
                      />
                    </div>
                    <div className="inbound-card-actions">
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => openRotate(c)}>
                        {t("certs.rotate")}
                      </button>
                      {confirmDeleteId === c.id ? (
                        <>
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => handleDelete(c.id)}>
                            {t("common.confirm")}
                          </button>
                          <button type="button" className="btn btn-secondary btn-sm" onClick={() => setConfirmDeleteId(null)}>
                            {t("common.cancel")}
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={inUse}
                          title={inUse ? t("certs.inUseBy", { names: usedNames }) : t("certs.deleteTitle")}
                          onClick={() => setConfirmDeleteId(c.id)}
                        >
                          {t("common.delete")}
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
        </div>
      )}

      {showBulkRotate && ipSelfSignedCerts.length > 0 && (
        <div
          className="backdrop is-center"
          role="dialog"
          aria-modal="true"
          aria-labelledby="bulk-rotate-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !bulkRotateBusy) {
              setShowBulkRotate(false);
              setBulkRotateErr("");
            }
          }}
        >
          <div className="tray modal-tray" style={{ maxWidth: 460 }} aria-busy={bulkRotateBusy}>
            <div className="tray-head">
              <span id="bulk-rotate-title">{t("certs.ipCnRotateTitle")}</span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={bulkRotateBusy}
                onClick={() => {
                  setShowBulkRotate(false);
                  setBulkRotateErr("");
                }}
              >
                {t("common.close")}
              </button>
            </div>
            <div className="tray-body pad stack">
              <div className="banner banner-warn" role="alert">
                <span className="banner-text">
                  {t("certs.rotateWarn")}
                  {bulkAffectedNames.length > 0 && t("certs.rotateAffected", { names: bulkAffectedNames.join(", ") })}
                </span>
              </div>
              {bulkRotateErr && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">{bulkRotateErr}</span>
                </div>
              )}
              <dl className="kv-list">
                {ipSelfSignedCerts.map((c) => (
                  <div className="kv-row" key={c.id}>
                    <dt>{c.name}</dt>
                    <dd className="mono text-sm">{c.common_name}</dd>
                  </div>
                ))}
              </dl>
              <div className="row" style={{ justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={bulkRotateBusy}
                  onClick={() => {
                    setShowBulkRotate(false);
                    setBulkRotateErr("");
                  }}
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={bulkRotateBusy}
                  onClick={() => void handleBulkRotateToLocalhost()}
                >
                  {bulkRotateBusy ? t("certs.rotating") : t("certs.ipCnConfirmRotate")}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {showCreate && (
        <div
          className="backdrop is-center"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-cert-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setShowCreate(false);
              setCreateErr("");
            }
          }}
        >
          <form className="tray modal-tray" style={{ maxWidth: 420 }} onSubmit={handleCreate} aria-busy={createBusy}>
            <div className="tray-head">
              <span id="create-cert-title">{t("certs.new")}</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setShowCreate(false)}>
                {t("common.close")}
              </button>
            </div>
            <div className="tray-body pad stack">
              {createErr && (
                <div ref={createAlertRef} tabIndex={-1} className="banner banner-danger" role="alert">
                  <span className="banner-text">{createErr}</span>
                </div>
              )}
              <div className="seg-tabs" role="tablist" aria-label={t("certs.sourceAria")}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={createMode === "self_signed"}
                  className={`seg-tab ${createMode === "self_signed" ? "is-active" : ""}`}
                  onClick={() => setCreateMode("self_signed")}
                >
                  {t("certs.selfSigned")}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={createMode === "import"}
                  className={`seg-tab ${createMode === "import" ? "is-active" : ""}`}
                  onClick={() => setCreateMode("import")}
                >
                  {t("certs.importPem")}
                </button>
              </div>
              <div className="field">
                <label htmlFor="cert-new-name">{t("common.name")}</label>
                <input
                  id="cert-new-name"
                  type="text"
                  required
                  autoFocus
                  onFocus={(e) => e.target.select()}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={nextSequentialName("cert", certs.map((c) => c.name))}
                />
              </div>
              {createMode === "self_signed" ? (
                <SelfSignedCertFields
                  idPrefix="cert-new"
                  cn={cn}
                  validDays={validDays}
                  onCNChange={setCN}
                  onValidDaysChange={setValidDays}
                />
              ) : (
                <>
                  <div className="field">
                    <label htmlFor="cert-new-pem">{t("certs.certPem")}</label>
                    <textarea id="cert-new-pem" required value={certPEM} onChange={(e) => setCertPEM(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
                  </div>
                  <div className="field">
                    <label htmlFor="cert-new-key">{t("certs.privateKeyPem")}</label>
                    <textarea id="cert-new-key" required value={keyPEM} onChange={(e) => setKeyPEM(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" />
                  </div>
                </>
              )}
              <button type="submit" className="btn btn-primary is-block" disabled={createBusy}>
                {createBusy ? t("certs.saving") : createMode === "self_signed" ? t("certs.generateCert") : t("certs.importCert")}
              </button>
            </div>
          </form>
        </div>
      )}

      {rotating && (
        <div
          className="backdrop is-center"
          role="dialog"
          aria-modal="true"
          aria-labelledby="rotate-cert-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setRotating(null);
              setRotErr("");
            }
          }}
        >
          <form className="tray modal-tray" style={{ maxWidth: 440 }} onSubmit={handleRotate} aria-busy={rotBusy}>
            <div className="tray-head">
              <span id="rotate-cert-title">{t("certs.rotateTitle", { name: rotating.name })}</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setRotating(null)}>
                {t("common.close")}
              </button>
            </div>
            <div className="tray-body pad stack">
              <div className="banner banner-warn" role="alert">
                <span className="banner-text">
                  {t("certs.rotateWarn")}
                  {(rotating.used_by ?? []).length > 0 && t("certs.rotateAffected", { names: (rotating.used_by ?? []).map((u) => u.name).join(", ") })}
                </span>
              </div>
              {rotErr && (
                <div ref={rotAlertRef} tabIndex={-1} className="banner banner-danger" role="alert">
                  <span className="banner-text">{rotErr}</span>
                </div>
              )}
              <div className="seg-tabs" role="tablist" aria-label={t("certs.rotationModeAria")}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={rotateMode === "self_signed"}
                  className={`seg-tab ${rotateMode === "self_signed" ? "is-active" : ""}`}
                  onClick={() => setRotateMode("self_signed")}
                >
                  {t("certs.selfSigned")}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={rotateMode === "import"}
                  className={`seg-tab ${rotateMode === "import" ? "is-active" : ""}`}
                  onClick={() => setRotateMode("import")}
                >
                  {t("certs.importPem")}
                </button>
              </div>
              {rotateMode === "self_signed" ? (
                <SelfSignedCertFields
                  idPrefix="rot"
                  cn={rotCN}
                  validDays={rotDays}
                  onCNChange={setRotCN}
                  onValidDaysChange={setRotDays}
                  autoFocusCN
                  showHints={false}
                />
              ) : (
                <>
                  <div className="field">
                    <label htmlFor="rot-pem">{t("certs.certPem")}</label>
                    <textarea id="rot-pem" required autoFocus value={rotCertPEM} onChange={(e) => setRotCertPEM(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
                  </div>
                  <div className="field">
                    <label htmlFor="rot-key">{t("certs.privateKeyPem")}</label>
                    <textarea id="rot-key" required value={rotKeyPEM} onChange={(e) => setRotKeyPEM(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" />
                  </div>
                </>
              )}
              <button type="submit" className="btn btn-primary is-block" disabled={rotBusy}>
                {rotBusy ? t("certs.rotating") : t("certs.rotateCert")}
              </button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}
