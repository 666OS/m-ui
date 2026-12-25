import { useEffect, useState } from "react";
import { api, Certificate } from "./api";
import { useI18n } from "./i18n";
import { certExpiryState } from "./CertificatesView";
import SelfSignedCertFields, {
  defaultSelfSignedCN,
  SELF_SIGNED_DEFAULT_DAYS,
  validateSelfSignedInputs,
} from "./SelfSignedCertFields";
import { nextSequentialName } from "./naming";

interface CertificatePickerProps {
  certs: Certificate[];
  publicHost?: string;
  selectedCertId: string;
  autoGenerateHint?: boolean;
  onSelect: (certId: string) => void;
  onCertsChanged: () => Promise<void>;
  onManageCerts?: () => void;
  onError: (err: unknown) => void;
}

export default function CertificatePicker({
  certs,
  publicHost,
  selectedCertId,
  autoGenerateHint,
  onSelect,
  onCertsChanged,
  onManageCerts,
  onError,
}: CertificatePickerProps) {
  const { t } = useI18n();
  const existingCertNames = certs.map((c) => c.name);
  const [certMode, setCertMode] = useState<"existing" | "self" | "manual">(
    certs.length > 0 ? "existing" : "self"
  );
  const [certName, setCertName] = useState(() => nextSequentialName("cert", existingCertNames));
  const [certCN, setCertCN] = useState(() => defaultSelfSignedCN(publicHost));
  const [certDays, setCertDays] = useState(SELF_SIGNED_DEFAULT_DAYS);
  const [certPEM, setCertPEM] = useState("");
  const [keyPEM, setKeyPEM] = useState("");
  const [certBusy, setCertBusy] = useState(false);

  useEffect(() => {
    const host = defaultSelfSignedCN(publicHost);
    if (certMode === "self" && host && !certCN.trim()) {
      setCertCN(host);
    }
  }, [certMode, publicHost]);

  const selectedCert = certs.find((c) => String(c.id) === selectedCertId);
  const allCertsExpired =
    certs.length > 0 && certs.every((c) => certExpiryState(c.expires_at).label === "Expired");

  const handleCreateCert = async () => {
    setCertBusy(true);
    try {
      const label = certName.trim() || nextSequentialName("cert", existingCertNames);
      let created: Certificate;
      if (certMode === "self") {
        const checked = validateSelfSignedInputs(certCN, certDays, t);
        if (checked.error) {
          onError(new Error(checked.error));
          return;
        }
        created = await api.createSelfSignedCert(label, checked.cn, checked.validDays);
      } else {
        created = await api.importCert(label, certPEM, keyPEM);
      }
      await onCertsChanged();
      onSelect(String(created.id));
      setCertMode("existing");
      setCertName(nextSequentialName("cert", [...existingCertNames, created.name]));
      setCertPEM("");
      setKeyPEM("");
    } catch (e) {
      onError(e);
    } finally {
      setCertBusy(false);
    }
  };

  return (
    <div className="stack">
      <div className="seg-tabs" role="tablist" aria-label={t("certs.sourceAria")}>
        <button
          type="button"
          role="tab"
          aria-selected={certMode === "existing"}
          className={`seg-tab ${certMode === "existing" ? "is-active" : ""}`}
          onClick={() => setCertMode("existing")}
        >
          {t("certs.existing")}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={certMode === "self"}
          className={`seg-tab ${certMode === "self" ? "is-active" : ""}`}
          onClick={() => setCertMode("self")}
        >
          {t("certs.selfSigned")}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={certMode === "manual"}
          className={`seg-tab ${certMode === "manual" ? "is-active" : ""}`}
          onClick={() => setCertMode("manual")}
        >
          {t("certs.manualPem")}
        </button>
      </div>

      {certMode === "existing" && (
        <div className="field">
          <div className="row-between">
            <label htmlFor="cert-select">{t("certs.certificate")}</label>
            {onManageCerts && (
              <button type="button" className="btn btn-secondary btn-xs" onClick={onManageCerts}>
                {t("certs.manageCerts")}
              </button>
            )}
          </div>
          <select id="cert-select" value={selectedCertId} onChange={(e) => onSelect(e.target.value)}>
            <option value="">{t("certs.selectCert")}</option>
            {certs.map((c) => (
              <option key={c.id} value={c.id}>
                {c.common_name ? `${c.name} · ${c.common_name}` : c.name}
              </option>
            ))}
          </select>
          {!selectedCert && allCertsExpired && (
            <div className="text-xs" style={{ color: "var(--warn-text)", marginTop: 4 }}>
              {t("certs.allExpiredHint")}
            </div>
          )}
          {selectedCert && (
            <div className="stack-sm" style={{ marginTop: 4 }}>
              <div className="text-xs muted mono" style={{ overflowWrap: "anywhere" }}>
                SHA-256: {selectedCert.fingerprint_sha256}
              </div>
              <div className="row-nowrap text-xs muted">
                <span>{t("certs.expires")}: {new Date(selectedCert.expires_at * 1000).toISOString().slice(0, 10)}</span>
                {certExpiryState(selectedCert.expires_at).label !== "Valid" && (
                  <span className={`badge ${certExpiryState(selectedCert.expires_at).cls}`}>
                    {certExpiryState(selectedCert.expires_at).label === "Expired" ? t("certs.expired") : t("certs.expiringSoon")}
                  </span>
                )}
              </div>
              <div className="text-xs muted">{t("certs.fpAutoHint")}</div>
            </div>
          )}
        </div>
      )}

      {certMode === "self" && (
        <div className="stack-sm">
          {autoGenerateHint && certs.length === 0 && (
            <p className="field-hint">{t("certs.autoGenHint")}</p>
          )}
          <div className="field">
            <label htmlFor="self-cert-name">{t("certs.certName")}</label>
            <input
              id="self-cert-name"
              type="text"
              placeholder={nextSequentialName("cert", existingCertNames)}
              value={certName}
              onFocus={(e) => e.target.select()}
              onChange={(e) => setCertName(e.target.value)}
            />
          </div>
          <SelfSignedCertFields
            idPrefix="self-cert"
            cn={certCN}
            validDays={certDays}
            onCNChange={setCertCN}
            onValidDaysChange={setCertDays}
          />
          <button type="button" className="btn btn-secondary" disabled={certBusy} onClick={handleCreateCert}>
            {certBusy ? t("certs.generating") : t("certs.generateSelfSigned")}
          </button>
        </div>
      )}

      {certMode === "manual" && (
        <div className="stack-sm">
          <div className="field">
            <label htmlFor="manual-cert-name">{t("certs.certName")}</label>
            <input
              id="manual-cert-name"
              type="text"
              placeholder={nextSequentialName("cert", existingCertNames)}
              value={certName}
              onFocus={(e) => e.target.select()}
              onChange={(e) => setCertName(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="manual-cert-pem">{t("certs.certPem")}</label>
            <textarea
              id="manual-cert-pem"
              value={certPEM}
              onChange={(e) => setCertPEM(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----"
            />
          </div>
          <div className="field">
            <label htmlFor="manual-key-pem">{t("certs.privateKeyPem")}</label>
            <textarea
              id="manual-key-pem"
              value={keyPEM}
              onChange={(e) => setKeyPEM(e.target.value)}
              placeholder="-----BEGIN PRIVATE KEY-----"
            />
          </div>
          <button type="button" className="btn btn-secondary" disabled={certBusy} onClick={handleCreateCert}>
            {certBusy ? t("certs.importing") : t("certs.importCert")}
          </button>
        </div>
      )}
    </div>
  );
}
