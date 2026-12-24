import { useEffect, useState } from "react";
import { useI18n } from "./i18n";

interface QrModalProps {
  title: string;
  value: string;
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
}

export default function QrModal({ title, value, onClose, onCopy }: QrModalProps) {
  const { t } = useI18n();
  const [dataUrl, setDataUrl] = useState("");
  const [loadErr, setLoadErr] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  useEffect(() => {
    let cancelled = false;
    setLoadErr(false);
    void import("qrcode-generator")
      .then((mod) => {
        if (cancelled) return;
        const qrcode = mod.default;
        const qr = qrcode(0, "M");
        qr.addData(value);
        qr.make();
        setDataUrl(qr.createDataURL(6, 4));
      })
      .catch(() => {
        if (!cancelled) setLoadErr(true);
      });
    return () => {
      cancelled = true;
    };
  }, [value]);

  return (
    <div
      className="backdrop is-center"
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="tray modal-tray">
        <div className="tray-head">
          <span id="qr-modal-title" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {title}
          </span>
          <button type="button" className="btn btn-secondary btn-xs" onClick={onClose}>
            {t("common.close")}
          </button>
        </div>
        <div className="tray-body pad stack">
          <div className="qr-surface">
            {loadErr ? (
              <span className="text-sm muted">{t("app.loadPanelErr")}</span>
            ) : (
              dataUrl && <img src={dataUrl} alt={t("qr.alt", { title })} />
            )}
          </div>
          <div className="link-uri">{value}</div>
          <button type="button" className="btn btn-secondary" onClick={() => onCopy(value, t("qr.copiedToast"))}>
            {t("qr.copyLink")}
          </button>
        </div>
      </div>
    </div>
  );
}
