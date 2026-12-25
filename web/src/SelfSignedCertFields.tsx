import { useI18n, type I18nKey } from "./i18n";

const SELF_SIGNED_MIN_DAYS = 1;
const SELF_SIGNED_MAX_DAYS = 3650;
export const SELF_SIGNED_DEFAULT_DAYS = "3650";

export function isIPLiteralHost(raw: string): boolean {
  const s = raw.trim().replace(/^\[|\]$/g, "");
  if (!s) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    return s.split(".").every((p) => Number(p) <= 255);
  }
  return s.includes(":");
}

export function defaultSelfSignedCN(publicHost?: string): string {
  const host = (publicHost ?? "").trim();
  if (!host || isIPLiteralHost(host)) return "";
  return host;
}

export function validateSelfSignedInputs(
  rawCN: string,
  rawDays: string,
  t: (key: I18nKey, vars?: Record<string, string | number>) => string
): { cn: string; validDays: number; error?: string } {
  const cn = rawCN.trim();
  const daysStr = rawDays.trim();
  const validDays = daysStr === "" ? SELF_SIGNED_MAX_DAYS : Number(daysStr);
  if (!Number.isInteger(validDays) || validDays < SELF_SIGNED_MIN_DAYS || validDays > SELF_SIGNED_MAX_DAYS) {
    return {
      cn,
      validDays: 0,
      error: t("certs.validDaysRangeErr", { min: SELF_SIGNED_MIN_DAYS, max: SELF_SIGNED_MAX_DAYS }),
    };
  }
  return { cn, validDays };
}

interface SelfSignedCertFieldsProps {
  idPrefix: string;
  cn: string;
  validDays: string;
  onCNChange: (value: string) => void;
  onValidDaysChange: (value: string) => void;
  autoFocusCN?: boolean;
  showHints?: boolean;
}

export default function SelfSignedCertFields({
  idPrefix,
  cn,
  validDays,
  onCNChange,
  onValidDaysChange,
  autoFocusCN = false,
  showHints = true,
}: SelfSignedCertFieldsProps) {
  const { t } = useI18n();
  return (
    <>
      <div className="field">
        <label htmlFor={`${idPrefix}-cn`}>{t("certs.cnLabel")}</label>
        <input
          id={`${idPrefix}-cn`}
          type="text"
          autoFocus={autoFocusCN}
          value={cn}
          onChange={(e) => onCNChange(e.target.value)}
          placeholder={t("certs.cnPlaceholder")}
        />
        {showHints && <span className="hint">{t("certs.cnHint")}</span>}
      </div>
      <div className="field">
        <label htmlFor={`${idPrefix}-days`}>{t("certs.validDays")}</label>
        <input
          id={`${idPrefix}-days`}
          type="number"
          min={SELF_SIGNED_MIN_DAYS}
          max={SELF_SIGNED_MAX_DAYS}
          value={validDays}
          onChange={(e) => onValidDaysChange(e.target.value)}
        />
        {showHints && <span className="hint">{t("certs.validDaysHint")}</span>}
      </div>
    </>
  );
}
