import { useI18n } from "./i18n";

export function WSPathField({
  id,
  label,
  value,
  onChange,
  placeholder,
  required = false,
}: {
  id: string;
  label?: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  required?: boolean;
}) {
  const { t } = useI18n();
  return (
    <div className="field">
      <label htmlFor={id}>{label ?? t("drawer.wsPath")}</label>
      <input
        id={id}
        type="text"
        className="mono"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        required={required}
      />
    </div>
  );
}

export function GRPCServiceNameField({
  id,
  label,
  value,
  onChange,
  placeholder,
  required = false,
}: {
  id: string;
  label?: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  required?: boolean;
}) {
  const { t } = useI18n();
  return (
    <div className="field">
      <label htmlFor={id}>{label ?? t("drawer.grpcServiceName")}</label>
      <input
        id={id}
        type="text"
        className="mono"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        required={required}
      />
    </div>
  );
}

export function ClientFingerprintField({
  id,
  value,
  fingerprints,
  formatLabel,
  onChange,
}: {
  id: string;
  value: string;
  fingerprints: string[];
  formatLabel: (fp: string) => string;
  onChange: (value: string) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="field">
      <label htmlFor={id}>{t("drawer.clientFingerprint")}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{t("drawer.default")}</option>
        {fingerprints.map((fp) => (
          <option key={fp} value={fp}>
            {formatLabel(fp)}
          </option>
        ))}
      </select>
    </div>
  );
}
