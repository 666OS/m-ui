import { FieldSchema } from "./api";
import { hasI18nKey, type I18nKey, useI18n } from "./i18n";

type TranslateFn = (key: I18nKey, vars?: Record<string, string | number>) => string;

export function schemaFieldLabel(t: TranslateFn, field: FieldSchema, proto?: string): string {
  if (proto) {
    const specific = `schema.${proto}.${field.name}.label`;
    if (hasI18nKey(specific)) return t(specific);
  }
  const shared = `schema.field.${field.name}.label`;
  if (hasI18nKey(shared)) return t(shared);
  return field.label;
}

export function schemaFieldDesc(t: TranslateFn, field: FieldSchema, proto?: string): string {
  if (proto) {
    const specific = `schema.${proto}.${field.name}.desc`;
    if (hasI18nKey(specific)) return t(specific);
  }
  const shared = `schema.field.${field.name}.desc`;
  if (hasI18nKey(shared)) return t(shared);
  return field.description ?? "";
}

interface FieldGenerator {
  label: string;
  onGenerate: () => void;
}

interface SchemaFieldsProps {
  fields: FieldSchema[];
  values: Record<string, unknown>;
  idPrefix: string;
  proto?: string;
  onChange: (name: string, value: unknown) => void;
  generators?: Record<string, FieldGenerator>;
}

export default function SchemaFields({
  fields,
  values,
  idPrefix,
  proto,
  onChange,
  generators,
}: SchemaFieldsProps) {
  const { t } = useI18n();
  return (
    <>
      {fields.map((f) => {
        const id = `${idPrefix}-${f.name}`;
        const val = values[f.name] ?? f.default ?? "";
        const label = schemaFieldLabel(t, f, proto);
        const desc = schemaFieldDesc(t, f, proto);
        if (f.type === "bool") {
          return (
            <label key={f.name} className="check">
              <input
                type="checkbox"
                checked={Boolean(val)}
                onChange={(e) => onChange(f.name, e.target.checked)}
              />
              <span>{label}</span>
              {desc && <span className="field-hint">{desc}</span>}
            </label>
          );
        }
        if (f.type === "select" && f.options) {
          return (
            <div key={f.name} className="field">
              <label htmlFor={id}>{label}</label>
              <select
                id={id}
                value={String(val)}
                required={f.required}
                onChange={(e) => onChange(f.name, e.target.value)}
              >
                {f.options.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt === "" ? t("drawer.none") : opt}
                  </option>
                ))}
              </select>
              {desc && <span className="field-hint">{desc}</span>}
            </div>
          );
        }
        const gen = generators?.[f.name];
        const isSecret = f.name === "obfs_password";
        const inputEl = (
          <input
            id={id}
            type={f.type === "int" ? "number" : isSecret ? "password" : "text"}
            autoComplete={isSecret ? "new-password" : undefined}
            className={gen ? "mono" : undefined}
            min={f.type === "int" ? 0 : undefined}
            step={f.type === "int" ? 1 : undefined}
            required={f.required}
            placeholder={f.placeholder}
            value={String(val)}
            onChange={(e) => onChange(f.name, e.target.value)}
          />
        );
        return (
          <div key={f.name} className="field">
            <label htmlFor={id}>{label}</label>
            {gen ? (
              <div className="input-with-btn">
                {inputEl}
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={gen.onGenerate}
                >
                  {gen.label}
                </button>
              </div>
            ) : (
              inputEl
            )}
            {desc && <span className="field-hint">{desc}</span>}
          </div>
        );
      })}
    </>
  );
}
