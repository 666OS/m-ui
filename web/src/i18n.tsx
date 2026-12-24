import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { en, type I18nKey } from "./locales/en";

export type { I18nKey };
type Lang = "en" | "zh";
export type LangPreference = "system" | Lang;

export function hasI18nKey(key: string): key is I18nKey {
  return Object.prototype.hasOwnProperty.call(en, key);
}

const STORAGE_KEY = "m-ui.lang";

let cachedZh: Record<I18nKey, string> | null = null;
let zhPromise: Promise<Record<I18nKey, string>> | null = null;

function loadZhDict(): Promise<Record<I18nKey, string>> {
  if (cachedZh) return Promise.resolve(cachedZh);
  if (!zhPromise) {
    zhPromise = import("./locales/zh")
      .then((m) => {
        cachedZh = m.zh;
        return m.zh;
      })
      .catch((err) => {
        zhPromise = null;
        throw err;
      });
  }
  return zhPromise;
}

export async function preloadInitialLocale(): Promise<void> {
  const pref = readLangPreference();
  const lang: Lang = pref === "system" ? resolveSystemLang() : pref;
  if (lang === "zh") {
    try {
      await loadZhDict();
    } catch {
    }
  }
}

function resolveSystemLang(): Lang {
  if (typeof navigator === "undefined") return "en";
  const list =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : navigator.language
        ? [navigator.language]
        : [];
  for (const raw of list) {
    const tag = raw.toLowerCase();
    if (tag === "zh" || tag.startsWith("zh-")) return "zh";
    if (tag === "en" || tag.startsWith("en-")) return "en";
  }
  return "en";
}

function readLangPreference(): LangPreference {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "system" || saved === "en" || saved === "zh") return saved;
  } catch {
  }
  return "system";
}

function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (_, k: string) =>
    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : `{${k}}`
  );
}

interface I18nContextValue {
  lang: Lang;
  pref: LangPreference;
  setLang: (next: LangPreference) => void;
  t: (key: I18nKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue>({
  lang: "en",
  pref: "system",
  setLang: () => {},
  t: (key, vars) => interpolate(en[key], vars),
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [pref, setPref] = useState<LangPreference>(readLangPreference);
  const [sysLang, setSysLang] = useState<Lang>(resolveSystemLang);
  const [zhDict, setZhDict] = useState<Record<I18nKey, string> | null>(cachedZh);
  const lang: Lang = pref === "system" ? sysLang : pref;

  useEffect(() => {
    if (pref !== "system" || typeof window === "undefined") return;
    const onLangChange = () => setSysLang(resolveSystemLang());
    window.addEventListener("languagechange", onLangChange);
    return () => window.removeEventListener("languagechange", onLangChange);
  }, [pref]);

  useEffect(() => {
    if (lang !== "zh" || zhDict) return;
    let cancelled = false;
    void loadZhDict()
      .then((dict) => {
        if (!cancelled) setZhDict(dict);
      })
      .catch(() => {
      });
    return () => {
      cancelled = true;
    };
  }, [lang, zhDict]);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    }
  }, [lang]);

  const setLang = useCallback((next: LangPreference) => {
    setPref(next);
    if (next === "system") {
      setSysLang(resolveSystemLang());
    }
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
    }
  }, []);

  const t = useCallback(
    (key: I18nKey, vars?: Record<string, string | number>) => {
      const dict = lang === "zh" ? (zhDict ?? en) : en;
      return interpolate(dict[key] ?? en[key], vars);
    },
    [lang, zhDict]
  );

  const value = useMemo(() => ({ lang, pref, setLang, t }), [lang, pref, setLang, t]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}

export function LangSwitch({ id, className = "", compact = false }: { id?: string; className?: string; compact?: boolean }) {
  const { pref, setLang, t } = useI18n();
  return (
    <select
      id={id}
      className={className}
      style={compact ? { width: "auto", minHeight: 28, padding: "2px 26px 2px 8px", fontSize: 12.5 } : undefined}
      aria-label={t("nav.switchLanguage")}
      value={pref}
      onChange={(e) => {
        const v = e.target.value;
        setLang(v === "en" || v === "zh" ? v : "system");
      }}
    >
      <option value="system">{t("settings.langSystem")}</option>
      <option value="en">English</option>
      <option value="zh">简体中文</option>
    </select>
  );
}
