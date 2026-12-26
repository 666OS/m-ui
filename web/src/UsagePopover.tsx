import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useI18n, type I18nKey } from "./i18n";

interface UsagePopoverItem {
  key: string;
  label: string;
  kind?: string;
  enabled?: boolean;
}

interface UsagePopoverProps {
  items: UsagePopoverItem[];
  title: string;
  countLabel: string;
}

interface PopoverPos {
  top: number;
  left: number;
}

const POPOVER_GAP = 6;
const VIEWPORT_PADDING = 8;

const KIND_KEYS: Record<string, { singular: I18nKey; plural: I18nKey }> = {
  inbound: { singular: "usage.kindInbound", plural: "usage.kindInbounds" },
  rule: { singular: "usage.kindRule", plural: "usage.kindRules" },
  proxy_group: { singular: "usage.kindProxyGroup", plural: "usage.kindProxyGroups" },
  rule_provider: { singular: "usage.kindRuleProvider", plural: "usage.kindRuleProviders" },
  outbound: { singular: "usage.kindOutbound", plural: "usage.kindOutbounds" },
  user: { singular: "usage.kindUser", plural: "usage.kindUsers" },
};

function translateKind(kind: string, t: (key: I18nKey) => string): string {
  const key = kind.toLowerCase().replace(/-/g, "_");
  const mapped = KIND_KEYS[key];
  return mapped ? t(mapped.singular) : kind.toLowerCase().replace(/_/g, " ");
}

export default function UsagePopover({ items, title, countLabel }: UsagePopoverProps) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<PopoverPos | null>(null);
  const btnRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (!open) {
      setPos(null);
      return;
    }
    const btn = btnRef.current;
    const pop = popoverRef.current;
    if (!btn || !pop) return;

    const triggerRect = btn.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let top = triggerRect.bottom + POPOVER_GAP;
    if (top + popRect.height > vh - VIEWPORT_PADDING) {
      const aboveTop = triggerRect.top - POPOVER_GAP - popRect.height;
      if (aboveTop >= VIEWPORT_PADDING) {
        top = aboveTop;
      } else {
        top = Math.max(VIEWPORT_PADDING, vh - popRect.height - VIEWPORT_PADDING);
      }
    }

    const maxLeft = Math.max(VIEWPORT_PADDING, vw - popRect.width - VIEWPORT_PADDING);
    const left = Math.min(Math.max(triggerRect.left, VIEWPORT_PADDING), maxLeft);

    setPos({ top, left });
  }, [open, items.length]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (btnRef.current?.contains(target) || popoverRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };
    const onScroll = (e: Event) => {
      if (popoverRef.current?.contains(e.target as Node)) return;
      setOpen(false);
    };
    const onResize = () => {
      setOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onResize);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onResize);
    };
  }, [open]);

  if (items.length === 0) {
    return <span className="text-xs muted">—</span>;
  }

  return (
    <div className="usage-popover-wrap">
      <button
        ref={btnRef}
        type="button"
        className="usage-count-btn tabular"
        aria-haspopup="dialog"
        aria-expanded={open}
        title={items.map((i) => i.label).join(", ")}
        onClick={() => setOpen((v) => !v)}
      >
        {countLabel}
      </button>
      {open &&
        createPortal(
          <div
            ref={popoverRef}
            className="usage-popover"
            role="dialog"
            aria-label={title}
            style={{
              top: pos ? pos.top : -9999,
              left: pos ? pos.left : -9999,
              visibility: pos ? "visible" : "hidden",
            }}
          >
            <div className="usage-popover-head">{title}</div>
            <ul className="usage-popover-list">
              {items.map((item) => (
                <li key={item.key} className="usage-popover-item">
                  <span className="usage-popover-name mono" title={item.label}>
                    {item.label}
                  </span>
                  <span className="usage-popover-meta">
                    {item.enabled === false && (
                      <span className="badge usage-popover-disabled">{t("common.disabled")}</span>
                    )}
                    {item.kind && <span className="usage-popover-kind">{translateKind(item.kind, t)}</span>}
                  </span>
                </li>
              ))}
            </ul>
          </div>,
          document.body,
        )}
    </div>
  );
}

export function formatUsageCount(
  items: ReadonlyArray<{ kind?: string }>,
  defaultSingular: string,
  defaultPlural: string,
  t?: (key: I18nKey) => string
): string {
  const n = items.length;
  if (n === 0) return "—";
  const firstKind = items[0]?.kind;
  const allSame = Boolean(firstKind) && items.every((i) => i.kind === firstKind);
  if (allSame && firstKind && t) {
    const mapped = KIND_KEYS[firstKind.toLowerCase().replace(/-/g, "_")];
    if (mapped) {
      return `${n} ${t(n === 1 ? mapped.singular : mapped.plural)}`;
    }
  }
  return `${n} ${n === 1 ? defaultSingular : defaultPlural}`;
}
