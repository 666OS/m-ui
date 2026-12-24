const MARK_PATH =
  "M4 22.8C5.2 15.2 8.2 7.5 10.6 7.5c1.7 0 3.7 4.2 5.4 7.4 1.7-3.2 3.7-7.4 5.4-7.4 2.4 0 5.4 7.7 6.6 15.3.2 1.4-1.2 2.4-2.5 1.8-3.1-1.5-6.2-2.2-9.5-2.2s-6.4.7-9.5 2.2c-1.3.6-2.7-.4-2.5-1.8z";

interface BrandMarkProps {
  size?: number;
  variant?: "mark" | "icon";
}

export function BrandMark({ size = 20, variant = "mark" }: BrandMarkProps) {
  if (variant === "icon") {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 32 32"
        aria-hidden="true"
        className="brand-svg"
      >
        <rect width="32" height="32" rx="8" fill="var(--brand-logo-bg)" />
        <path d={MARK_PATH} fill="var(--brand-logo-fg)" />
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      aria-hidden="true"
      className="brand-svg"
    >
      <path d={MARK_PATH} fill="var(--brand-logo)" />
    </svg>
  );
}
