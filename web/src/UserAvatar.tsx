import { useMemo } from "react";

function fnv1a32(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

interface SigilCell {
  x: number;
  y: number;
}

function buildSigil(username: string): { colorVar: string; cells: SigilCell[] } {
  const hash = fnv1a32(username);
  const colorVar = `var(--sigil-${hash % 6})`;
  const cells: SigilCell[] = [];
  for (let row = 0; row < 5; row++) {
    for (let col = 0; col < 3; col++) {
      const bit = row * 3 + col;
      if (((hash >>> bit) & 1) === 1) {
        const y = 3.5 + row * 3.4;
        cells.push({ x: 3.5 + col * 3.4, y });
        if (col < 2) {
          cells.push({ x: 3.5 + (4 - col) * 3.4, y });
        }
      }
    }
  }
  if (cells.length === 0) {
    cells.push({ x: 3.5 + 2 * 3.4, y: 3.5 + 1 * 3.4 });
    cells.push({ x: 3.5 + 1 * 3.4, y: 3.5 + 2 * 3.4 });
    cells.push({ x: 3.5 + 2 * 3.4, y: 3.5 + 2 * 3.4 });
    cells.push({ x: 3.5 + 3 * 3.4, y: 3.5 + 2 * 3.4 });
    cells.push({ x: 3.5 + 2 * 3.4, y: 3.5 + 3 * 3.4 });
  }
  return { colorVar, cells };
}

interface UserAvatarProps {
  username: string;
}

export default function UserAvatar({ username }: UserAvatarProps) {
  const { colorVar, cells } = useMemo(() => buildSigil(username), [username]);
  return (
    <span className="avatar-sigil" aria-hidden="true">
      <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">
        {cells.map((c, idx) => (
          <rect
            key={idx}
            x={c.x}
            y={c.y}
            width="2.8"
            height="2.8"
            rx="0.6"
            fill={colorVar}
          />
        ))}
      </svg>
    </span>
  );
}
