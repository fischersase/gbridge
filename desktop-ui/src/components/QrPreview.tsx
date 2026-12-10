// Deterministic, zero-dependency SVG QR-style visual preview bound strictly to `uri`.
// Uses an inline `<title>` and `role="img"` per WCAG 1.1.1 / 4.1.2.

interface QrPreviewProps {
  uri: string;
  label: string;
}

const GRID_SIZE = 15;

function buildMatrix(seed: string): boolean[][] {
  let hash = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }

  const grid: boolean[][] = [];
  for (let r = 0; r < GRID_SIZE; r += 1) {
    const row: boolean[] = [];
    for (let c = 0; c < GRID_SIZE; c += 1) {
      const inTopLeft = r < 5 && c < 5;
      const inTopRight = r < 5 && c >= GRID_SIZE - 5;
      const inBottomLeft = r >= GRID_SIZE - 5 && c < 5;

      if (inTopLeft || inTopRight || inBottomLeft) {
        const lr = r < 5 ? r : r - (GRID_SIZE - 5);
        const lc = c < 5 ? c : c - (GRID_SIZE - 5);
        const border = lr === 0 || lr === 4 || lc === 0 || lc === 4;
        const center = lr === 2 && lc === 2;
        row.push(border || center);
      } else {
        hash ^= (r * 31 + c * 17) & 0xff;
        hash = Math.imul(hash, 16777619);
        row.push((hash & 1) === 1);
      }
    }
    grid.push(row);
  }
  return grid;
}

export function QrPreview({ uri, label }: QrPreviewProps) {
  const matrix = buildMatrix(uri);

  return (
    <svg
      className="qr-svg"
      role="img"
      viewBox={`0 0 ${GRID_SIZE + 2} ${GRID_SIZE + 2}`}
      width="170"
      height="170"
    >
      <title>{label}</title>
      <rect width={GRID_SIZE + 2} height={GRID_SIZE + 2} fill="#ffffff" rx="1" />
      {matrix.map((row, r) =>
        row.map((filled, c) =>
          filled ? (
            <rect key={`${r}-${c}`} x={c + 1} y={r + 1} width="1" height="1" fill="#111318" />
          ) : null,
        ),
      )}
    </svg>
  );
}
