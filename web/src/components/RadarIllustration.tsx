import { useId } from 'react';

const RINGS = [45, 72, 99, 126, 153] as const;
const NODES: ReadonlyArray<[number, number]> = [
  [246, 145],
  [368, 132],
  [390, 224],
  [285, 280],
];

export function RadarIllustration() {
  const uid = useId().replace(/:/g, '');
  const gridId = `radar-grid-${uid}`;
  const fadeId = `radar-fade-${uid}`;
  const maskId = `radar-mask-${uid}`;

  return (
    <svg
      aria-hidden="true"
      className="pointer-events-none absolute -right-14 -top-18 h-[355px] w-[480px] max-w-none opacity-65 sm:-right-7 lg:right-0"
      viewBox="0 0 480 355"
      fill="none"
    >
      <defs>
        <pattern
          id={gridId}
          width="22"
          height="22"
          patternUnits="userSpaceOnUse"
        >
          <path d="M22 0H0V22" stroke="#80a991" strokeOpacity="0.24" />
        </pattern>
        <radialGradient id={fadeId}>
          <stop stopColor="white" />
          <stop offset="1" stopColor="white" stopOpacity="0" />
        </radialGradient>
        <mask id={maskId}>
          <ellipse cx="310" cy="170" rx="205" ry="175" fill={`url(#${fadeId})`} />
        </mask>
      </defs>
      <rect
        width="480"
        height="355"
        fill={`url(#${gridId})`}
        mask={`url(#${maskId})`}
      />
      {RINGS.map((radius) => (
        <circle
          key={radius}
          cx="311"
          cy="176"
          r={radius}
          stroke="#77aa8b"
          strokeOpacity="0.5"
          strokeDasharray={radius === 153 ? '3 6' : undefined}
        />
      ))}
      <path
        d="M311 23v306M158 176h306"
        stroke="#83a995"
        strokeOpacity="0.45"
      />
      <path
        d="M311 176V50a126 126 0 0 1 112 68z"
        fill="#bcef78"
        fillOpacity="0.12"
        stroke="#a9e36c"
        strokeOpacity="0.6"
      />
      <path
        d="m311 147-23 9v19c0 15 10 27 23 33 13-6 23-18 23-33v-19z"
        fill="#1d3a31"
        stroke="#bcef78"
        strokeWidth="1.6"
      />
      <path d="m302 177 6 6 12-14" stroke="#bcef78" strokeWidth="2" />
      {NODES.map(([cx, cy]) => (
        <g key={`${cx}-${cy}`}>
          <circle
            cx={cx}
            cy={cy}
            r="8"
            fill="#a8e76e"
            fillOpacity="0.17"
          />
          <circle cx={cx} cy={cy} r="3" fill="#bcef78" />
        </g>
      ))}
    </svg>
  );
}
