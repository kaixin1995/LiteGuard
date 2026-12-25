import { useId } from "react";

/** Decorative brand illustration. It is intentionally not a telemetry display. */
export function ShieldOrbit({ className }: { className?: string }) {
  const id = useId();
  const glow = `${id}-glow`;
  const shield = `${id}-shield`;
  return (
    <svg className={className} viewBox="0 0 480 280" fill="none" aria-hidden="true" focusable="false">
      <defs>
        <radialGradient id={glow}>
          <stop stopColor="currentColor" stopOpacity=".28" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={shield} x1="263" y1="70" x2="350" y2="216" gradientUnits="userSpaceOnUse">
          <stop stopColor="currentColor" stopOpacity=".28" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".04" />
        </linearGradient>
      </defs>
      <ellipse cx="306" cy="140" rx="174" ry="135" fill={`url(#${glow})`} />
      <g stroke="currentColor">
        <path opacity=".13" d="M306 8v264M140 140h332" strokeDasharray="3 6" />
        <circle cx="306" cy="140" r="128" opacity=".18" strokeDasharray="2 5" />
        <circle cx="306" cy="140" r="101" opacity=".48" strokeDasharray="1 6" strokeWidth="2" />
        <circle cx="306" cy="140" r="80" opacity=".26" />
        <ellipse cx="306" cy="140" rx="161" ry="48" transform="rotate(-26 306 140)" opacity=".29" />
        <path d="M306 79 354 98v37c0 29-18 53-48 66-30-13-48-37-48-66V98l48-19Z" fill={`url(#${shield})`} strokeWidth="1.5" />
        <path d="M306 89 345 104v31c0 25-14 45-39 57-25-12-39-32-39-57v-31l39-15Z" opacity=".3" />
        <path d="m291 140 10 10 20-21" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
      </g>
      <g fill="currentColor">
        <circle cx="405" cy="120" r="3.5" />
        <circle cx="235" cy="211" r="3" opacity=".75" />
        <circle cx="187" cy="92" r="2.5" opacity=".55" />
        <circle cx="440" cy="76" r="3" opacity=".7" />
        <circle cx="306" cy="12" r="2" opacity=".55" />
        <circle cx="381" cy="231" r="2" opacity=".6" />
      </g>
    </svg>
  );
}
