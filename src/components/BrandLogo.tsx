"use client";

import { useId } from "react";

export function BrandLogo({ size = 32 }: { size?: number }) {
  const uid = useId().replace(/:/g, "");
  const gradId = `tw-grad-${uid}`;
  const traceId = `tw-trace-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <defs>
        <linearGradient id={gradId} x1="4" y1="3" x2="32" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="55%" stopColor="#0EA5E9" />
          <stop offset="100%" stopColor="#10B981" />
        </linearGradient>
        <linearGradient id={traceId} x1="8" y1="18" x2="28" y2="18" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#93C5FD" />
          <stop offset="50%" stopColor="#F8FAFC" />
          <stop offset="100%" stopColor="#34D399" />
        </linearGradient>
      </defs>

      {/* Faceted hexagonal ward shield */}
      <path
        d="M18 3L5.5 8.2V16.8C5.5 24.4 10.8 30.8 18 33C25.2 30.8 30.5 24.4 30.5 16.8V8.2L18 3Z"
        fill="#0D111A"
        stroke={`url(#${gradId})`}
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path
        d="M18 5.8L8.2 9.9V16.7C8.2 22.8 12.4 28.1 18 30.1C23.6 28.1 27.8 22.8 27.8 16.7V9.9L18 5.8Z"
        fill={`url(#${gradId})`}
        fillOpacity="0.14"
      />

      {/* Live telemetry trace waveform */}
      <path
        d="M9.5 18.5H13.2L15.4 12.8L18.4 23.2L21.1 16L22.8 18.5H26.5"
        stroke={`url(#${traceId})`}
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* Apex signal dot */}
      <circle cx="18" cy="8.8" r="1.4" fill="#34D399" />
    </svg>
  );
}
