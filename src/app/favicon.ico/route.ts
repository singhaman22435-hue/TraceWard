const TRACEWARD_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" fill="none">
  <defs>
    <linearGradient id="tw-fav-g" x1="4" y1="3" x2="32" y2="33" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#3B82F6" />
      <stop offset="55%" stop-color="#0EA5E9" />
      <stop offset="100%" stop-color="#10B981" />
    </linearGradient>
    <linearGradient id="tw-fav-t" x1="8" y1="18" x2="28" y2="18" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#93C5FD" />
      <stop offset="50%" stop-color="#F8FAFC" />
      <stop offset="100%" stop-color="#34D399" />
    </linearGradient>
  </defs>
  <rect width="36" height="36" rx="8" fill="#090B10" />
  <path d="M18 4L6.5 8.8V16.8C6.5 23.8 11.4 29.8 18 32C24.6 29.8 29.5 23.8 29.5 16.8V8.8L18 4Z" fill="#0D111A" stroke="url(#tw-fav-g)" stroke-width="2.2" stroke-linejoin="round" />
  <path d="M10 18.5H13.5L15.6 13.2L18.4 22.8L21 16L22.6 18.5H26" stroke="url(#tw-fav-t)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" />
  <circle cx="18" cy="9.2" r="1.4" fill="#34D399" />
</svg>`;

export function GET() {
  return new Response(TRACEWARD_ICON_SVG, {
    headers: {
      "Content-Type": "image/svg+xml",
      "Cache-Control": "public, max-age=86400",
    },
  });
}
