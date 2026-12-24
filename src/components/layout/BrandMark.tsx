export function BrandMark({ size = 34 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true" className="brand-mark">
      <defs>
        <linearGradient id="brand-shell" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop stopColor="#8eeef7" />
          <stop offset="0.52" stopColor="#4bc9dd" />
          <stop offset="1" stopColor="#8675e8" />
        </linearGradient>
        <linearGradient id="brand-fill" x1="20" y1="4" x2="20" y2="36" gradientUnits="userSpaceOnUse">
          <stop stopColor="#173c50" stopOpacity="0.85" />
          <stop offset="1" stopColor="#0b1729" stopOpacity="0.95" />
        </linearGradient>
      </defs>
      <path
        d="M20 3.2 33.6 8.5v10.3c0 8.2-5.3 14.2-13.6 17.7C11.7 33 6.4 27 6.4 18.8V8.5L20 3.2Z"
        fill="url(#brand-fill)"
        stroke="url(#brand-shell)"
        strokeWidth="1.55"
      />
      <path d="M13.8 16.3h12.4M13.8 20.4h9" stroke="url(#brand-shell)" strokeWidth="1.55" strokeLinecap="round" />
      <path d="M13.8 24.5h5.4" stroke="url(#brand-shell)" strokeWidth="1.55" strokeLinecap="round" />
      <circle cx="27" cy="20.4" r="1.5" fill="#8eeef7" />
    </svg>
  );
}
