interface BrandMarkProps {
  size?: number;
}

export function BrandMark({ size = 28 }: BrandMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      style={{ flexShrink: 0 }}
    >
      <rect width="32" height="32" rx="7" fill="var(--accent)" />
      <path
        d="M16 6.5L24.5 9.8V16.2C24.5 21.1 20.9 24.7 16 26.2C11.1 24.7 7.5 21.1 7.5 16.2V9.8L16 6.5Z"
        stroke="var(--accent-ink)"
        strokeWidth="1.9"
        strokeLinejoin="round"
      />
      <path
        d="M16 11.4V20.5M12.2 16.5C12.2 18.7 13.9 20.5 16 20.5C18.1 20.5 19.8 18.7 19.8 16.5M13.8 13.4H18.2"
        stroke="var(--accent-ink)"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
