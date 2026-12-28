import { FORT_PATH } from './fortGeometry';

export function BastionMark({ size = 32 }) {
  return (
    <svg width={size} height={size} viewBox="-80 -80 160 160" aria-hidden="true" focusable="false">
      <path d={FORT_PATH} fill="none" stroke="currentColor" strokeWidth="11" strokeLinejoin="round" />
      <rect x="-13" y="-13" width="26" height="26" fill="currentColor" />
    </svg>
  );
}
