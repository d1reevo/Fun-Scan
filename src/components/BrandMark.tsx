export function BrandMark() {
  return (
    <div className="brand-row" data-tauri-drag-region>
      <svg
        className="brand-badge"
        viewBox="0 0 84 84"
        width="78"
        height="78"
        fill="none"
        aria-hidden="true"
      >
        <circle
          cx="42"
          cy="42"
          r="38.5"
          stroke="rgba(255, 255, 255, 0.94)"
          strokeWidth="2"
        />
        <g transform="translate(42 42) skewX(-13) translate(-42 -42)">
          {/* Stylized geometric F */}
          <path
            d="M21 52.5V32.5C21 30.2 22.6 29 25 29H40V32.8H25.2V39H36.6V42.8H25.2V52.5H21Z"
            fill="#FFFFFF"
          />
          {/* Stylized geometric S */}
          <path
            d="M44.5 29H59.5V32.8H46.8C45.9 32.8 45.4 33.3 45.4 34.2V37.6C45.4 38.5 45.9 39 46.8 39H56.5C58.8 39 60.4 40.4 60.4 42.6V48.8C60.4 51.1 58.8 52.5 56.5 52.5H41.8V48.7H54.9C55.9 48.7 56.4 48.2 56.4 47.3V44.1C56.4 43.2 55.9 42.7 54.9 42.7H45.2C42.9 42.7 41.4 41.3 41.4 39.1V32.5C41.4 30.3 42.9 29 44.5 29Z"
            fill="#FFFFFF"
          />
        </g>
      </svg>

      <span className="brand-divider" aria-hidden="true" data-tauri-drag-region />

      <h1 className="brand-title" data-tauri-drag-region>
        Fun-Scan
      </h1>
    </div>
  );
}
