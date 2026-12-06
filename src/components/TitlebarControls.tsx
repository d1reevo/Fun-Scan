interface TitlebarControlsProps {
  onMinimize: () => void;
  onClose: () => void;
}

export function TitlebarControls({ onMinimize, onClose }: TitlebarControlsProps) {
  return (
    <div className="titlebar-controls" data-tauri-drag-region="false">
      <button
        type="button"
        className="win-btn"
        aria-label="Свернуть окно"
        onClick={onMinimize}
      >
        <svg viewBox="0 0 14 14" width="14" height="14" aria-hidden="true">
          <line
            x1="2"
            y1="7"
            x2="12"
            y2="7"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      </button>

      <button
        type="button"
        className="win-btn win-btn-close"
        aria-label="Закрыть окно"
        onClick={onClose}
      >
        <svg viewBox="0 0 14 14" width="14" height="14" aria-hidden="true">
          <line
            x1="2.5"
            y1="2.5"
            x2="11.5"
            y2="11.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
          <line
            x1="11.5"
            y1="2.5"
            x2="2.5"
            y2="11.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      </button>
    </div>
  );
}
