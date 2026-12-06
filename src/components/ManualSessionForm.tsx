import { useState, type FormEvent } from 'react';

interface ManualSessionFormProps {
  defaultApiUrl: string;
  isSubmitting: boolean;
  errorMessage: string | null;
  onSubmit: (code: string, apiBaseUrl: string) => void;
}

export function ManualSessionForm({
  defaultApiUrl,
  isSubmitting,
  errorMessage,
  onSubmit,
}: ManualSessionFormProps) {
  const [code, setCode] = useState('');
  const [apiBaseUrl, setApiBaseUrl] = useState(defaultApiUrl || 'http://localhost:3001');
  const [showServer, setShowServer] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedCode = code.trim();
    const trimmedApi = apiBaseUrl.trim().replace(/\/+$/, '');

    if (!trimmedCode) {
      setLocalError('Введите код сессии (например, es3Sjsmx или es3Sjsmx:fsk_…).');
      return;
    }

    if (!/^https?:\/\/.+/i.test(trimmedApi)) {
      setLocalError('Укажите корректный URL сервера API (http:// или https://).');
      return;
    }

    setLocalError(null);
    onSubmit(trimmedCode, trimmedApi);
  };

  const displayedError = localError ?? errorMessage;

  return (
    <form className="manual-form" onSubmit={handleSubmit} noValidate>
      <div className="manual-field">
        <label htmlFor="session-code-input" className="manual-label">
          Код сессии
        </label>
        <input
          id="session-code-input"
          type="text"
          className="manual-input"
          value={code}
          onChange={(e) => {
            setCode(e.target.value);
            if (localError) setLocalError(null);
          }}
          placeholder="es3Sjsmx или es3Sjsmx:fsk_…"
          autoComplete="off"
          spellCheck={false}
          disabled={isSubmitting}
          aria-invalid={displayedError ? 'true' : 'false'}
        />
      </div>

      <div className="manual-server-wrap">
        <button
          type="button"
          className="manual-server-toggle"
          aria-expanded={showServer}
          onClick={() => setShowServer((prev) => !prev)}
        >
          <span>{showServer ? 'Скрыть URL сервера' : 'URL сервера API'}</span>
          <span className="manual-server-hint" aria-hidden="true">
            {showServer ? '▴' : '▾'}
          </span>
        </button>

        {showServer && (
          <div className="manual-field manual-server-field">
            <label htmlFor="api-url-input" className="manual-label">
              Сервер FT-GPT
            </label>
            <input
              id="api-url-input"
              type="url"
              className="manual-input"
              value={apiBaseUrl}
              onChange={(e) => {
                setApiBaseUrl(e.target.value);
                if (localError) setLocalError(null);
              }}
              placeholder="http://localhost:3001"
              autoComplete="url"
              spellCheck={false}
              disabled={isSubmitting}
            />
          </div>
        )}
      </div>

      {displayedError && (
        <p className="manual-error" role="status" aria-live="polite">
          {displayedError}
        </p>
      )}

      <button type="submit" className="manual-submit" disabled={isSubmitting}>
        {isSubmitting ? 'Подключение…' : 'Запустить проверку'}
      </button>
    </form>
  );
}
