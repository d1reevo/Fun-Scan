import { useCallback, useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { getCurrentWindow } from '@tauri-apps/api/window';
import forest1 from './assets/backgrounds/forest-1.png';
import forest2 from './assets/backgrounds/forest-2.png';
import forest3 from './assets/backgrounds/forest-3.png';
import forest4 from './assets/backgrounds/forest-4.png';
import forest5 from './assets/backgrounds/forest-5.png';
import forest6 from './assets/backgrounds/forest-6.png';
import { BrandMark } from './components/BrandMark';
import { ManualSessionForm } from './components/ManualSessionForm';
import { TitlebarControls } from './components/TitlebarControls';
import type { BootstrapInfo, ScanProgressEvent } from './types';

const BACKGROUNDS = [forest1, forest2, forest3, forest4, forest5, forest6] as const;
const DEFAULT_GITHUB_URL = 'https://github.com/d1reevo/Fun-Scan';
const DEFAULT_API_URL = 'http://localhost:3001';

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function App() {
  const [backgroundUrl] = useState<string>(
    () => BACKGROUNDS[Math.floor(Math.random() * BACKGROUNDS.length)] ?? forest1,
  );
  const [mode, setMode] = useState<'boot' | 'manual' | 'confirm' | 'scanning'>('boot');
  const [pendingManual, setPendingManual] = useState<{ code: string; apiBaseUrl: string } | null>(null);
  const [includeNetwork, setIncludeNetwork] = useState(false);
  const [githubUrl, setGithubUrl] = useState<string>(DEFAULT_GITHUB_URL);
  const [defaultApiUrl, setDefaultApiUrl] = useState<string>(DEFAULT_API_URL);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [manualError, setManualError] = useState<string | null>(null);
  const [isClosing, setIsClosing] = useState<boolean>(false);
  const closingStartedRef = useRef<boolean>(false);
  const closeDelayTimerRef = useRef<number | null>(null);
  const exitAnimTimerRef = useRef<number | null>(null);
  const [progress, setProgress] = useState<ScanProgressEvent>({
    stage: 'preparing',
    stageLabel: 'Подготовка…',
    percent: 0,
    isAdmin: false,
  });

  useEffect(() => {
    if (!isTauriRuntime()) {
      setMode('manual');
      return;
    }

    let cancelled = false;
    let unlisten: UnlistenFn | null = null;

    const init = async () => {
      try {
        unlisten = await listen<ScanProgressEvent>('scan://progress', (event) => {
          if (!cancelled) {
            setProgress(event.payload);
          }
        });

        const info = await invoke<BootstrapInfo>('get_bootstrap_info');
        if (cancelled) return;

        if (info.githubUrl) {
          setGithubUrl(info.githubUrl);
        }
        if (info.apiBaseUrl) {
          setDefaultApiUrl(info.apiBaseUrl);
        }

        if (info.hasSession) {
          setMode('confirm');
          setProgress((prev) => ({
            ...prev,
            stageLabel: 'Подготовка…',
            isAdmin: info.isAdmin,
          }));
        } else {
          setMode('manual');
        }
      } catch (err) {
        if (!cancelled) {
          const message = err instanceof Error ? err.message : String(err);
          setMode('manual');
          setManualError(message || 'Не удалось инициализировать сканер.');
        }
      }
    };

    void init();

    return () => {
      cancelled = true;
      if (unlisten) {
        unlisten();
      }
    };
  }, []);

  const handleManualStart = useCallback(async (code: string, apiBaseUrl: string) => {
    if (!isTauriRuntime()) {
      setManualError('Запуск проверки доступен только в десктопном приложении Fun-Scan.');
      return;
    }

    setPendingManual({ code, apiBaseUrl });
    setIncludeNetwork(false);
    setMode('confirm');
  }, []);

  const startConfirmed = async () => {
    if (isSubmitting) return;
    setIsSubmitting(true);
    setManualError(null);
    try {
      if (pendingManual) {
        await invoke('start_manual_scan', { ...pendingManual, includeNetwork });
      } else {
        await invoke('start_scan', { includeNetwork });
      }
      setMode('scanning');

    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setMode('manual');
      setManualError(message || 'Не удалось подключиться к сессии проверки.');
    } finally {
      setPendingManual(null);
      setIncludeNetwork(false);
      setIsSubmitting(false);
    }
  };

  let reportOrigin = '';
  try {
    const url = new URL(pendingManual?.apiBaseUrl ?? defaultApiUrl);
    if (url.protocol === 'https:' || url.protocol === 'http:') reportOrigin = url.origin;
  } catch {
    // Keep diagnostics disabled if the destination can't be displayed.
  }

  const handleMinimize = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      await getCurrentWindow().minimize();
    } catch {
      // Ignore minimize failure outside native window.
    }
  }, []);

  const performNativeClose = useCallback(async () => {
    if (!isTauriRuntime()) {
      window.close();
      return;
    }
    try {
      await invoke('request_close');
    } catch {
      try {
        await getCurrentWindow().close();
      } catch {
        // Ignore close failure.
      }
    }
  }, []);

  const triggerAnimatedClose = useCallback(() => {
    if (closingStartedRef.current) return;
    closingStartedRef.current = true;
    setIsClosing(true);

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const exitDelayMs = prefersReducedMotion ? 140 : 380;

    exitAnimTimerRef.current = window.setTimeout(() => {
      void performNativeClose();
    }, exitDelayMs);
  }, [performNativeClose]);

  useEffect(() => {
    return () => {
      if (closeDelayTimerRef.current !== null) {
        window.clearTimeout(closeDelayTimerRef.current);
      }
      if (exitAnimTimerRef.current !== null) {
        window.clearTimeout(exitAnimTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (progress.stage !== 'completed') return;

    closeDelayTimerRef.current = window.setTimeout(() => {
      triggerAnimatedClose();
    }, 650);

    return () => {
      if (closeDelayTimerRef.current !== null) {
        window.clearTimeout(closeDelayTimerRef.current);
        closeDelayTimerRef.current = null;
      }
    };
  }, [progress.stage, triggerAnimatedClose]);

  const handleClose = useCallback(() => {
    triggerAnimatedClose();
  }, [triggerAnimatedClose]);

  const handleOpenGithub = useCallback(async () => {
    if (!isTauriRuntime()) {
      window.open(githubUrl, '_blank', 'noopener,noreferrer');
      return;
    }
    try {
      await invoke('open_external_url', { url: githubUrl });
    } catch {
      // Ignore external launch failure.
    }
  }, [githubUrl]);

  const isCompleted = progress.stage === 'completed';
  const isError = progress.stage === 'error';
  const clampedPercent = isCompleted
    ? 100
    : Math.max(0, Math.min(100, Math.round(progress.percent)));
  const fillScale = clampedPercent / 100;
  const currentItemText = !isCompleted && !isError ? progress.currentItem?.trim() ?? '' : '';

  return (
    <main className={`app-shell${isClosing ? ' is-closing' : ''}`}>
      <img
        src={backgroundUrl}
        alt=""
        width={760}
        height={428}
        className="bg-image"
        draggable={false}
      />
      <div className="bg-vignette" aria-hidden="true" />
      <div className="drag-surface" data-tauri-drag-region />

      <TitlebarControls onMinimize={handleMinimize} onClose={handleClose} />

      <section className="center-stage" data-tauri-drag-region aria-live="polite">
        <div
          className={`glass-hud-card ${mode === 'manual' || mode === 'confirm' ? 'glass-hud-card--manual' : ''}`}
          data-tauri-drag-region
        >
          <BrandMark />

          {mode === 'confirm' ? (
            <div className="manual-form" data-tauri-drag-region="false">
              <div style={{ fontSize: 13, lineHeight: 1.45, overflowWrap: 'anywhere' }}>
                Отчёт для проверяющего: <strong>{reportOrigin || 'адрес недоступен'}</strong>
              </div>
              <label style={{ display: 'flex', gap: 9, alignItems: 'flex-start', fontSize: 13, lineHeight: 1.45 }}>
                <input
                  type="checkbox"
                  checked={includeNetwork}
                  disabled={isSubmitting || !reportOrigin}
                  onChange={(event) => setIncludeNetwork(event.target.checked)}
                />
                <span>
                  Добавить в отчёт сеть Minecraft: один удалённый IP и порт на клиент,
                  признак локального соединения, число клиентов и наличие VPN/TUN.
                  Это необязательно и не меняет вердикт.
                </span>
              </label>
              <button type="button" className="manual-submit" disabled={isSubmitting} onClick={startConfirmed}>
                {isSubmitting ? 'Подключение…' : 'Начать проверку'}
              </button>
            </div>
          ) : mode === 'manual' ? (
            <div className="manual-stage" data-tauri-drag-region="false">
              <ManualSessionForm
                defaultApiUrl={defaultApiUrl}
                isSubmitting={isSubmitting}
                errorMessage={manualError}
                onSubmit={handleManualStart}
              />
            </div>
          ) : (
            <div className="progress-block" data-tauri-drag-region>
              <p className="status-label" data-tauri-drag-region>
                {isError
                  ? 'Ошибка проверки'
                  : isCompleted
                    ? 'Проверка завершена, открываем отчёт'
                    : progress.stageLabel || 'Подготовка…'}
              </p>

              {isError && progress.error ? (
                <p className="error-detail">{progress.error}</p>
              ) : (
                <>
                  <p
                    className="current-item"
                    title={currentItemText || undefined}
                    data-tauri-drag-region
                  >
                    {currentItemText || '\u00A0'}
                  </p>

                  <p className="percent-label" data-tauri-drag-region>
                    {clampedPercent}%
                  </p>

                  <div
                    className="progress-track"
                    role="progressbar"
                    aria-label="Прогресс сканирования"
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={clampedPercent}
                  >
                    <div
                      className="progress-fill"
                      style={{ transform: `scaleX(${fillScale})` }}
                    />
                  </div>
                </>
              )}

              {isError && (
                <div className="completion-actions" data-tauri-drag-region="false">
                  <button
                    type="button"
                    className="ghost-action"
                    onClick={() => {
                      setMode('manual');
                      setManualError(progress.error ?? null);
                    }}
                  >
                    Ввести код вручную
                  </button>
                  <button type="button" className="ghost-action" onClick={handleClose}>
                    Закрыть
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      <footer className="footer-bar">
        <button type="button" className="github-link" onClick={handleOpenGithub}>
          Открытый исходный код (GitHub)
        </button>
      </footer>
    </main>
  );
}
