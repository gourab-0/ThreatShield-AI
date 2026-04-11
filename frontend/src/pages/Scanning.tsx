import { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { postFileScan, postScan } from '../api/client';

type ScanningState = {
  mode?: 'text' | 'file';
  target?: string;
  file?: File;
};

const MESSAGES = [
  'Routing to threat intelligence providers...',
  'Correlating verdicts and IOC signals...',
  'Building weighted risk and confidence model...',
  'Generating analyst-grade tactical summary...',
];

export default function Scanning() {
  const navigate = useNavigate();
  const location = useLocation();
  const state = (location.state || {}) as ScanningState;
  const [progress, setProgress] = useState(8);
  const [messageIndex, setMessageIndex] = useState(0);

  const mode = state.mode || 'text';
  const target = state.target?.trim() || '';
  const file = state.file;

  const heading = useMemo(() => {
    if (mode === 'file') return file?.name || 'Uploaded artifact';
    return target || 'Threat indicator';
  }, [mode, file, target]);

  useEffect(() => {
    if ((mode === 'text' && !target) || (mode === 'file' && !file)) {
      navigate('/', { replace: true });
      return;
    }

    let active = true;
    const startedAt = Date.now();

    const progressTimer = window.setInterval(() => {
      setProgress((prev) => Math.min(92, prev + Math.max(1, Math.round((100 - prev) / 14))));
    }, 420);

    const messageTimer = window.setInterval(() => {
      setMessageIndex((prev) => (prev + 1) % MESSAGES.length);
    }, 1400);

    const run = async () => {
      try {
        const result = mode === 'file' ? await postFileScan(file as File) : await postScan(target);

        const minVisualMs = 1400;
        const elapsed = Date.now() - startedAt;
        if (elapsed < minVisualMs) {
          await new Promise((resolve) => window.setTimeout(resolve, minVisualMs - elapsed));
        }

        if (!active) return;
        setProgress(100);
        navigate(`/scan/${result.id}`, { replace: true, state: { scanResult: result } });
      } catch (err: any) {
        const raw = String(err?.response?.data?.error || err?.response?.data?.detail || err?.message || '').trim();
        const looksTechnical = raw.length > 180 || /psycopg2|sqlalchemy|traceback|insert into|checkviolation/i.test(raw);
        const message = raw
          ? looksTechnical
            ? 'Scan could not be completed. Check provider diagnostics or database constraints and retry.'
            : raw
          : 'Failed to execute scan.';

        if (!active) return;
        navigate('/', {
          replace: true,
          state: {
            scanError: message,
            scanErrorDetail: looksTechnical ? raw : '',
          },
        });
      }
    };

    run();

    return () => {
      active = false;
      window.clearInterval(progressTimer);
      window.clearInterval(messageTimer);
    };
  }, [navigate, mode, target, file]);

  return (
    <div className="min-h-screen bg-[#090d15] text-on-surface">
      <div className="mx-auto flex min-h-screen max-w-3xl items-center px-6 py-10">
        <div className="w-full rounded-2xl border border-[#00ff87]/20 bg-[#111722] p-8 shadow-[0_0_40px_rgba(0,255,135,0.08)]">
          <div className="mb-5 flex items-center gap-3">
            <span className="h-2 w-2 animate-pulse rounded-full bg-[#00ff87]" />
            <span className="text-[11px] uppercase tracking-[0.2em] text-[#00ff87]">Scan In Progress</span>
          </div>

          <h1 className="mb-2 text-2xl text-on-surface">Analyzing Target</h1>
          <p className="mb-6 truncate font-mono text-sm text-slate-400" title={heading}>{heading}</p>

          <div className="relative mb-6 h-2 overflow-hidden rounded-full bg-[#1b2535]">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#00ff87] via-[#39d5ff] to-[#00ff87] transition-all duration-500"
              style={{ width: `${progress}%` }}
            />
          </div>

          <div className="mb-6 flex items-center justify-between text-xs uppercase tracking-widest text-slate-500">
            <span>{MESSAGES[messageIndex]}</span>
            <span>{progress}%</span>
          </div>

          <div className="grid grid-cols-3 gap-3 text-center text-xs">
            <div className="rounded border border-[#3b4b3d]/30 bg-[#0d121c] p-3 text-slate-300">Provider Calls</div>
            <div className="rounded border border-[#3b4b3d]/30 bg-[#0d121c] p-3 text-slate-300">Correlation</div>
            <div className="rounded border border-[#3b4b3d]/30 bg-[#0d121c] p-3 text-slate-300">Scoring</div>
          </div>
        </div>
      </div>
    </div>
  );
}
