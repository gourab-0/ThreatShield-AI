import { useMemo, useState } from 'react';
import AppSidebar from '../components/AppSidebar';
import AppTopbar from '../components/AppTopbar';
import { getHealth } from '../api/client';
import { useSettings } from '../hooks/useSettings';

export default function Settings() {
  const {
    settings,
    isSavingRemote,
    setAutoRefreshHistory,
    setHighRiskAlerts,
    setCompactMode,
    setTheme,
  } = useSettings();

  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [connectivityStatus, setConnectivityStatus] = useState<'idle' | 'checking' | 'ok' | 'fail'>('idle');
  const [connectivityMessage, setConnectivityMessage] = useState('');

  const apiBaseUrl = useMemo(() => import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000', []);

  const handleHealthCheck = async () => {
    setConnectivityStatus('checking');
    setConnectivityMessage('Checking backend connectivity...');

    try {
      const data = await getHealth();
      const ok = String(data?.status || '').toLowerCase() === 'ok';
      if (ok) {
        setConnectivityStatus('ok');
        setConnectivityMessage('Flask backend is reachable.');
      } else {
        setConnectivityStatus('fail');
        setConnectivityMessage('Backend responded unexpectedly.');
      }
    } catch (err: any) {
      setConnectivityStatus('fail');
      setConnectivityMessage(String(err?.response?.data?.error || err?.message || 'Connectivity check failed'));
    }
  };

  const statusTone =
    connectivityStatus === 'ok'
      ? 'text-[#22c55e]'
      : connectivityStatus === 'fail'
        ? 'text-[#ef4444]'
        : 'text-slate-400';

  return (
    <div className="text-on-surface selection:bg-[#00ff87] selection:text-[#00210c]">
      <AppSidebar activePath="/settings" isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <AppTopbar
        onToggleSidebar={() => setSidebarOpen((prev) => !prev)}
        statusText="System Settings"
      />

      <main className="mt-16 min-h-screen p-12">
        <div className="max-w-4xl space-y-8">
          <div className="rounded-xl border border-[#3b4b3d]/20 bg-[#181b23] p-8">
            <h2 className="mb-6 text-2xl text-on-surface">Scan Experience</h2>
            <div className="space-y-4">
              <label className="flex items-center justify-between rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
                <span className="text-sm text-slate-300">Auto refresh history after scan</span>
                <input
                  type="checkbox"
                  checked={settings.autoRefreshHistory}
                  onChange={(e) => void setAutoRefreshHistory(e.target.checked)}
                  className="h-4 w-4 accent-[#00ff87]"
                />
              </label>
              <label className="flex items-center justify-between rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
                <span className="text-sm text-slate-300">High-risk alerts</span>
                <input
                  type="checkbox"
                  checked={settings.highRiskAlerts}
                  onChange={(e) => void setHighRiskAlerts(e.target.checked)}
                  className="h-4 w-4 accent-[#00ff87]"
                />
              </label>
              <label className="flex items-center justify-between rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
                <span className="text-sm text-slate-300">Compact table density</span>
                <input
                  type="checkbox"
                  checked={settings.compactMode}
                  onChange={(e) => setCompactMode(e.target.checked)}
                  className="h-4 w-4 accent-[#00ff87]"
                />
              </label>
              <label className="flex items-center justify-between rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
                <span className="text-sm text-slate-300">Light theme</span>
                <input
                  type="checkbox"
                  checked={settings.theme === 'light'}
                  onChange={(e) => setTheme(e.target.checked ? 'light' : 'dark')}
                  className="h-4 w-4 accent-[#00ff87]"
                />
              </label>
            </div>
            {isSavingRemote && <p className="mt-4 text-xs text-slate-400">Saving account preferences...</p>}
          </div>

          <div className="rounded-xl border border-[#3b4b3d]/20 bg-[#181b23] p-8">
            <h2 className="mb-6 text-2xl text-on-surface">Backend Connectivity</h2>
            <p className="mb-4 text-sm text-slate-400">API Base URL: <span className="font-mono text-slate-300">{apiBaseUrl}</span></p>
            <button
              type="button"
              onClick={handleHealthCheck}
              disabled={connectivityStatus === 'checking'}
              className="rounded border border-[#00ff87]/30 px-4 py-2 text-sm text-[#00ff87] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {connectivityStatus === 'checking' ? 'Verifying...' : 'Verify Connectivity'}
            </button>
            {connectivityMessage && <p className={`mt-3 text-sm ${statusTone}`}>{connectivityMessage}</p>}
          </div>
        </div>
      </main>
    </div>
  );
}
