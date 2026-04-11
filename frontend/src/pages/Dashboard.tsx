import { useEffect, useMemo, useState, useRef } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { getRecentScans, getScanStats } from '../api/client';
import AppSidebar from '../components/AppSidebar';
import AppTopbar from '../components/AppTopbar';

type ScanRow = {
  id: string;
  target: string;
  target_type?: string;
  severity: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | string;
  risk_score: number;
  scanned_at: string;
};

type StatsResponse = {
  total_scans: number;
  malicious_count: number;
  suspicious_count: number;
  safe_count: number;
  average_risk_score: number;
  latest_scanned_at?: string | null;
};

export default function Dashboard() {
  const navigate = useNavigate();
  const location = useLocation();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [target, setTarget] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [activeTab, setActiveTab] = useState<'text' | 'file'>('text');
  const [error, setError] = useState('');
  const [errorDetail, setErrorDetail] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [recentScans, setRecentScans] = useState<ScanRow[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [statsData, setStatsData] = useState<StatsResponse>({
    total_scans: 0,
    malicious_count: 0,
    suspicious_count: 0,
    safe_count: 0,
    average_risk_score: 0,
    latest_scanned_at: null,
  });

  const refreshDashboard = async () => {
    try {
      const [scanRows, stats] = await Promise.all([getRecentScans(20), getScanStats()]);
      setRecentScans(scanRows || []);
      setStatsData(stats || { total_scans: 0, malicious_count: 0, suspicious_count: 0, safe_count: 0, average_risk_score: 0, latest_scanned_at: null });
    } catch {
      setRecentScans([]);
    }
  };

  useEffect(() => {
    refreshDashboard();
    const timer = window.setInterval(() => {
      refreshDashboard();
    }, 15000);

    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    const state = location.state as { scanError?: string; scanErrorDetail?: string } | null;
    if (!state?.scanError) return;
    setError(state.scanError);
    setErrorDetail(state.scanErrorDetail || '');
    navigate(location.pathname, { replace: true, state: null });
  }, [location.pathname, location.state, navigate]);

  const stats = useMemo(() => {
    const total = statsData.total_scans || 0;
    const threats = (statsData.malicious_count || 0) + (statsData.suspicious_count || 0);
    const safe = statsData.safe_count || 0;
    const threatRate = total ? `${((threats / total) * 100).toFixed(2)}%` : '0.00%';
    return { total, threats, safe, threatRate, avgRisk: statsData.average_risk_score || 0 };
  }, [statsData]);

  const handleTextScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;

    setIsScanning(true);
    setError('');
    setErrorDetail('');

    navigate('/scanning', {
      state: {
        mode: 'text',
        target: target.trim(),
      },
    });
    setIsScanning(false);
  };

  const handleFileScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) return;

    setIsScanning(true);
    setError('');
    setErrorDetail('');

    navigate('/scanning', {
      state: {
        mode: 'file',
        file: selectedFile,
      },
    });
    setIsScanning(false);
  };

  const onFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      if (file.size > 25 * 1024 * 1024) {
        setError('File size exceeds 25 MB limit.');
        setErrorDetail('');
        return;
      }
      setSelectedFile(file);
      setError('');
      setErrorDetail('');
    }
  };

  return (
    <div className="text-on-surface selection:bg-[#00ff87] selection:text-[#00210c]">
      <style>{`
        .scan-pulse:focus-within { box-shadow: 0 0 0 4px rgba(0, 255, 135, 0.1); }
        .tab-active { color: #00ff87; border-bottom: 2px solid #00ff87; }
      `}</style>

      <AppSidebar activePath="/" isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <AppTopbar
        onToggleSidebar={() => setSidebarOpen((prev) => !prev)}
        statusText="Status: Active"
        rightInfo={`Avg Risk Score: ${stats.avgRisk}`}
      />

      <main className="min-h-screen pb-10 pt-16">
        <div className="mx-auto max-w-7xl px-8 pb-20 pt-12">
          
          <section className="mb-16">
            <div className="mb-8 flex flex-col gap-1">
              <span className="text-[11px] font-medium uppercase tracking-[0.2em] text-[#00ff87]">Tactical Analysis Engine</span>
              <h2 className="text-[32px] font-normal leading-tight text-on-surface">Analyze Potential Threats</h2>
              <div className="mt-4 flex gap-6 border-b border-white/5">
                <button 
                  onClick={() => setActiveTab('text')}
                  className={`pb-2 text-[11px] uppercase tracking-widest transition-colors ${activeTab === 'text' ? 'tab-active' : 'text-slate-500 hover:text-slate-300'}`}
                >
                  Text Indicator
                </button>
                <button 
                  onClick={() => setActiveTab('file')}
                  className={`pb-2 text-[11px] uppercase tracking-widest transition-colors ${activeTab === 'file' ? 'tab-active' : 'text-slate-500 hover:text-slate-300'}`}
                >
                  File Analysis
                </button>
              </div>
            </div>

            {activeTab === 'text' ? (
              <form onSubmit={handleTextScan} className="relative max-w-3xl scan-pulse">
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="URL, IP, Domain, or Email..."
                  disabled={isScanning}
                  className="w-full rounded-full border border-[#3b4b3d]/30 bg-[#181b23] px-8 py-5 font-mono text-sm tracking-tight text-on-surface placeholder:text-slate-600 focus:border-[#00ff87]/30 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={isScanning}
                  className="absolute bottom-2 right-2 top-2 rounded-full bg-[#00ff87] px-8 text-xs font-medium uppercase tracking-widest text-[#00210c] transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  {isScanning ? 'Scanning...' : 'Scan Now'}
                </button>
              </form>
            ) : (
              <div className="max-w-3xl">
                <div 
                  onClick={() => fileInputRef.current?.click()}
                  className="group flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed border-[#3b4b3d]/30 bg-[#181b23] py-12 transition-colors hover:border-[#00ff87]/40"
                >
                  <input type="file" ref={fileInputRef} onChange={onFileChange} className="hidden" />
                  <span className="material-symbols-outlined mb-4 text-4xl text-slate-600 transition-colors group-hover:text-[#00ff87]">upload_file</span>
                  <p className="mb-1 text-sm text-on-surface">{selectedFile ? selectedFile.name : 'Click or Drag File to Scan'}</p>
                  <p className="text-[10px] uppercase tracking-widest text-slate-500">Maximum File Size: 25 MB</p>
                </div>
                {selectedFile && (
                  <button
                    onClick={handleFileScan}
                    disabled={isScanning}
                    className="mt-4 w-full rounded-full bg-[#00ff87] py-4 text-xs font-medium uppercase tracking-widest text-[#00210c] transition-opacity hover:opacity-90 disabled:opacity-60"
                  >
                    {isScanning ? 'Processing Artifact...' : `Analyze ${selectedFile.name}`}
                  </button>
                )}
              </div>
            )}
            {error ? (
              <div className="mt-3 rounded border border-[#ef4444]/25 bg-[#ef4444]/10 p-3 text-sm text-[#ef4444]">
                <p>{error}</p>
                {errorDetail ? (
                  <details className="mt-2 text-xs text-slate-300">
                    <summary className="cursor-pointer">Technical details</summary>
                    <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-words text-[11px] leading-relaxed">{errorDetail}</pre>
                  </details>
                ) : null}
              </div>
            ) : null}
          </section>

          <div className="mb-12 grid grid-cols-1 gap-6 md:grid-cols-2 xl:grid-cols-4">
            <div className="relative flex h-32 flex-col justify-between overflow-hidden rounded-DEFAULT border border-white/5 bg-[#181b23] p-6">
              <div className="flex items-start justify-between"><span className="text-[11px] uppercase tracking-widest text-slate-500">Total Scans</span><span className="material-symbols-outlined text-lg text-slate-500">analytics</span></div>
              <div className="flex items-baseline gap-2"><span className="text-4xl font-normal tracking-tight text-on-surface">{stats.total}</span><span className="text-[10px] text-[#00e478]">DB</span></div>
              <div className="absolute bottom-0 left-0 right-0 h-[2px] bg-[#00ff87]/10"><div className="h-full w-3/4 bg-[#00ff87] shadow-[0_0_8px_rgba(0,255,135,0.5)]" /></div>
            </div>
            <div className="relative flex h-32 flex-col justify-between overflow-hidden rounded-DEFAULT border border-white/5 bg-[#181b23] p-6">
              <div className="flex items-start justify-between"><span className="text-[11px] uppercase tracking-widest text-slate-500">Threats Detected</span><span className="material-symbols-outlined text-lg text-[#ffb4ab]">emergency_home</span></div>
              <div className="flex items-baseline gap-2"><span className="text-4xl font-normal tracking-tight text-[#ffb4ab]">{stats.threats}</span><span className="text-[10px] text-[#ffb4ab]">TOTAL</span></div>
              <div className="absolute bottom-0 left-0 right-0 h-[2px] bg-[#ef4444]/10"><div className="h-full w-1/4 bg-[#ef4444] shadow-[0_0_8px_rgba(239,68,68,0.5)]" /></div>
            </div>
            <div className="relative flex h-32 flex-col justify-between overflow-hidden rounded-DEFAULT border border-white/5 bg-[#181b23] p-6">
              <div className="flex items-start justify-between"><span className="text-[11px] uppercase tracking-widest text-slate-500">Safe Results</span><span className="material-symbols-outlined text-lg text-[#22c55e]">check_circle</span></div>
              <div className="flex items-baseline gap-2"><span className="text-4xl font-normal tracking-tight text-[#22c55e]">{stats.safe}</span><span className="text-[10px] text-slate-500">TOTAL</span></div>
              <div className="absolute bottom-0 left-0 right-0 h-[2px] bg-[#22c55e]/10"><div className="h-full w-11/12 bg-[#22c55e] shadow-[0_0_8px_rgba(34,197,94,0.5)]" /></div>
            </div>
            <div className="relative flex h-32 flex-col justify-between overflow-hidden rounded-DEFAULT border border-white/5 bg-[#181b23] p-6">
              <div className="flex items-start justify-between"><span className="text-[11px] uppercase tracking-widest text-slate-500">Threat Rate %</span><span className="material-symbols-outlined text-lg text-[#f59e0b]">trending_up</span></div>
              <div className="flex items-baseline gap-2"><span className="text-4xl font-normal tracking-tight text-[#f59e0b]">{stats.threatRate}</span><span className="text-[10px] text-[#f59e0b]">LIVE</span></div>
              <div className="absolute bottom-0 left-0 right-0 h-[2px] bg-[#f59e0b]/10"><div className="h-full w-1/2 bg-[#f59e0b] shadow-[0_0_8px_rgba(245,158,11,0.5)]" /></div>
            </div>
          </div>

          <section className="overflow-hidden rounded-DEFAULT border border-white/5 bg-[#181b23]">
            <div className="flex items-center justify-between border-b border-white/5 bg-[#1d2027] px-8 py-6">
              <span className="text-[11px] font-medium uppercase tracking-widest text-on-surface">Recent Analysis Stream</span>
              <Link to="/history" className="text-[11px] uppercase tracking-widest text-[#00ff87] hover:underline">View All History</Link>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-white/5 text-[10px] uppercase tracking-widest text-slate-500">
                    <th className="px-8 py-4 font-medium">Target Entity</th>
                    <th className="px-6 py-4 font-medium">Type</th>
                    <th className="px-6 py-4 font-medium">Severity</th>
                    <th className="px-6 py-4 font-medium">Risk Score</th>
                    <th className="px-6 py-4 font-medium">Timestamp</th>
                    <th className="px-8 py-4 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="text-sm">
                  {recentScans.length === 0 ? (
                    <tr><td colSpan={6} className="px-8 py-10 text-center text-slate-500">No scans yet.</td></tr>
                  ) : (
                    recentScans.map((scan) => {
                      const icon = scan.target_type === 'email' ? 'mail' : scan.target_type === 'file' ? 'draft' : 'language';
                      return (
                        <tr key={scan.id} className="group cursor-pointer border-b border-white/5 transition-colors hover:bg-white/[0.02]" onClick={() => navigate(`/scan/${scan.id}`)}>
                          <td className="px-8 py-4"><div className="flex items-center gap-3"><div className="flex h-6 w-6 items-center justify-center rounded bg-[#22c55e]/10"><span className="material-symbols-outlined text-[14px] text-[#22c55e]">{icon}</span></div><span className="font-mono text-[13px] text-on-surface truncate max-w-[200px]" title={scan.target}>{scan.target}</span></div></td>
                          <td className="px-6 py-4"><span className="rounded-full border border-white/5 bg-slate-800 px-2.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-300">{scan.target_type || 'Domain'}</span></td>
                          <td className="px-6 py-4"><span className={`rounded-full border px-2.5 py-0.5 text-[10px] font-medium uppercase tracking-wider ${scan.severity === 'SAFE' ? 'border-[#22c55e]/20 bg-[#22c55e]/10 text-[#22c55e]' : scan.severity === 'SUSPICIOUS' ? 'border-[#f59e0b]/20 bg-[#f59e0b]/10 text-[#f59e0b]' : 'border-[#ef4444]/20 bg-[#ef4444]/10 text-[#ef4444]'}`}>{scan.severity}</span></td>
                          <td className="w-32 px-6 py-4"><div className="h-1 w-full overflow-hidden rounded-full bg-white/5"><div className="h-full bg-[#ef4444]" style={{ width: `${Math.max(2, Number(scan.risk_score || 0))}%` }} /></div></td>
                          <td className="px-6 py-4 text-[11px] uppercase text-slate-500">{new Date(scan.scanned_at).toLocaleString()}</td>
                          <td className="px-8 py-4 text-right"><button className="material-symbols-outlined text-slate-500 hover:text-on-surface">open_in_new</button></td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}
