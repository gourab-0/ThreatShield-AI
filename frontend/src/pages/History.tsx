import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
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
};

export default function History() {
  const navigate = useNavigate();
  const [filter, setFilter] = useState<'ALL' | 'MALICIOUS' | 'SUSPICIOUS' | 'SAFE'>('ALL');
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [statsData, setStatsData] = useState<StatsResponse>({
    total_scans: 0,
    malicious_count: 0,
    suspicious_count: 0,
    safe_count: 0,
    average_risk_score: 0,
  });

  useEffect(() => {
    Promise.all([getRecentScans(200), getScanStats()])
      .then(([rows, stats]) => {
        setScans(rows || []);
        setStatsData(stats);
      })
      .catch(() => {
        setScans([]);
      });
  }, []);

  const filtered = useMemo(() => {
    if (filter === 'ALL') {
      return scans;
    }
    return scans.filter((s) => s.severity === filter);
  }, [filter, scans]);

  const stats = useMemo(() => {
    const total = statsData.total_scans;
    const malicious = statsData.malicious_count;
    const suspicious = statsData.suspicious_count;
    const safeRate = total ? ((statsData.safe_count / total) * 100).toFixed(1) : '0.0';
    return { total, malicious, suspicious, safeRate };
  }, [statsData]);

  return (
    <div className="text-on-surface selection:bg-[#00ff87] selection:text-[#00210c]">
      <AppSidebar activePath="/history" isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <AppTopbar
        onToggleSidebar={() => setSidebarOpen((prev) => !prev)}
        statusText="Network Secure"
        rightInfo={`Average Risk: ${statsData.average_risk_score}`}
      />

      <main className="mt-16 min-h-screen p-12 pb-24">
        <header className="mb-12 pt-8">
          <p className="mb-3 text-[11px] font-medium uppercase tracking-[0.2em] text-[#00ff87]">Historical Analysis</p>
          <h2 className="mb-2 text-4xl font-normal tracking-tight text-on-surface">Scan History</h2>
          <p className="max-w-xl text-sm leading-relaxed text-[#b9cbb9]">Audit trail of all automated and manual system scans with severity filters and drill-down into floating result view.</p>
        </header>

        <div className="mb-12 grid grid-cols-1 gap-6 md:grid-cols-4">
          <div className="relative overflow-hidden rounded-lg border border-[#00ff87]/5 bg-[#181b23] p-6"><div className="absolute left-0 top-0 h-[2px] w-full bg-[#00ff87] opacity-20 blur-[1px]" /><p className="mb-4 text-[10px] uppercase tracking-widest text-slate-500">Total Scans</p><p className="mono text-4xl font-normal text-on-surface">{stats.total}</p></div>
          <div className="rounded-lg border border-[#ef4444]/10 bg-[#181b23] p-6"><p className="mb-4 text-[10px] uppercase tracking-widest text-slate-500">Malicious Found</p><div className="flex items-baseline gap-2"><p className="mono text-4xl font-normal text-[#ef4444]">{stats.malicious}</p></div></div>
          <div className="rounded-lg border border-[#f59e0b]/10 bg-[#181b23] p-6"><p className="mb-4 text-[10px] uppercase tracking-widest text-slate-500">Suspicious</p><p className="mono text-4xl font-normal text-[#f59e0b]">{stats.suspicious}</p></div>
          <div className="rounded-lg border border-[#22c55e]/10 bg-[#181b23] p-6"><p className="mb-4 text-[10px] uppercase tracking-widest text-slate-500">Safe Rate %</p><p className="mono text-4xl font-normal text-[#22c55e]">{stats.safeRate}</p></div>
        </div>

        <div className="mb-8 flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-2 rounded-full border border-[#3b4b3d]/30 bg-[#181b23] p-1">
            {(['ALL', 'MALICIOUS', 'SUSPICIOUS', 'SAFE'] as const).map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`rounded-full px-6 py-2 text-[10px] uppercase tracking-widest ${filter === f ? 'border border-[#00ff87]/20 bg-[#00ff87]/10 text-[#00ff87]' : 'text-slate-500 hover:text-slate-300'}`}
              >
                {f.toLowerCase()}
              </button>
            ))}
          </div>
          <div className="text-[10px] uppercase tracking-widest text-slate-500">Loaded Rows: {scans.length}</div>
        </div>

        <div className="overflow-hidden rounded-xl border border-[#3b4b3d]/20 bg-[#181b23]">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-[#3b4b3d]/20">
                <th className="p-5 text-[10px] font-normal uppercase tracking-widest text-slate-500">Target</th>
                <th className="p-5 text-[10px] font-normal uppercase tracking-widest text-slate-500">Type</th>
                <th className="p-5 text-[10px] font-normal uppercase tracking-widest text-slate-500">Severity</th>
                <th className="p-5 text-[10px] font-normal uppercase tracking-widest text-slate-500">Risk Score</th>
                <th className="p-5 text-[10px] font-normal uppercase tracking-widest text-slate-500">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#3b4b3d]/20 text-sm">
              {filtered.length === 0 ? (
                <tr><td colSpan={5} className="p-8 text-center text-slate-500">No scan history found.</td></tr>
              ) : (
                filtered.map((scan) => (
                  <tr key={scan.id} className="group cursor-pointer transition-colors hover:bg-[#00ff87]/[0.02]" onClick={() => navigate(`/scan/${scan.id}`)}>
                    <td className="p-5"><div className="flex items-center gap-3"><span className="material-symbols-outlined text-slate-500 group-hover:text-[#00ff87]">language</span><span className="mono text-on-surface">{scan.target}</span></div></td>
                    <td className="p-5 text-xs text-slate-400">{(scan.target_type || 'domain').toUpperCase()}</td>
                    <td className="p-5"><span className={`rounded-full border px-3 py-1 text-[9px] uppercase tracking-widest ${scan.severity === 'MALICIOUS' ? 'border-[#ef4444]/20 bg-[#ef4444]/10 text-[#ef4444]' : scan.severity === 'SUSPICIOUS' ? 'border-[#f59e0b]/20 bg-[#f59e0b]/10 text-[#f59e0b]' : 'border-[#22c55e]/20 bg-[#22c55e]/10 text-[#22c55e]'}`}>{scan.severity}</span></td>
                    <td className="p-5"><div className="h-1 w-32 overflow-hidden rounded-full bg-[#32353d]"><div className={`h-full ${scan.severity === 'MALICIOUS' ? 'bg-[#ef4444]' : scan.severity === 'SUSPICIOUS' ? 'bg-[#f59e0b]' : 'bg-[#22c55e]'}`} style={{ width: `${Math.max(2, Number(scan.risk_score || 0))}%` }} /></div></td>
                    <td className="mono p-5 text-xs uppercase text-slate-500">{new Date(scan.scanned_at).toLocaleString()}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </main>
    </div>
  );
}
