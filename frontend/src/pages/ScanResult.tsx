import { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { getScan } from '../api/client';

type ScanResultType = {
  id: string;
  target: string;
  target_type?: string;
  risk_score: number;
  severity: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | string;
  scanned_at: string;
  ai_summary?: string;
  verdicts?: Record<string, { verdict: string; detail: string }>;
  iocs?: { ips: string[]; domains: string[]; hashes: string[]; emails?: string[] };
  ioc_sources?: { ips?: Array<{ value: string; source: string }>; domains?: Array<{ value: string; source: string }>; hashes?: Array<{ value: string; source: string }>; emails?: Array<{ value: string; source: string }> };
  mitre_tactics?: Array<{ tactic_id: string; tactic_name: string; tactic_type: string }>;
  recommended_actions?: { immediate?: string[]; short_term?: string[]; compliance?: string[]; meta?: any };
  confidence_score?: number;
  risk_breakdown?: { reputation_score?: number; behavioral_score?: number; network_score?: number; final_weighted_score?: number; sources_used?: number };
  analysis_snapshot?: { risk_score?: number; severity?: string; confidence_score?: number; risk_breakdown?: { reputation_score?: number; behavioral_score?: number; network_score?: number; final_weighted_score?: number; sources_used?: number }; sources_used?: number; provider_status?: Record<string, string> };
  consistency_check?: string;
  consistency_notes?: string;
  provider_status?: Record<string, string>;
  api_correlation?: Array<{ source: string; verdict: string; weight: number; key_finding: string }>;
  analyst_notes?: string;
};

export default function ScanResult() {
  const { id } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const prefetched = location.state?.scanResult as ScanResultType | undefined;
  const [scan, setScan] = useState<ScanResultType | null>(prefetched || null);
  const [error, setError] = useState('');
  const [isRescanning, setIsRescanning] = useState(false);
  const [activeIocTab, setActiveIocTab] = useState<'ips' | 'domains' | 'hashes' | 'emails'>('ips');

  useEffect(() => {
    if (!id) return;
    getScan(id)
      .then((data) => {
        setScan(data);
        // Default active tab based on target type
        if (data.target_type === 'email') setActiveIocTab('emails');
        else if (data.target_type === 'file') setActiveIocTab('hashes');
        else setActiveIocTab('ips');
      })
      .catch(() => setError('Failed to load scan results.'));
  }, [id]);

  const handleRescan = () => {
    if (!scan?.target || scan.target_type === 'file') return; // Cannot rescan file uploads without bytes

    setIsRescanning(true);
    setError('');
    navigate('/scanning', {
      state: {
        mode: 'text',
        target: scan.target,
      },
    });
  };

  const snapshot = scan?.analysis_snapshot || {};
  const canonicalRiskScore = Number(snapshot.risk_score ?? scan?.risk_score ?? 0);
  const canonicalSeverity = String(snapshot.severity ?? scan?.severity ?? 'SAFE');

  const severityColor = useMemo(() => {
    if (!scan) return '#f59e0b';
    if (canonicalSeverity === 'MALICIOUS') return '#ef4444';
    if (canonicalSeverity === 'SUSPICIOUS') return '#f59e0b';
    if (canonicalSeverity === 'SAFE') return '#22c55e';
    return '#64748b'; 
  }, [scan, canonicalSeverity]);

  const handleCopyIocs = () => {
    if (!scan?.iocs) return;
    const items = scan.iocs[activeIocTab] || [];
    if (items.length > 0) {
      navigator.clipboard.writeText(items.join('\n'));
    }
  };

  if (error) {
    return (
      <div className="min-h-screen p-20 text-center text-red-400">
        <p className="mb-4 text-xl">{error}</p>
        <button onClick={() => navigate('/')} className="rounded bg-gray-800 px-6 py-2 text-white">Try Again</button>
      </div>
    );
  }

  if (!scan) {
    return <div className="min-h-screen p-20 text-center text-slate-400">Loading scan data...</div>;
  }

  const verdictEntries = Object.entries(scan.verdicts || {});
  const mitreTactics = scan.mitre_tactics || [];
  const meta = scan.recommended_actions?.meta || {};
  const derivedConfidence = Math.min(100, (verdictEntries.length * 30) + (canonicalRiskScore >= 60 ? 20 : canonicalRiskScore >= 30 ? 10 : 0));
  const confidenceScore = Number(snapshot.confidence_score ?? scan.confidence_score ?? meta.confidence_score ?? derivedConfidence);
  const riskBreakdown = snapshot.risk_breakdown || scan.risk_breakdown || meta.risk_breakdown || {
    reputation_score: canonicalRiskScore,
    behavioral_score: Math.max(0, canonicalRiskScore - 10),
    network_score: Math.max(0, canonicalRiskScore - 5),
    final_weighted_score: canonicalRiskScore,
    sources_used: verdictEntries.length,
  };
  const apiCorrelation: Array<{ source: string; verdict: string; weight: number; key_finding: string }> = scan.api_correlation || meta.api_correlation || verdictEntries.map(([source, verdict]) => ({
    source,
    verdict: verdict.verdict,
    weight: verdictEntries.length ? Math.round(100 / verdictEntries.length) : 0,
    key_finding: verdict.detail,
  }));
  const analystNotes = scan.analyst_notes || meta.analyst_notes || (verdictEntries.some(([, v]) => v.verdict.toLowerCase() === 'clean') && verdictEntries.some(([, v]) => ['malicious', 'suspicious'].includes(v.verdict.toLowerCase()))
    ? 'Provider contradiction detected: at least one source flagged risk while another source reported clean. Treat with caution and re-scan.'
    : 'Signals are internally consistent based on currently available provider data.');
  const providerStatus = scan.provider_status || meta.provider_status || snapshot.provider_status || {};
  const consistencyCheck = scan.consistency_check || meta.consistency_check || 'unknown';
  const consistencyNotes = scan.consistency_notes || meta.consistency_notes || 'No consistency information available.';
  const iocSources = scan.ioc_sources || meta.ioc_sources || { ips: [], domains: [], hashes: [], emails: [] };
  const immediate = scan.recommended_actions?.immediate || [];
  const shortTerm = scan.recommended_actions?.short_term || [];
  const compliance = scan.recommended_actions?.compliance || [];
  
  const iocs = scan.iocs || { ips: [], domains: [], hashes: [], emails: [] };
  const currentIocs = iocs[activeIocTab] || [];
  const currentIocSources = (iocSources?.[activeIocTab] || []) as Array<{ value: string; source: string }>;

  const iocSourceMap = currentIocSources.reduce((acc, item) => {
    const key = item.value;
    if (!acc[key]) acc[key] = [];
    if (!acc[key].includes(item.source)) acc[key].push(item.source);
    return acc;
  }, {} as Record<string, string[]>);

  const summaryText = scan.ai_summary && scan.ai_summary.trim().length > 0
    ? scan.ai_summary
    : [
        `- Executive Verdict: ${canonicalSeverity} (${canonicalRiskScore}/100).`,
        `- Key Risk Indicators: ${verdictEntries.length ? verdictEntries.map(([name, v]) => `${name}=${v.verdict}`).join(', ') : 'No source verdicts were captured.'}`,
        `- Metrics: Risk Score=${canonicalRiskScore} | Confidence=${confidenceScore} | Sources=${verdictEntries.length} | IOCs=${currentIocs.length}`,
        `- Recommended Response: ${immediate[0] || shortTerm[0] || compliance[0] || 'Continue monitoring and rescan periodically.'}`,
      ].join('\n');

  return (
    <div className="min-h-screen overflow-x-hidden text-on-surface selection:bg-[#00ff87] selection:text-[#00210c]">
      <style>{`
        .glow-green { box-shadow: 0 0 20px rgba(0, 255, 135, 0.15); }
        .gradient-border { position: relative; background: #0f1520; border: 1px solid transparent; background-clip: padding-box; }
        .gradient-border::after { position: absolute; top: -1px; bottom: -1px; left: -1px; right: -1px; background: linear-gradient(to right, #00ff87, #3b82f6); content: ''; z-index: -1; border-radius: inherit; opacity: 0.4; }
      `}</style>

      <div className="fixed inset-0 bg-black/70 backdrop-blur-sm" />

      <main className="relative z-10 mx-auto min-h-screen max-w-[1400px] px-6 pb-16 pt-10 lg:px-10">
        <div className="mb-8 flex items-center justify-between rounded-full border border-[#00ff87]/20 bg-[#0f1520]/90 px-5 py-2">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 animate-pulse rounded-full bg-[#00ff87]" />
            <span className="text-[10px] uppercase tracking-[0.2em] text-[#00ff87]">Scan Completed</span>
          </div>
          <button onClick={() => navigate('/')} className="rounded-full border border-[#00ff87]/30 px-4 py-1 text-[10px] uppercase tracking-widest text-[#00ff87] hover:bg-[#00ff87]/10">
            Close
          </button>
        </div>

        <section className="rounded-2xl border border-[#00ff87]/20 bg-[#080b12]/95 p-6 shadow-[0_0_30px_rgba(0,255,135,0.08)] lg:p-10">
        <div className="mb-10">
          <div className="mb-8 flex items-center gap-2">
            <span className="text-[11px] uppercase tracking-widest text-slate-500">Dashboard</span>
            <span className="text-slate-700">/</span>
            <span className="text-[11px] uppercase tracking-widest text-slate-500">Scan Results</span>
            <span className="text-slate-700">/</span>
            <span className="text-[11px] uppercase tracking-widest text-[#00ff87] line-clamp-1 max-w-[300px]">{scan.target}</span>
          </div>
          <div className="flex items-end justify-between">
            <div>
              <h1 className="mono mb-2 text-4xl font-normal tracking-tight text-on-surface truncate max-w-[600px]">{scan.target}</h1>
              <div className="flex items-center gap-4">
                <span className="rounded-full border border-[#00ff87]/20 bg-[#00ff87]/10 px-3 py-1 text-[10px] uppercase tracking-widest text-[#00ff87]">Target: {(scan.target_type || 'domain').toUpperCase()}</span>
                <span className="text-[11px] uppercase tracking-widest text-slate-500">Captured: {new Date(scan.scanned_at).toLocaleString()} UTC</span>
              </div>
            </div>
            {scan.target_type !== 'file' && (
              <button
                onClick={handleRescan}
                disabled={isRescanning}
                className="flex items-center gap-2 rounded-full border border-[#00ff87]/30 px-6 py-2.5 text-[11px] uppercase tracking-widest text-[#00ff87] transition-all hover:bg-[#00ff87]/5 disabled:opacity-60"
              >
                <span className="material-symbols-outlined text-sm">refresh</span>
                {isRescanning ? 'Re-scanning...' : 'Re-scan Target'}
              </button>
            )}
          </div>
        </div>

        <div className="mb-8 grid grid-cols-12 gap-8">
          <div className="relative col-span-12 flex flex-col items-center justify-center overflow-hidden rounded-lg bg-[#181b23] p-10 lg:col-span-12 xl:col-span-5">
            <div className="glow-green absolute left-0 top-0 h-0.5 w-full opacity-40" style={{ backgroundColor: severityColor }} />
            <div className="relative mb-8">
              <svg className="h-64 w-64 -rotate-90 transform">
                <circle className="text-slate-800" cx="128" cy="128" fill="transparent" r="110" stroke="currentColor" strokeWidth="4" />
                <circle cx="128" cy="128" fill="transparent" r="110" stroke={severityColor} strokeDasharray="691" strokeDashoffset={Math.max(0, 691 - (Math.min(100, canonicalRiskScore) / 100) * 691)} strokeWidth="4" />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="mono text-6xl font-normal text-on-surface">{canonicalRiskScore}</span>
                <span className="mt-2 text-[11px] uppercase tracking-[0.2em] text-slate-500">Risk Factor</span>
              </div>
            </div>
            <div className="mb-1 rounded-full px-8 py-3" style={{ backgroundColor: `${severityColor}1a`, border: `1px solid ${severityColor}4d` }}>
              <span className="text-[12px] font-normal uppercase tracking-[0.3em]" style={{ color: severityColor }}>{canonicalSeverity === 'SAFE' ? 'Threat Clear' : canonicalSeverity === 'MALICIOUS' ? 'Threat Suspected' : 'Threat Suspicious'}</span>
            </div>
          </div>

          <div className="col-span-12 grid grid-cols-2 gap-4 md:grid-cols-3 lg:col-span-12 xl:col-span-7">
            {verdictEntries.length === 0 ? (
              <div className="col-span-2 rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-6 text-sm text-slate-500 md:col-span-3">
                No source verdicts were stored for this scan.
              </div>
            ) : verdictEntries.map(([name, verdict]) => {
              const isMal = verdict.verdict.toLowerCase().includes('malicious') || verdict.verdict.toLowerCase().includes('suspicious');
              return (
                <div key={name} className="flex flex-col justify-between rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-6">
                  <div className="mb-4 flex items-start justify-between">
                    <span className="text-[10px] uppercase tracking-widest text-slate-500">{name}</span>
                    <span className={`h-2 w-2 rounded-full ${isMal ? 'bg-[#ef4444]' : 'bg-[#22c55e]'}`} />
                  </div>
                  <div>
                    <div className="mono mb-1 text-2xl text-on-surface uppercase">{verdict.verdict}</div>
                    <div className="text-[10px] uppercase tracking-widest text-slate-500">{verdict.detail}</div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="mb-8 rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-4 text-xs">
          <span className={`mr-2 rounded px-2 py-1 uppercase tracking-wider ${consistencyCheck === 'pass' ? 'bg-[#22c55e]/20 text-[#22c55e]' : 'bg-[#ef4444]/20 text-[#ef4444]'}`}>
            consistency: {consistencyCheck}
          </span>
          <span className="text-slate-400">{consistencyNotes}</span>
        </div>

        <div className="mb-8 grid grid-cols-1 gap-4 md:grid-cols-5">
          <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-4">
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Confidence</div>
            <div className={`mt-2 text-2xl ${confidenceScore < 50 ? 'text-[#f59e0b]' : 'text-[#00ff87]'}`}>{confidenceScore}%</div>
          </div>
          <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-4">
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Reputation</div>
            <div className="mt-2 text-2xl text-on-surface">{Number(riskBreakdown.reputation_score || 0)}</div>
          </div>
          <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-4">
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Behavioral</div>
            <div className="mt-2 text-2xl text-on-surface">{Number(riskBreakdown.behavioral_score || 0)}</div>
          </div>
          <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-4">
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Network</div>
            <div className="mt-2 text-2xl text-on-surface">{Number(riskBreakdown.network_score || 0)}</div>
          </div>
          <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-4">
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Sources Used</div>
            <div className="mt-2 text-2xl text-on-surface">{Number(riskBreakdown.sources_used || verdictEntries.length)}</div>
          </div>
        </div>

        {confidenceScore > 0 && confidenceScore < 50 ? (
          <div className="mb-8 rounded-lg border border-[#f59e0b]/30 bg-[#f59e0b]/10 px-4 py-3 text-sm text-[#fcd34d]">
            Only {confidenceScore}% confidence. Limited source corroboration; treat this verdict with caution.
          </div>
        ) : null}

        <div className="gradient-border mb-8 overflow-hidden rounded-lg p-8 group">
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-[#00ff87]">psychology</span>
              <span className="text-[11px] uppercase tracking-[0.2em] text-[#00ff87]">Tactical Intel Engine</span>
            </div>
          </div>
          <div className="flex items-start gap-4">
            <div className="mt-2 h-2 w-2 shrink-0 animate-pulse rounded-full bg-[#00ff87]" />
            <div className="whitespace-pre-wrap text-sm leading-relaxed text-slate-300">
               {summaryText ? (
                 <div className="ai-summary-content">
                    {summaryText}
                 </div>
               ) : 'AI summary unavailable for this scan.'}
            </div>
          </div>
        </div>

        <div className="mb-8 rounded-lg bg-[#181b23] p-10">
          <div className="mb-6 flex gap-8 border-b border-[#3b4b3d]/20">
            {(['ips', 'domains', 'hashes', 'emails'] as const).map(tab => (
              <button
                key={tab}
                onClick={() => setActiveIocTab(tab)}
                className={`relative pb-4 text-[11px] uppercase tracking-widest transition-colors ${activeIocTab === tab ? 'text-[#00ff87]' : 'text-slate-500 hover:text-slate-300'}`}
              >
                {tab}
                <span className={`ml-2 rounded px-2 py-0.5 text-[9px] ${activeIocTab === tab ? 'bg-[#00ff87]/10 text-[#00ff87]' : 'bg-slate-800 text-slate-400'}`}>
                  {iocs[tab]?.length || 0}
                </span>
                {activeIocTab === tab && <div className="absolute bottom-0 left-0 h-0.5 w-full bg-[#00ff87]" />}
              </button>
            ))}
          </div>
          
          <div className="relative rounded border border-[#3b4b3d]/20 bg-[#0b0e15] p-6 mono text-sm leading-loose">
            <button 
              onClick={handleCopyIocs}
              className="absolute right-4 top-4 text-slate-500 transition-all hover:text-[#00ff87]"
              title="Copy All"
            >
              <span className="material-symbols-outlined text-sm">content_copy</span>
            </button>
            <div className="flex gap-6 overflow-x-auto">
              <div className="select-none text-slate-700">
                {currentIocs.map((_, i) => <div key={i}>{String(i + 1).padStart(2, '0')}</div>)}
              </div>
              <div className="text-slate-400">
                {currentIocs.length === 0 
                  ? `No ${activeIocTab} captured for this scan.` 
                  : currentIocs.map((line, i) => (
                    <div key={i} className="mb-1 break-all">
                      <span>{line}</span>
                      <span className="ml-2 inline-flex gap-1 align-middle">
                        {(iocSourceMap[line] || []).map((src) => (
                          <span key={`${line}-${src}`} className="rounded bg-[#00ff87]/10 px-1.5 py-0.5 text-[9px] uppercase tracking-wider text-[#00ff87]">{src}</span>
                        ))}
                      </span>
                    </div>
                  ))}
              </div>
            </div>
          </div>
        </div>

        <div className="mb-8 rounded-lg bg-[#181b23] p-8">
          <div className="mb-4 text-[11px] uppercase tracking-widest text-[#00ff87]">API Correlation</div>
          {apiCorrelation.length === 0 ? (
            <p className="text-sm text-slate-500">No API correlation data captured for this scan.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-[10px] uppercase tracking-widest text-slate-500">
                  <tr>
                    <th className="pb-3">Source</th>
                    <th className="pb-3">Verdict</th>
                    <th className="pb-3">Weight</th>
                    <th className="pb-3">Key Finding</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#3b4b3d]/20">
                  {apiCorrelation.map((row, idx) => (
                    <tr key={`${row.source}-${idx}`}>
                      <td className="py-3 uppercase text-slate-300">{row.source}</td>
                      <td className="py-3">
                        <span className={`rounded px-2 py-1 text-[10px] uppercase tracking-widest ${String(row.verdict).toLowerCase().includes('malicious') ? 'bg-[#ef4444]/20 text-[#ef4444]' : String(row.verdict).toLowerCase().includes('suspicious') ? 'bg-[#f59e0b]/20 text-[#f59e0b]' : 'bg-[#22c55e]/20 text-[#22c55e]'}`}>
                          {row.verdict}
                        </span>
                      </td>
                      <td className="py-3 text-slate-400">{row.weight}%</td>
                      <td className="py-3 text-slate-400">{row.key_finding}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="mb-8 rounded-lg bg-[#181b23] p-8">
          <div className="mb-4 text-[11px] uppercase tracking-widest text-[#00ff87]">Provider Diagnostics</div>
          {Object.keys(providerStatus).length === 0 ? (
            <p className="text-sm text-slate-500">No provider diagnostics captured for this scan.</p>
          ) : (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
              {Object.entries(providerStatus).map(([name, status]) => (
                <div key={name} className="rounded border border-[#3b4b3d]/20 bg-[#0b0e15] px-3 py-2 text-xs">
                  <span className="uppercase tracking-wider text-slate-400">{name}</span>
                  <div className={`mt-1 ${String(status).startsWith('ok') ? 'text-[#22c55e]' : String(status).startsWith('skipped') ? 'text-[#94a3b8]' : 'text-[#f59e0b]'}`}>{String(status)}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="mb-8 rounded-lg bg-[#181b23] p-8">
          <div className="mb-4 text-[11px] uppercase tracking-widest text-[#00ff87]">MITRE Tactics</div>
          {mitreTactics.length === 0 ? (
            <p className="text-sm text-slate-500">No behavioral data available. Re-scan with richer sandbox/provider coverage to improve ATT&CK mapping.</p>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {mitreTactics.map((tactic, idx) => {
                const mitreLink = tactic.tactic_id && tactic.tactic_id.startsWith('T') 
                  ? `https://attack.mitre.org/techniques/${tactic.tactic_id.split('.')[0]}`
                  : '#';
                  
                return (
                  <a 
                    key={`${tactic.tactic_id}-${idx}`} 
                    href={mitreLink}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="block rounded border border-[#3b4b3d]/20 bg-[#0b0e15] p-4 transition-colors hover:border-[#00ff87]/50 hover:bg-[#00ff87]/5"
                  >
                    <div className="flex items-center justify-between">
                      <div className="mono text-sm text-[#00ff87]">{tactic.tactic_id || 'N/A'}</div>
                      <span className="material-symbols-outlined text-[14px] text-slate-600">open_in_new</span>
                    </div>
                    <div className="mt-1 text-sm text-on-surface">{tactic.tactic_name || 'Unnamed tactic'}</div>
                    <div className="mt-1 text-[10px] uppercase tracking-widest text-slate-500">{tactic.tactic_type || 'unknown'}</div>
                  </a>
                );
              })}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 gap-8 md:grid-cols-3">
          <div className="rounded-lg border-t-4 border-[#ef4444] bg-[#181b23] p-8">
            <div className="mb-4 flex items-center gap-3">
              <span className="h-2 w-2 rounded-full bg-[#ef4444]" />
              <span className="text-[11px] uppercase tracking-widest text-slate-500">Immediate Action</span>
            </div>
            {immediate.length === 0 ? (
              <p className="text-sm text-slate-500">No immediate actions required.</p>
            ) : (
              <ul className="space-y-4">
                {immediate.map((req, i) => (
                  <li key={i} className="flex gap-3 text-sm text-slate-300">
                    <span className="material-symbols-outlined mt-0.5 text-[16px] text-[#ef4444]">priority_high</span>
                    {req}
                  </li>
                ))}
              </ul>
            )}
          </div>
          
          <div className="rounded-lg border-t-4 border-[#f59e0b] bg-[#181b23] p-8">
            <div className="mb-4 flex items-center gap-3">
              <span className="h-2 w-2 rounded-full bg-[#f59e0b]" />
              <span className="text-[11px] uppercase tracking-widest text-slate-500">Short-Term</span>
            </div>
            {shortTerm.length === 0 ? (
              <p className="text-sm text-slate-500">No short-term recommendations.</p>
            ) : (
              <ul className="space-y-4">
                {shortTerm.map((req, i) => (
                  <li key={i} className="flex gap-3 text-sm text-slate-300">
                    <span className="material-symbols-outlined mt-0.5 text-[16px] text-[#f59e0b]">warning</span>
                    {req}
                  </li>
                ))}
              </ul>
            )}
          </div>
          
          <div className="rounded-lg border-t-4 border-[#3b82f6] bg-[#181b23] p-8">
            <div className="mb-4 flex items-center gap-3">
              <span className="h-2 w-2 rounded-full bg-[#3b82f6]" />
              <span className="text-[11px] uppercase tracking-widest text-slate-500">Compliance & Logging</span>
            </div>
            {compliance.length === 0 ? (
              <p className="text-sm text-slate-500">No compliance actions required.</p>
            ) : (
              <ul className="space-y-4">
                {compliance.map((req, i) => (
                  <li key={i} className="flex gap-3 text-sm text-slate-300">
                    <span className="material-symbols-outlined mt-0.5 text-[16px] text-[#3b82f6]">policy</span>
                    {req}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <details className="mt-8 rounded-lg border border-[#3b4b3d]/20 bg-[#181b23] p-6">
          <summary className="cursor-pointer text-[11px] uppercase tracking-widest text-[#00ff87]">Analyst Notes</summary>
          <p className="mt-4 text-sm leading-relaxed text-slate-300">
            {analystNotes || 'No contradictions or caveats were generated for this scan.'}
          </p>
        </details>
        </section>
      </main>
    </div>
  );
}
