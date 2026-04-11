import { useEffect, useMemo, useState } from 'react';
import AppSidebar from '../components/AppSidebar';
import AppTopbar from '../components/AppTopbar';
import { useAuth } from '../context/AuthContext';
import { getScanStats } from '../api/client';
import { supabase } from '../lib/supabase';

type ScanStats = {
  total_scans: number;
  malicious_count: number;
  average_risk_score: number;
};

export default function Profile() {
  const { user } = useAuth();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [stats, setStats] = useState<ScanStats | null>(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [statsError, setStatsError] = useState('');

  const [fullName, setFullName] = useState('');
  const [role, setRole] = useState('');
  const [profileStatus, setProfileStatus] = useState('');
  const [isSaving, setIsSaving] = useState(false);
  const [copyStatus, setCopyStatus] = useState('');

  const email = user?.email || 'unknown@example.com';
  const operatorId = user?.id ? `OP-${user.id.slice(0, 8)}` : 'OP-UNKNOWN';

  useEffect(() => {
    const metadata = (user?.user_metadata || {}) as Record<string, unknown>;
    setFullName(typeof metadata.full_name === 'string' ? metadata.full_name : '');
    setRole(typeof metadata.role === 'string' ? metadata.role : '');
  }, [user]);

  useEffect(() => {
    let active = true;

    const loadStats = async () => {
      try {
        setStatsLoading(true);
        setStatsError('');
        const data = await getScanStats();
        if (!active) return;

        setStats({
          total_scans: Number(data?.total_scans || 0),
          malicious_count: Number(data?.malicious_count || 0),
          average_risk_score: Number(data?.average_risk_score || 0),
        });
      } catch (err: any) {
        if (!active) return;
        setStatsError(String(err?.response?.data?.error || err?.message || 'Failed to load stats'));
      } finally {
        if (active) {
          setStatsLoading(false);
        }
      }
    };

    loadStats();
    return () => {
      active = false;
    };
  }, []);

  const trustBadge = useMemo(() => {
    const avgRisk = Number(stats?.average_risk_score || 0);
    if (avgRisk <= 25) return { label: 'Trusted', tone: 'text-[#22c55e] border-[#22c55e]/30 bg-[#22c55e]/10' };
    if (avgRisk <= 60) return { label: 'Monitor', tone: 'text-[#f59e0b] border-[#f59e0b]/30 bg-[#f59e0b]/10' };
    return { label: 'High Risk', tone: 'text-[#ef4444] border-[#ef4444]/30 bg-[#ef4444]/10' };
  }, [stats?.average_risk_score]);

  const handleProfileUpdate = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!user) return;

    setProfileStatus('');
    setIsSaving(true);

    const mergedMetadata = {
      ...(user.user_metadata || {}),
      full_name: fullName.trim(),
      role: role.trim(),
    };

    const { error } = await supabase.auth.updateUser({ data: mergedMetadata });
    setIsSaving(false);

    if (error) {
      setProfileStatus(error.message);
      return;
    }

    setProfileStatus('Profile updated.');
  };

  const handleCopyApiKey = async () => {
    const metadata = (user?.user_metadata || {}) as Record<string, unknown>;
    const key = typeof metadata.api_key === 'string' && metadata.api_key.trim()
      ? metadata.api_key.trim()
      : 'API_KEY_NOT_CONFIGURED';

    try {
      await navigator.clipboard.writeText(key);
      setCopyStatus('API key copied.');
    } catch {
      setCopyStatus('Unable to access clipboard.');
    }
  };

  return (
    <div className="text-on-surface selection:bg-[#00ff87] selection:text-[#00210c]">
      <AppSidebar activePath="/profile" isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <AppTopbar
        onToggleSidebar={() => setSidebarOpen((prev) => !prev)}
        statusText="Operator Profile"
      />

      <main className="mt-16 min-h-screen p-12">
        <div className="max-w-4xl space-y-8">
          <div className="rounded-xl border border-[#3b4b3d]/20 bg-[#181b23] p-8">
          <div className="mb-6 flex items-center gap-4">
            <div className="h-16 w-16 overflow-hidden rounded-full border border-[#00ff87]/20">
              <img className="h-full w-full object-cover" src="https://lh3.googleusercontent.com/aida-public/AB6AXuD2c26LQWU5-PqMGUgmAoKdOmbv9ewpzwhx32s7eb8N0IPt0Zxp_NgFMp4t_p-EFqnBFfh-r66XTPS7YcRWoe7JqpyW7XRkSiCOE04TJOp1sXhdfHGNxKzyE0-B5Y8VXOyV6I8AQZ2cH8Nghioc7_1myX2ZLbJXsX2QwMG6Ej_gON-xNzfk0ftAdIiRjC8GPVqceSDUhT-A2SSrOAkKJQME7REGziCvIGRmaePSSv2gZAkQoY8RgVvnDx3rK4Sveba1mfpA9FWdh8s" alt="Operator" />
            </div>
            <div>
              <h2 className="text-2xl text-on-surface">{fullName || email}</h2>
              <p className="text-xs uppercase tracking-widest text-slate-500">{operatorId}</p>
            </div>
            <span className={`ml-auto rounded-full border px-3 py-1 text-xs uppercase tracking-wider ${trustBadge.tone}`}>
              {trustBadge.label}
            </span>
          </div>

          <div className="mb-6 grid gap-4 md:grid-cols-3">
            <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
              <p className="text-xs uppercase tracking-wider text-slate-500">Total Scans</p>
              <p className="mt-2 text-2xl text-on-surface">{statsLoading ? '...' : stats?.total_scans ?? 0}</p>
            </div>
            <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
              <p className="text-xs uppercase tracking-wider text-slate-500">Malicious Detections</p>
              <p className="mt-2 text-2xl text-on-surface">{statsLoading ? '...' : stats?.malicious_count ?? 0}</p>
            </div>
            <div className="rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-4">
              <p className="text-xs uppercase tracking-wider text-slate-500">Average Risk</p>
              <p className="mt-2 text-2xl text-on-surface">{statsLoading ? '...' : Number(stats?.average_risk_score || 0).toFixed(2)}</p>
            </div>
          </div>

          {statsError && <p className="mb-6 text-sm text-red-400">{statsError}</p>}

          <form onSubmit={handleProfileUpdate} className="space-y-4 rounded-lg border border-[#3b4b3d]/20 bg-[#0b0e15] p-5">
            <h3 className="text-sm uppercase tracking-wider text-slate-400">Update Profile</h3>
            <div className="grid gap-4 md:grid-cols-2">
              <label className="space-y-2">
                <span className="text-xs text-slate-500">Full Name</span>
                <input
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded border border-[#3b4b3d]/30 bg-[#181b23] px-3 py-2 text-sm text-on-surface outline-none focus:border-[#00ff87]/40"
                  placeholder="Your name"
                />
              </label>
              <label className="space-y-2">
                <span className="text-xs text-slate-500">Role</span>
                <input
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full rounded border border-[#3b4b3d]/30 bg-[#181b23] px-3 py-2 text-sm text-on-surface outline-none focus:border-[#00ff87]/40"
                  placeholder="Incident Analyst"
                />
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={isSaving}
                className="rounded bg-[#00ff87] px-4 py-2 text-sm text-[#00210c] disabled:cursor-not-allowed disabled:opacity-70"
              >
                {isSaving ? 'Saving...' : 'Save Profile'}
              </button>
              <button
                type="button"
                onClick={handleCopyApiKey}
                className="rounded border border-[#00ff87]/30 px-4 py-2 text-sm text-[#00ff87]"
              >
                Copy API Key
              </button>
              {profileStatus && <p className="text-sm text-slate-300">{profileStatus}</p>}
              {copyStatus && <p className="text-sm text-slate-400">{copyStatus}</p>}
            </div>
          </form>
          </div>
        </div>
      </main>
    </div>
  );
}
