import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

type AppTopbarProps = {
  onToggleSidebar: () => void;
  statusText?: string;
  rightInfo?: string;
};

export default function AppTopbar({ onToggleSidebar, statusText, rightInfo }: AppTopbarProps) {
  const { signOut } = useAuth();
  
  return (
    <header className="fixed left-0 right-0 top-0 z-30 flex h-16 items-center justify-between border-b border-[#00ff87]/10 bg-[#080b12]/80 px-6 backdrop-blur-xl lg:px-8">
      <div className="flex items-center gap-5">
        <button onClick={onToggleSidebar} className="flex items-center gap-3 text-left" aria-label="Toggle sidebar">
          <div className="flex h-8 w-8 items-center justify-center rounded-sm bg-[#00ff87]">
            <span className="material-symbols-outlined text-lg text-[#00210c]">shield</span>
          </div>
          <div>
            <h1 className="text-base font-medium leading-none tracking-tight text-[#00ff87]">ThreatShield AI</h1>
            <p className="mt-1 text-[9px] uppercase tracking-widest text-slate-500">Binary Bro's</p>
          </div>
        </button>

        {statusText ? <span className="hidden text-[10px] uppercase tracking-[0.2em] text-slate-500 md:block">{statusText}</span> : null}
      </div>

      <div className="flex items-center gap-4">
        {rightInfo ? <span className="hidden text-[10px] uppercase tracking-widest text-slate-500 md:block">{rightInfo}</span> : null}

        <Link to="/settings" className="flex h-9 w-9 items-center justify-center rounded-full border border-[#00ff87]/20 text-slate-300 transition hover:bg-[#00ff87]/10 hover:text-[#00ff87]" aria-label="Open settings">
          <span className="material-symbols-outlined text-[19px]">settings</span>
        </Link>

        <Link to="/profile" className="flex h-9 w-9 items-center justify-center rounded-full border border-[#00ff87]/20 text-slate-300 transition hover:bg-[#00ff87]/10 hover:text-[#00ff87]" aria-label="Open profile">
          <span className="material-symbols-outlined text-[19px]">account_circle</span>
        </Link>
        <button onClick={signOut} className="flex h-9 w-9 items-center justify-center rounded-full border border-[#00ff87]/20 text-slate-300 transition hover:bg-[#00ff87]/10 hover:text-[#00ff87]" aria-label="Logout">
          <span className="material-symbols-outlined text-[19px]">logout</span>
        </button>
      </div>
    </header>
  );
}
