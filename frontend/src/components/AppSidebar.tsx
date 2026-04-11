import { useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

type SidebarItem = {
  label: string;
  icon: string;
  to: string;
};

const ITEMS: SidebarItem[] = [
  { label: 'Dashboard', icon: 'dashboard', to: '/' },
  { label: 'Scan History', icon: 'history', to: '/history' },
  { label: 'Settings', icon: 'settings', to: '/settings' },
  { label: 'Profile', icon: 'account_circle', to: '/profile' },
];

type AppSidebarProps = {
  activePath: string;
  isOpen: boolean;
  onClose: () => void;
};

export default function AppSidebar({ activePath, isOpen, onClose }: AppSidebarProps) {
  const { signOut } = useAuth();
  const panelRef = useRef<HTMLElement | null>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!isOpen) {
      return;
    }

    lastFocusedRef.current = document.activeElement as HTMLElement | null;
    document.body.style.overflow = 'hidden';

    const focusable = panelRef.current?.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    if (focusable && focusable.length > 0) {
      focusable[0].focus();
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (!isOpen) {
        return;
      }

      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }

      if (event.key !== 'Tab') {
        return;
      }

      const items = panelRef.current?.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])'
      );
      if (!items || items.length === 0) {
        return;
      }

      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement as HTMLElement | null;

      if (event.shiftKey && active === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);

    return () => {
      document.body.style.overflow = '';
      document.removeEventListener('keydown', handleKeyDown);
      if (lastFocusedRef.current) {
        lastFocusedRef.current.focus();
      }
    };
  }, [isOpen, onClose]);

  return (
    <>
      {isOpen ? (
        <button
          aria-label="Close sidebar"
          onClick={onClose}
          className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[1px]"
        />
      ) : null}

      <aside ref={panelRef} className={`fixed left-0 top-0 z-50 flex h-full w-64 flex-col border-r border-[#00ff87]/10 bg-[#080b12] font-['Inter'] text-sm font-normal tracking-normal transition-transform duration-300 ${isOpen ? 'translate-x-0' : '-translate-x-full'}`}>
        <div className="flex items-center justify-between gap-3 p-8">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-sm bg-[#00ff87]">
              <span className="material-symbols-outlined text-lg text-[#00210c]">shield</span>
            </div>
            <div>
              <h1 className="text-xl font-medium leading-none tracking-tight text-[#00ff87]">ThreatShield AI</h1>
              <p className="mt-1 text-[10px] uppercase tracking-widest text-slate-500">The Obsidian Sentinel</p>
            </div>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-[#00ff87]" aria-label="Close sidebar panel">
            <span className="material-symbols-outlined text-lg">close</span>
          </button>
        </div>

        <nav className="mt-4 flex-1 space-y-1 px-4">
          {ITEMS.map((item) => {
            const isActive = activePath === item.to;

            return (
              <Link
                key={item.to}
                to={item.to}
                onClick={onClose}
                className={`flex items-center gap-3 px-4 py-3 text-sm lowercase transition-colors ${
                  isActive
                    ? 'border-l-2 border-[#00ff87] bg-[#00ff87]/5 text-[#00ff87]'
                    : 'text-slate-400 hover:bg-[#00ff87]/5 hover:text-[#00ff87]/80'
                }`}
              >
                <span className="material-symbols-outlined">{item.icon}</span>
                <span>{item.label}</span>
              </Link>
            );
          })}
          
          <button
            onClick={() => {
              onClose();
              signOut();
            }}
            className="flex w-full items-center gap-3 px-4 py-3 text-sm lowercase transition-colors text-slate-400 hover:bg-[#00ff87]/5 hover:text-[#00ff87]/80"
          >
            <span className="material-symbols-outlined">logout</span>
            <span>logout</span>
          </button>
        </nav>
      </aside>
    </>
  );
}
