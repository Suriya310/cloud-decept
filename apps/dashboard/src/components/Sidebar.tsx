'use client';

import { useEffect } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { cn } from '@/lib/utils';
import {
  LayoutDashboard,
  Activity,
  Shield,
  Settings,
  BarChart3,
  Terminal,
  ChevronLeft,
  ChevronRight,
  Target,
  KeyRound,
  Grid3X3,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useDashboardStore } from '@/lib/store';
import { useSidebar } from '@/lib/SidebarContext';

interface NavItem {
  name: string;
  href: string;
  icon: any;
  hint?: string;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

// Grouped by task: start at the overview, investigate sessions and sources,
// then context (intelligence and analytics), then configuration.
const navGroups: NavGroup[] = [
  {
    label: 'Overview',
    items: [{ name: 'Command center', href: '/', icon: LayoutDashboard }],
  },
  {
    label: 'Investigate',
    items: [
      { name: 'Sessions', href: '/sessions', icon: Activity, hint: 'Every session, filter and export' },
      { name: 'Source IPs', href: '/attackers', icon: Target, hint: 'Per-source profiles' },
      { name: 'Commands', href: '/commands', icon: Terminal },
      { name: 'Authentication', href: '/auth', icon: KeyRound },
    ],
  },
  {
    label: 'Intelligence',
    items: [
      { name: 'Threat intelligence', href: '/threat-intel', icon: Shield },
      { name: 'MITRE ATT&CK', href: '/mitre', icon: Grid3X3 },
      { name: 'Analytics', href: '/analytics', icon: BarChart3 },
    ],
  },
  {
    label: 'Configure',
    items: [
      { name: 'Deception policy', href: '/adaptations', icon: SlidersHorizontal, hint: 'Policy preview; no live apply' },
      { name: 'Settings & health', href: '/settings', icon: Settings },
    ],
  },
];

function StoreDot({ label, status }: { label: string; status: string }) {
  const ok = status === 'healthy';
  return (
    <div className="flex items-center justify-between" title={`${label}: ${status}`}>
      <span className="text-slate-400">{label}</span>
      <span className={cn('flex items-center gap-1.5', ok ? 'text-slate-300' : 'text-amber-300')}>
        <span className={cn('w-1.5 h-1.5 rounded-full', ok ? 'bg-emerald-500' : status === 'unknown' ? 'bg-slate-500' : 'bg-amber-400')} />
        {ok ? 'healthy' : status}
      </span>
    </div>
  );
}

export function Sidebar() {
  const pathname = usePathname();
  const { collapsed, setCollapsed, mobileOpen, setMobileOpen } = useSidebar();
  const connectionStatus = useDashboardStore((s) => s.connectionStatus);

  // Close the mobile drawer whenever the route changes.
  useEffect(() => {
    setMobileOpen(false);
  }, [pathname, setMobileOpen]);

  // Escape closes the mobile drawer.
  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setMobileOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileOpen, setMobileOpen]);

  // The rail is a desktop-only mode; the mobile drawer always shows labels.
  const rail = collapsed && !mobileOpen;

  return (
    <>
      {/* Mobile backdrop */}
      <div
        className={cn(
          'fixed inset-0 z-40 bg-black/60 lg:hidden transition-opacity',
          mobileOpen ? 'opacity-100' : 'opacity-0 pointer-events-none'
        )}
        onClick={() => setMobileOpen(false)}
        aria-hidden="true"
      />

      <aside
        className={cn(
          'fixed left-0 top-0 z-50 h-full flex flex-col transition-[transform,width] duration-200',
          'bg-[#0a0f1c] border-r border-slate-800',
          // mobile: off-canvas drawer
          'w-72 -translate-x-full',
          mobileOpen && 'translate-x-0',
          // desktop: always visible, full or rail
          'lg:translate-x-0',
          rail ? 'lg:w-16' : 'lg:w-64'
        )}
        aria-label="Main navigation"
      >
        {/* Brand */}
        <div className="flex h-16 items-center justify-between px-4 border-b border-slate-800 flex-shrink-0">
          <Link href="/" className={cn('flex items-center gap-2.5', rail && 'lg:mx-auto')}>
            <div className="flex items-center justify-center w-8 h-8 rounded-lg bg-slate-800 border border-slate-700">
              <Shield className="w-4 h-4 text-cyan-300" />
            </div>
            <div className={cn(rail && 'lg:hidden')}>
              <span className="font-semibold text-sm text-white block leading-tight">CloudDecept</span>
              <span className="text-[11px] text-slate-400 block">Honeypot investigation</span>
            </div>
          </Link>

          {/* desktop collapse */}
          <button
            onClick={() => setCollapsed(true)}
            className={cn('hidden p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800', !rail && 'lg:block')}
            aria-label="Collapse sidebar"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          {/* mobile close */}
          <button
            onClick={() => setMobileOpen(false)}
            className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 px-2.5 py-3 space-y-5 overflow-y-auto scrollbar-thin">
          {navGroups.map((group) => (
            <div key={group.label} className="space-y-0.5">
              <div className={cn('px-3 pb-1 text-[11px] font-medium text-slate-500', rail && 'lg:hidden')}>
                {group.label}
              </div>
              {group.items.map((item) => {
                const isActive = pathname === item.href || (item.href !== '/' && pathname?.startsWith(item.href));
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    aria-current={isActive ? 'page' : undefined}
                    className={cn(
                      'group flex items-center gap-3 px-3 py-2 rounded-md text-[13px] transition-colors',
                      isActive
                        ? 'bg-slate-800 text-white font-medium'
                        : 'text-slate-400 hover:text-white hover:bg-slate-800/60'
                    )}
                    title={rail ? item.name : item.hint}
                  >
                    <item.icon className={cn('w-4 h-4 flex-shrink-0', isActive ? 'text-cyan-300' : 'text-slate-500 group-hover:text-slate-300')} />
                    <span className={cn('flex-1 truncate', rail && 'lg:hidden')}>{item.name}</span>
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Datastore health (from /health, refreshed every 30 s by the header) */}
        <div className={cn('p-3 mx-2.5 mb-2.5 rounded-md border border-slate-800 text-[11px] space-y-1.5 flex-shrink-0', rail && 'lg:hidden')}>
          <div className="text-slate-500 pb-0.5">Datastores</div>
          <StoreDot label="ClickHouse" status={connectionStatus?.clickhouse ?? 'unknown'} />
          <StoreDot label="PostgreSQL" status={connectionStatus?.postgres ?? 'unknown'} />
          <StoreDot label="Redis" status={connectionStatus?.redis ?? 'unknown'} />
        </div>

        {rail && (
          <div className="hidden lg:flex p-2 border-t border-slate-800 justify-center flex-shrink-0">
            <button
              onClick={() => setCollapsed(false)}
              className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800"
              aria-label="Expand sidebar"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        )}
      </aside>
    </>
  );
}
