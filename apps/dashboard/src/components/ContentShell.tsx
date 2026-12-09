'use client';

import { ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { useSidebar } from '@/lib/SidebarContext';
import { Header } from '@/components/Header';

/** Main column: its left margin follows the desktop sidebar width (full or rail). */
export function ContentShell({ children }: { children: ReactNode }) {
  const { collapsed } = useSidebar();
  return (
    <div className={cn('flex flex-col min-h-screen transition-[margin] duration-200', collapsed ? 'lg:ml-16' : 'lg:ml-64')}>
      <Header />
      <main className="flex-1 pt-20 pb-10 px-4 sm:px-6 lg:px-8 max-w-[1920px] w-full mx-auto min-w-0">
        {children}
      </main>
    </div>
  );
}
