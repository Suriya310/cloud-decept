'use client';

import { ReactNode } from 'react';
import { usePathname } from 'next/navigation';
import { Sidebar } from '@/components/Sidebar';
import { ContentShell } from '@/components/ContentShell';
import { SidebarProvider } from '@/lib/SidebarContext';
import { AuthProvider } from '@/lib/AuthContext';

/** The sign-in page renders without navigation; every other page gets the sidebar, header and auth context. */
export function AppChrome({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  if (pathname === '/login') return <>{children}</>;
  return (
    <AuthProvider>
      <SidebarProvider>
        <Sidebar />
        <ContentShell>{children}</ContentShell>
      </SidebarProvider>
    </AuthProvider>
  );
}
