import { Sidebar } from '@/components/Sidebar';
import { ContentShell } from '@/components/ContentShell';
import { SidebarProvider } from '@/lib/SidebarContext';
import '@/app/globals.css';

export const metadata = {
  title: 'CloudDecept | Honeypot Investigation',
  description: 'Recorded honeypot sessions, source profiles, commands and case files.',
};

export default function DashboardLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#070b14] text-slate-100 selection:bg-cyan-500/30">
        <SidebarProvider>
          <Sidebar />
          <ContentShell>{children}</ContentShell>
        </SidebarProvider>
      </body>
    </html>
  );
}
