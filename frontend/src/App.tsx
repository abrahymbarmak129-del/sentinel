import { useState } from 'react';
import { AuthProvider, useAuth } from '@/context/AuthContext';
import { AuthPage } from '@/pages/AuthPage';
import { AppShell, type PageId } from '@/components/AppShell';
import { DashboardPage } from '@/pages/DashboardPage';
import { CyberPage } from '@/pages/CyberPage';
import { AiPage } from '@/pages/AiPage';
import { WafPage } from '@/pages/WafPage';
import { AuditLogPage } from '@/pages/AuditLogPage';
import { PhysicalPage } from '@/pages/PhysicalPage';
import { HardDashboardPage } from '@/pages/HardDashboardPage';
import { HardwareThertixPage } from '@/pages/HardwareThertixPage';
import { RadarPage } from '@/pages/RadarPage';
import { TeamsPage } from '@/pages/TeamsPage';
import { DefensePage } from '@/pages/DefensePage';
import { AttackPage } from '@/pages/AttackPage';
import { AlertsPage } from '@/pages/AlertsPage';
import { LoadingState } from '@/components/States';
import { OPEN_ACCESS } from '@/lib/access';

function AppContent() {
  const { session, loading } = useAuth();
  const [page, setPage] = useState<PageId>('dashboard');

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <LoadingState message="Initializing security platform..." />
      </div>
    );
  }

  if (!OPEN_ACCESS && !session) {
    return <AuthPage />;
  }

  return (
    <AppShell currentPage={page} onNavigate={setPage}>
      {page === 'dashboard' && <DashboardPage onNavigate={setPage} />}
      {page === 'cyber' && <CyberPage />}
      {page === 'ai' && <AiPage />}
      {page === 'waf' && <WafPage />}
      {page === 'audit' && <AuditLogPage />}
      {page === 'hardware' && <HardwareThertixPage onNavigate={setPage} />}
      {page === 'radar' && <RadarPage />}
      {page === 'teams' && <TeamsPage />}
      {page === 'hard' && <HardDashboardPage />}
      {page === 'physical' && <PhysicalPage />}
      {page === 'defense' && <DefensePage />}
      {page === 'attacks' && <AttackPage />}
      {page === 'alerts' && <AlertsPage />}
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
}
