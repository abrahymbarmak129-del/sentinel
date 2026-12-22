import { useState, type ReactNode } from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  Brain,
  Flame,
  Cpu,
  Bell,
  LogOut,
  Menu,
  X,
  ChevronDown,
  ShieldCheck,
  ScrollText,
  Crosshair,
  Activity,
  Boxes,
  Radar,
  Swords,
} from 'lucide-react';
import { Logo } from '@/components/Logo';
import { PlatformModeBanner } from '@/components/PlatformModeBanner';
import { useStationEvents } from '@/hooks/useData';
import { useStationAutoClassify } from '@/hooks/useStationAutoClassify';
import { useAuth } from '@/context/AuthContext';
import { OPEN_ACCESS } from '@/lib/access';

export type PageId =
  | 'dashboard'
  | 'cyber'
  | 'ai'
  | 'waf'
  | 'audit'
  | 'hard'
  | 'hardware'
  | 'radar'
  | 'teams'
  | 'physical'
  | 'alerts'
  | 'defense'
  | 'attacks';

interface NavItem {
  id: PageId;
  label: string;
  icon: ReactNode;
  description: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={18} />, description: 'Overview' },
  { id: 'cyber', label: 'Cyber Monitoring', icon: <ShieldAlert size={18} />, description: 'Threats & events' },
  { id: 'ai', label: 'AI Analysis', icon: <Brain size={18} />, description: 'Model & agent' },
  { id: 'waf', label: 'WAF Protection', icon: <Flame size={18} />, description: 'Web firewall' },
  { id: 'audit', label: 'Audit Log', icon: <ScrollText size={18} />, description: 'Every verdict, in order' },
  { id: 'hardware', label: 'Hardware Thertix', icon: <Boxes size={18} />, description: 'Stations & tracked objects' },
  { id: 'radar', label: 'Radar Thertix', icon: <Radar size={18} />, description: 'Presence on the safe' },
  { id: 'teams', label: 'Red / Blue Team', icon: <Swords size={18} />, description: 'Two sides, one exchange' },
  { id: 'hard', label: 'Hard Dashboard', icon: <Activity size={18} />, description: 'Three stations, one chain' },
  { id: 'physical', label: 'Physical Security', icon: <Cpu size={18} />, description: 'ESP32 devices' },
  { id: 'defense', label: 'Defense Control', icon: <ShieldCheck size={18} />, description: 'Modes & gateway' },
  { id: 'attacks', label: 'Attack Simulator', icon: <Crosshair size={18} />, description: 'Fire real payloads' },
  { id: 'alerts', label: 'Alerts', icon: <Bell size={18} />, description: 'Notifications' },
];

interface AppShellProps {
  currentPage: PageId;
  onNavigate: (page: PageId) => void;
  children: ReactNode;
}

export function AppShell({ currentPage, onNavigate, children }: AppShellProps) {
  const { profile, signOut } = useAuth();
  // Any station event that arrives without a classification gets one while the
  // dashboard is open, on every page, not only on Physical Security.
  const { data: shellStationEvents } = useStationEvents(12);
  useStationAutoClassify(shellStationEvents);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const currentNav = NAV_ITEMS.find((n) => n.id === currentPage);

  function handleNav(page: PageId) {
    onNavigate(page);
    setMobileOpen(false);
  }

  return (
    <div className="min-h-screen flex">
      {/* Sidebar — desktop */}
      <aside className="hidden lg:flex w-64 flex-col border-r border-border-subtle bg-surface/50 backdrop-blur-sm fixed inset-y-0 z-30">
        <div className="p-5 border-b border-border-subtle">
          <Logo />
        </div>
        <nav className="flex-1 p-3 flex flex-col gap-1 overflow-y-auto">
          <div className="px-3 py-2 text-[10px] font-semibold text-[#5a6a82] uppercase tracking-widest">
            Operations
          </div>
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${currentPage === item.id ? 'active' : ''}`}
              onClick={() => handleNav(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>
        <div className="p-3 border-t border-border-subtle space-y-2">
          <div className="rounded-lg bg-base/60 p-3 text-xs text-[#5a6a82]">
            <div className="flex items-center gap-2 mb-1">
              <span className="w-2 h-2 rounded-full bg-success glow-dot animate-pulse-slow" />
              <span className="text-[#8b9bb4] font-medium">System online</span>
            </div>
            <p>All monitoring services operational</p>
          </div>
        </div>
      </aside>

      {/* Mobile sidebar overlay */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50">
          <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setMobileOpen(false)} />
          <aside className="absolute left-0 inset-y-0 w-64 bg-surface border-r border-border-subtle flex flex-col animate-slide-right">
            <div className="p-5 border-b border-border-subtle flex items-center justify-between">
              <Logo />
              <button onClick={() => setMobileOpen(false)} className="text-[#8b9bb4] hover:text-[#e6edf5]">
                <X size={20} />
              </button>
            </div>
            <nav className="flex-1 p-3 flex flex-col gap-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => (
                <button
                  key={item.id}
                  className={`nav-item ${currentPage === item.id ? 'active' : ''}`}
                  onClick={() => handleNav(item.id)}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main content */}
      <div className="flex-1 lg:ml-64 flex flex-col min-w-0">
        {/* Topbar */}
        <header className="sticky top-0 z-20 border-b border-border-subtle bg-base/80 backdrop-blur-md">
          <div className="flex items-center justify-between px-4 lg:px-6 h-16">
            <div className="flex items-center gap-3">
              <button
                className="lg:hidden text-[#8b9bb4] hover:text-[#e6edf5]"
                onClick={() => setMobileOpen(true)}
              >
                <Menu size={22} />
              </button>
              <div className="flex items-center gap-2">
                {currentNav?.icon}
                <div className="flex flex-col">
                  <span className="text-sm font-semibold text-[#e6edf5]">{currentNav?.label}</span>
                  <span className="text-[10px] text-[#5a6a82]">{currentNav?.description}</span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-success/10 border border-success/20">
                <span className="w-2 h-2 rounded-full bg-success glow-dot animate-pulse-slow" />
                <span className="text-xs font-medium text-success">Live</span>
              </div>

              <div className="relative">
                <button
                  onClick={() => setProfileOpen(!profileOpen)}
                  className="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-white/5 transition-colors"
                >
                  <div className="w-8 h-8 rounded-full bg-gradient-to-br from-primary to-accent-teal flex items-center justify-center text-[#001018] font-bold text-sm">
                    {profile?.email?.[0]?.toUpperCase() ?? 'A'}
                  </div>
                  <div className="hidden sm:flex flex-col items-start">
                    <span className="text-xs font-medium text-[#e6edf5]">{profile?.full_name || 'Admin'}</span>
                    <span className="text-[10px] text-[#5a6a82] capitalize">{profile?.role}</span>
                  </div>
                  <ChevronDown size={14} className="text-[#5a6a82]" />
                </button>
                {profileOpen && (
                  <div className="absolute right-0 mt-2 w-56 card p-2 z-50 animate-fade-in">
                    <div className="px-3 py-2 border-b border-border-subtle">
                      <p className="text-sm font-medium text-[#e6edf5]">{profile?.full_name || 'Administrator'}</p>
                      <p className="text-xs text-[#5a6a82]">{profile?.email}</p>
                    </div>
                    {OPEN_ACCESS ? (
                      <p className="px-3 py-2 text-xs text-[#5a6a82]">
                        Open access: no account, no password.
                      </p>
                    ) : (
                      <button
                        onClick={() => {
                          setProfileOpen(false);
                          signOut();
                        }}
                        className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm text-[#8b9bb4] hover:text-error hover:bg-error/10 transition-colors"
                      >
                        <LogOut size={16} />
                        Sign out
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </header>

        {/* Page content */}
        <main className="flex-1 p-4 lg:p-6 overflow-x-hidden">
          <div className="max-w-7xl mx-auto animate-fade-in">
            <PlatformModeBanner />
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
