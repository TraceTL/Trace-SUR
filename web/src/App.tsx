import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  LayoutDashboard,
  Globe,
  Bot,
  MonitorSmartphone,
  MapPin,
  Link2,
  ScrollText,
  AlertTriangle,
  FileBarChart2,
  ShieldBan,
  Settings,
  RefreshCw,
  Code2,
  LogOut,
  Menu,
  X,
  CheckCircle2,
  AlertCircle,
  Radar,
  LockKeyhole,
  Layers,
  Share2,
} from 'lucide-react';
import { apiFetch, TimePreset, TimeRangeState } from './api';
import { TLLogo } from './components/TLLogo';
import { BlockIPModal, SecurityEventDetailDrawer, SnippetModal } from './components/Modals';
import { PageMotion } from './components/MotionPrimitives';
import { ErrorBoundary } from './components/ErrorBoundary';
import { SiteSelectorDropdown } from './components/SiteSelectorDropdown';
import { LoginPage } from './pages/LoginPage';
import { SetupWizardPage } from './pages/SetupWizardPage';
import { OverviewPage } from './pages/OverviewPage';
import { SitesPage } from './pages/SitesPage';
import { SpidersPage } from './pages/SpidersPage';
import { ReferersPage } from './pages/ReferersPage';
import { ClientsPage } from './pages/ClientsPage';
import { IPsPage } from './pages/IPsPage';
import { URIsPage } from './pages/URIsPage';
import { LogsPage, LogPresetFilter } from './pages/LogsPage';
import { ErrorsPage } from './pages/ErrorsPage';
import { ReportsPage } from './pages/ReportsPage';
import { FirewallPage } from './pages/FirewallPage';
import { SettingsPage } from './pages/SettingsPage';
import { SecurityPage } from './pages/SecurityPage';
import { SSLGuardPage } from './pages/SSLGuardPage';

type NavKey =
  | 'overview'
  | 'sites'
  | 'security'
  | 'sslguard'
  | 'spiders'
  | 'referers'
  | 'clients'
  | 'ips'
  | 'uris'
  | 'logs'
  | 'errors'
  | 'firewall'
  | 'reports'
  | 'settings';

export const App: React.FC = () => {
  const [booting, setBooting] = useState(true);
  const [initialized, setInitialized] = useState(true);
  const [authed, setAuthed] = useState(false);
  const [username, setUsername] = useState('admin');
  const [panelVersion, setPanelVersion] = useState('2.5.0');
  const [baotaInfo, setBaotaInfo] = useState<any>(null);
  const [autoRefreshSec, setAutoRefreshSec] = useState(10);

  const [nav, setNav] = useState<NavKey>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [mobileDrawerOpen, setMobileDrawerOpen] = useState(false);
  const [sites, setSites] = useState<any[]>([]);
  const [siteId, setSiteId] = useState<string>('all');
  const [timeRange, setTimeRange] = useState<TimeRangeState>({ preset: 'today' });
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');
  const [refreshTick, setRefreshTick] = useState(0);

  const [blockModalIP, setBlockModalIP] = useState<string | null>(null);
  const [inspectEventId, setInspectEventId] = useState<number | null>(null);
  const [snippetModal, setSnippetModal] = useState<{ open: boolean; siteId: string; logPath: string }>({
    open: false,
    siteId: 'all',
    logPath: '',
  });
  const [logPreset, setLogPreset] = useState<LogPresetFilter | null>(null);
  const [toast, setToast] = useState<{ msg: string; err?: boolean } | null>(null);

  const notify = (msg: string, err = false) => {
    setToast({ msg, err });
    setTimeout(() => {
      setToast((cur) => (cur?.msg === msg ? null : cur));
    }, 3600);
  };

  const loadBootstrap = async () => {
    try {
      const res = await apiFetch('/api/v1/public/bootstrap');
      setInitialized(res.initialized !== false);
      setAuthed(!!res.authenticated);
      if (res.username) setUsername(res.username);
      if (res.version) setPanelVersion(res.version);
      if (res.baota) setBaotaInfo(res.baota);
      if (typeof res.auto_refresh === 'number') setAutoRefreshSec(res.auto_refresh);
    } catch {
      setAuthed(false);
    } finally {
      setBooting(false);
    }
  };

  const loadSitesList = async () => {
    try {
      const res = await apiFetch<{ items: any[] }>('/api/v1/sites?range=today');
      setSites(res.items || []);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadBootstrap();
    const onUnauth = () => setAuthed(false);
    window.addEventListener('tl-unauthorized', onUnauth);
    return () => window.removeEventListener('tl-unauthorized', onUnauth);
  }, []);

  useEffect(() => {
    if (authed) {
      loadSitesList();
    }
  }, [authed]);

  useEffect(() => {
    if (!authed || autoRefreshSec <= 0) return;
    const id = setInterval(() => {
      setRefreshTick((t) => t + 1);
    }, autoRefreshSec * 1000);
    return () => clearInterval(id);
  }, [authed, autoRefreshSec]);

  if (booting) {
    return (
      <div className="min-h-screen bg-gsurface flex items-center justify-center text-sm text-gmuted">
        正在加载 Trace 网站监控与安全中心...
      </div>
    );
  }

  // Fresh install one-time admin registration wizard (#6)
  if (!initialized) {
    return (
      <SetupWizardPage
        baotaInfo={baotaInfo}
        onCompleted={(u) => {
          setInitialized(true);
          setUsername(u);
          setAuthed(true);
          loadBootstrap();
        }}
      />
    );
  }

  if (!authed) {
    return (
      <LoginPage
        onLoggedIn={(u) => {
          setUsername(u);
          setAuthed(true);
        }}
      />
    );
  }

  const navItems: { key: NavKey; label: string; icon: React.ReactNode; group: string; badge?: string }[] = [
    { key: 'overview', label: '概览大屏', icon: <LayoutDashboard className="w-4 h-4" />, group: '实时报表' },
    { key: 'sites', label: '网站列表', icon: <Globe className="w-4 h-4" />, group: '实时报表' },
    { key: 'security', label: 'CC/DDoS 与攻击地图', icon: <Radar className="w-4 h-4" />, group: '安全态势', badge: 'HOT' },
    { key: 'sslguard', label: '探活 · SSL 与 SSH 防护', icon: <LockKeyhole className="w-4 h-4" />, group: '安全态势' },
    { key: 'firewall', label: 'IP 封禁与白名单', icon: <ShieldBan className="w-4 h-4" />, group: '安全态势' },
    { key: 'spiders', label: '真假蜘蛛统计 (SEO)', icon: <Bot className="w-4 h-4" />, group: '流量画像' },
    { key: 'referers', label: '来路与防盗链分析', icon: <Share2 className="w-4 h-4" />, group: '流量画像' },
    { key: 'clients', label: '客户端统计', icon: <MonitorSmartphone className="w-4 h-4" />, group: '流量画像' },
    { key: 'ips', label: 'IP 与归属地统计', icon: <MapPin className="w-4 h-4" />, group: '流量画像' },
    { key: 'uris', label: 'URL 与耗时统计', icon: <Link2 className="w-4 h-4" />, group: '流量画像' },
    { key: 'logs', label: '网站增强日志', icon: <ScrollText className="w-4 h-4" />, group: '日志与运维' },
    { key: 'errors', label: '错误日志分析', icon: <AlertTriangle className="w-4 h-4" />, group: '日志与运维' },
    { key: 'reports', label: '周报 / 月报 PDF', icon: <FileBarChart2 className="w-4 h-4" />, group: '日志与运维' },
    { key: 'settings', label: '全局策略与告警设置', icon: <Settings className="w-4 h-4" />, group: '日志与运维' },
  ];

  const presets: { key: TimePreset; label: string }[] = [
    { key: 'realtime', label: '实时 1h' },
    { key: 'today', label: '今日' },
    { key: 'yesterday', label: '昨日' },
    { key: '7d', label: '近 7 天' },
    { key: '30d', label: '近 30 天' },
    { key: 'custom', label: '自定义' },
  ];

  const jumpToLogs = (preset: LogPresetFilter) => {
    setLogPreset(preset);
    setNav('logs');
  };

  const handleLogout = async () => {
    await apiFetch('/api/v1/auth/logout', { method: 'POST' });
    setAuthed(false);
  };

  return (
    <div className="min-h-screen bg-gsurface flex flex-col">
      {/* Top App Bar */}
      <header className="sticky top-0 z-30 h-16 bg-white/95 backdrop-blur border-b border-gdivider px-4 lg:px-6 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <motion.button
            whileTap={{ scale: 0.9 }}
            onClick={() => {
              if (typeof window !== 'undefined' && window.innerWidth < 768) {
                setMobileDrawerOpen((o) => !o);
              } else {
                setSidebarOpen((o) => !o);
              }
            }}
            className="p-2 rounded-full hover:bg-gsurface text-gmuted transition shrink-0"
            title="展开/收起导航"
            aria-label="展开或收起导航菜单"
          >
            <Menu className="w-5 h-5" />
          </motion.button>
          <TLLogo />

          {/* Custom Google Material 3 Site Selector Dropdown (#8) */}
          <div className="hidden sm:flex items-center gap-2 ml-2">
            <SiteSelectorDropdown
              sites={sites}
              value={siteId}
              onChange={setSiteId}
              onManageSites={() => setNav('sites')}
            />

            {baotaInfo?.detected && baotaInfo?.compat_enabled ? (
              <button
                type="button"
                onClick={() => setNav('settings')}
                title="已启用宝塔面板共生兼容模式"
                className="hidden xl:inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-ggreen-tint text-ggreen text-[11px] font-semibold hover:opacity-85 transition"
              >
                <Layers className="w-3 h-3" />
                <span>宝塔兼容</span>
              </button>
            ) : (baotaInfo?.nginx_detected || baotaInfo?.apache_detected) ? (
              <button
                type="button"
                onClick={() => setNav('settings')}
                title="原生 Linux Web 服务模式"
                className="hidden xl:inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-gblue-tint text-gblue text-[11px] font-semibold hover:opacity-85 transition"
              >
                <Layers className="w-3 h-3" />
                <span>
                  {[baotaInfo?.nginx_detected ? 'Nginx' : '', baotaInfo?.apache_detected ? 'Apache' : '']
                    .filter(Boolean)
                    .join(' + ')}
                </span>
              </button>
            ) : null}
          </div>
        </div>

        {/* Right Controls with Fluid Sliding Time Range Pill */}
        <div className="flex items-center gap-2.5 overflow-x-auto">
          <div className="hidden md:inline-flex items-center bg-gsurface p-1 rounded-full border border-gdivider relative">
            {presets.map((p) => {
              const active = timeRange.preset === p.key;
              return (
                <button
                  key={p.key}
                  onClick={() => setTimeRange({ preset: p.key })}
                  className={`relative z-10 px-3 py-1 rounded-full text-xs font-medium transition-colors whitespace-nowrap ${
                    active ? 'text-gblue font-semibold' : 'text-gmuted hover:text-gtext'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="top-time-range-pill"
                      transition={{ type: 'spring', stiffness: 460, damping: 34 }}
                      className="absolute inset-0 rounded-full bg-gblue-tint -z-10"
                    />
                  )}
                  {p.label}
                </button>
              );
            })}
          </div>

          {timeRange.preset === 'custom' && (
            <motion.div
              initial={{ opacity: 0, x: 8 }}
              animate={{ opacity: 1, x: 0 }}
              className="hidden xl:flex items-center gap-1.5 text-xs"
            >
              <input
                type="datetime-local"
                value={customStart}
                onChange={(e) => setCustomStart(e.target.value)}
                className="px-2 py-1 border border-gborder rounded-lg text-xs"
              />
              <span className="text-gmuted">至</span>
              <input
                type="datetime-local"
                value={customEnd}
                onChange={(e) => setCustomEnd(e.target.value)}
                className="px-2 py-1 border border-gborder rounded-lg text-xs"
              />
              <button
                onClick={() => {
                  const s = Math.floor(new Date(customStart).getTime() / 1000);
                  const e = Math.floor(new Date(customEnd).getTime() / 1000);
                  if (s > 0 && e >= s) {
                    setTimeRange({ preset: 'custom', start: s, end: e });
                  } else {
                    notify('请选择有效的起止时间', true);
                  }
                }}
                className="g-btn-primary !py-1 !px-3 !text-xs"
              >
                应用
              </button>
            </motion.div>
          )}

          <motion.button
            whileTap={{ scale: 0.96 }}
            onClick={() => setSnippetModal({ open: true, siteId, logPath: '' })}
            title="生成零侵入 Nginx 增强日志配置"
            className="g-btn-secondary !py-1.5 !px-3 !text-xs hidden lg:inline-flex"
          >
            <Code2 className="w-3.5 h-3.5 text-gblue" />
            增强配置
          </motion.button>

          <motion.button
            whileTap={{ rotate: 180, scale: 0.9 }}
            transition={{ duration: 0.25 }}
            onClick={() => setRefreshTick((t) => t + 1)}
            title="立即刷新数据"
            className="p-2 rounded-full hover:bg-gsurface text-gmuted hover:text-gblue transition"
          >
            <RefreshCw className="w-4 h-4" />
          </motion.button>

          <motion.button
            whileTap={{ scale: 0.92 }}
            onClick={handleLogout}
            title={`退出登录 (${username})`}
            className="p-2 rounded-full hover:bg-gsurface text-gmuted hover:text-gred transition"
          >
            <LogOut className="w-4 h-4" />
          </motion.button>
        </div>
      </header>

      {/* Mobile Slide-Over Navigation Drawer (< 768px) */}
      <AnimatePresence>
        {mobileDrawerOpen && (
          <div className="md:hidden fixed inset-0 z-50 flex">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.2 }}
              onClick={() => setMobileDrawerOpen(false)}
              className="fixed inset-0 bg-black/45 backdrop-blur-[2px]"
            />
            <motion.aside
              initial={{ x: -280 }}
              animate={{ x: 0 }}
              exit={{ x: -280 }}
              transition={{ type: 'spring', stiffness: 420, damping: 36 }}
              className="relative z-10 w-[276px] max-w-[82vw] bg-white h-full shadow-2xl flex flex-col justify-between overflow-y-auto"
            >
              <div>
                <div className="h-16 px-4 border-b border-gdivider flex items-center justify-between sticky top-0 bg-white z-10">
                  <TLLogo compact />
                  <button
                    type="button"
                    onClick={() => setMobileDrawerOpen(false)}
                    className="p-2 rounded-full hover:bg-gsurface text-gmuted"
                    aria-label="关闭导航抽屉"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>

                {/* Quick Time Preset Selector on Mobile */}
                <div className="px-4 py-3 border-b border-gdivider bg-gsurface/50">
                  <div className="text-[11px] font-semibold text-gmuted mb-2">统计时间范围</div>
                  <div className="flex flex-wrap gap-1.5">
                    {presets
                      .filter((p) => p.key !== 'custom')
                      .map((p) => (
                        <button
                          key={p.key}
                          type="button"
                          onClick={() => {
                            setTimeRange({ preset: p.key });
                            setMobileDrawerOpen(false);
                          }}
                          className={`px-2.5 py-1 rounded-full text-xs font-medium transition ${
                            timeRange.preset === p.key
                              ? 'bg-gblue text-white'
                              : 'bg-white border border-gdivider text-gmuted'
                          }`}
                        >
                          {p.label}
                        </button>
                      ))}
                  </div>
                </div>

                <nav className="py-4 pr-3 space-y-4">
                  {['实时报表', '安全态势', '流量画像', '日志与运维'].map((grp) => (
                    <div key={grp}>
                      <div className="px-5 mb-1.5 text-[11px] font-semibold tracking-wider text-gmuted uppercase">
                        {grp}
                      </div>
                      <div className="space-y-0.5">
                        {navItems
                          .filter((i) => i.group === grp)
                          .map((item) => {
                            const active = nav === item.key;
                            return (
                              <button
                                key={item.key}
                                type="button"
                                onClick={() => {
                                  setNav(item.key);
                                  setMobileDrawerOpen(false);
                                }}
                                className={`w-full flex items-center justify-between pl-5 pr-3 py-2.5 rounded-r-full text-[13px] transition-colors ${
                                  active
                                    ? 'bg-gblue-tint text-gblue font-semibold'
                                    : 'text-gmuted hover:bg-gsurface hover:text-gtext font-medium'
                                }`}
                              >
                                <span className="flex items-center gap-3">
                                  {item.icon}
                                  <span>{item.label}</span>
                                </span>
                                {item.badge && (
                                  <span className="px-1.5 py-0.5 rounded-full bg-gred-tint text-gred text-[9px] font-bold">
                                    {item.badge}
                                  </span>
                                )}
                              </button>
                            );
                          })}
                      </div>
                    </div>
                  ))}
                </nav>
              </div>

              <div className="px-5 py-4 border-t border-gdivider text-[11px] text-gmuted space-y-1 bg-gsurface/50">
                <div className="font-semibold text-gtext">Trace Engine v{panelVersion}</div>
                <div>当前管理员: {username}</div>
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Workspace */}
      <div className="flex-1 flex">
        <AnimatePresence initial={false}>
          {sidebarOpen && (
            <motion.aside
              initial={{ width: 0, opacity: 0 }}
              animate={{ width: 232, opacity: 1 }}
              exit={{ width: 0, opacity: 0 }}
              transition={{ duration: 0.22, ease: [0.2, 0, 0, 1] }}
              className="shrink-0 bg-gsurface border-r border-gdivider py-4 pr-3 hidden md:flex flex-col justify-between select-none overflow-hidden"
            >
              <nav className="space-y-4 w-[220px]">
                {['实时报表', '安全态势', '流量画像', '日志与运维'].map((grp) => (
                  <div key={grp}>
                    <div className="px-5 mb-1.5 text-[11px] font-semibold tracking-wider text-gmuted uppercase">
                      {grp}
                    </div>
                    <div className="space-y-0.5">
                      {navItems
                        .filter((i) => i.group === grp)
                        .map((item) => {
                          const active = nav === item.key;
                          return (
                            <button
                              key={item.key}
                              onClick={() => setNav(item.key)}
                              className={`relative w-full flex items-center justify-between pl-5 pr-3 py-2 rounded-r-full text-[13px] transition-colors z-10 ${
                                active
                                  ? 'text-gblue font-semibold'
                                  : 'text-gmuted hover:bg-gray-200/45 hover:text-gtext font-medium'
                              }`}
                            >
                              {active && (
                                <motion.span
                                  layoutId="sidebar-active-pill"
                                  transition={{ type: 'spring', stiffness: 460, damping: 36 }}
                                  className="absolute inset-0 rounded-r-full bg-gblue-tint -z-10"
                                />
                              )}
                              <span className="flex items-center gap-3">
                                {item.icon}
                                <span className="whitespace-nowrap">{item.label}</span>
                              </span>
                              {item.badge && (
                                <span className="px-1.5 py-0.5 rounded-full bg-gred-tint text-gred text-[9px] font-bold">
                                  {item.badge}
                                </span>
                              )}
                            </button>
                          );
                        })}
                    </div>
                  </div>
                ))}
              </nav>

              <div className="px-5 pt-4 border-t border-gdivider text-[11px] text-gmuted space-y-1 w-[220px]">
                <div className="font-semibold text-gtext">Trace Engine v{panelVersion}</div>
                <div>自动刷新: {autoRefreshSec > 0 ? `每 ${autoRefreshSec} 秒` : '已关闭'}</div>
              </div>
            </motion.aside>
          )}
        </AnimatePresence>

        <main className="flex-1 min-w-0 p-4 lg:p-6 max-w-[1600px] mx-auto w-full">
          {/* Mobile Site Selector + Nav */}
          <div className="sm:hidden mb-3">
            <SiteSelectorDropdown
              sites={sites}
              value={siteId}
              onChange={setSiteId}
              onManageSites={() => setNav('sites')}
            />
          </div>

          <div className="md:hidden flex items-center gap-1.5 overflow-x-auto pb-3 mb-3 border-b border-gdivider">
            {navItems.map((item) => (
              <button
                key={item.key}
                onClick={() => setNav(item.key)}
                className={`px-3 py-1.5 rounded-full text-xs whitespace-nowrap inline-flex items-center gap-1.5 transition ${
                  nav === item.key ? 'bg-gblue text-white font-medium' : 'bg-white border border-gdivider text-gmuted'
                }`}
              >
                {item.icon}
                {item.label}
              </button>
            ))}
          </div>

          <ErrorBoundary resetKey={nav}>
            <PageMotion pageKey={nav}>
              {nav === 'overview' && (
                <OverviewPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  sitesCount={sites.length}
                  onNavigate={(p) => setNav(p as NavKey)}
                  onReloadSites={() => {
                    loadSitesList();
                    setRefreshTick((t) => t + 1);
                  }}
                  notify={notify}
                />
              )}

              {nav === 'sites' && (
                <SitesPage
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onSelectSiteAndView={(id) => {
                    setSiteId(id);
                    setNav('overview');
                  }}
                  onOpenSnippet={(sid, lp) => setSnippetModal({ open: true, siteId: sid, logPath: lp })}
                  onSitesChanged={loadSitesList}
                  notify={notify}
                />
              )}

              {nav === 'security' && (
                <SecurityPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onBlockIP={(ip) => setBlockModalIP(ip)}
                  onInspectEvent={(id) => setInspectEventId(id)}
                  notify={notify}
                />
              )}

              {nav === 'sslguard' && (
                <SSLGuardPage
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onBlockIP={(ip) => setBlockModalIP(ip)}
                  onInspectEvent={(id) => setInspectEventId(id)}
                  notify={notify}
                />
              )}

              {nav === 'spiders' && (
                <SpidersPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onJumpLogs={jumpToLogs}
                  onBlockIP={(ip) => setBlockModalIP(ip)}
                  notify={notify}
                />
              )}

              {nav === 'referers' && (
                <ReferersPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onJumpLogs={jumpToLogs}
                  notify={notify}
                />
              )}

              {nav === 'clients' && (
                <ClientsPage siteId={siteId} timeRange={timeRange} refreshTick={refreshTick} notify={notify} />
              )}

              {nav === 'ips' && (
                <IPsPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onBlockIP={(ip) => setBlockModalIP(ip)}
                  onJumpLogs={jumpToLogs}
                  notify={notify}
                />
              )}

              {nav === 'uris' && (
                <URIsPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onJumpLogs={jumpToLogs}
                  notify={notify}
                />
              )}

              {nav === 'logs' && (
                <LogsPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  presetFilter={logPreset}
                  onClearPreset={() => setLogPreset(null)}
                  onBlockIP={(ip) => setBlockModalIP(ip)}
                  notify={notify}
                />
              )}

              {nav === 'errors' && (
                <ErrorsPage
                  siteId={siteId}
                  timeRange={timeRange}
                  refreshTick={refreshTick}
                  onBlockIP={(ip) => setBlockModalIP(ip)}
                  onJumpLogs={jumpToLogs}
                  notify={notify}
                />
              )}

              {nav === 'reports' && <ReportsPage siteId={siteId} notify={notify} />}

              {nav === 'firewall' && (
                <FirewallPage
                  onOpenBlockModal={(ip) => setBlockModalIP(ip)}
                  refreshTick={refreshTick}
                  notify={notify}
                />
              )}

              {nav === 'settings' && (
                <SettingsPage
                  onSettingsUpdated={() => {
                    loadBootstrap();
                    loadSitesList();
                    setRefreshTick((t) => t + 1);
                  }}
                  notify={notify}
                />
              )}
            </PageMotion>
          </ErrorBoundary>
        </main>
      </div>

      {/* Global Modals & Drawers */}
      <BlockIPModal
        ip={blockModalIP}
        siteId={siteId}
        onClose={() => setBlockModalIP(null)}
        onSuccess={() => setRefreshTick((t) => t + 1)}
        notify={notify}
      />

      <SecurityEventDetailDrawer
        eventId={inspectEventId}
        onClose={() => setInspectEventId(null)}
        onBlockIP={(ip) => setBlockModalIP(ip)}
        onChanged={() => setRefreshTick((t) => t + 1)}
        notify={notify}
      />

      <SnippetModal
        open={snippetModal.open}
        siteId={snippetModal.siteId}
        logPath={snippetModal.logPath}
        onClose={() => setSnippetModal({ ...snippetModal, open: false })}
      />

      {/* Animated Material Toast */}
      <AnimatePresence>
        {toast && (
          <motion.div
            initial={{ opacity: 0, y: 20, scale: 0.95 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 12, scale: 0.96 }}
            transition={{ type: 'spring', stiffness: 450, damping: 32 }}
            className="fixed bottom-5 right-5 z-50 flex items-center gap-2.5 px-4 py-3 rounded-xl shadow-lg border text-xs font-medium bg-[#202124] text-white border-gray-700 max-w-md"
          >
            {toast.err ? (
              <AlertCircle className="w-4 h-4 text-[#F28B82] shrink-0" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-[#81C995] shrink-0" />
            )}
            <span>{toast.msg}</span>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};
