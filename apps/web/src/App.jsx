import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from './api';
import { AppContext } from './context';
import { translator, formatNumber } from './i18n';
import { Icon, Loader, ErrorBox } from './ui';
import Overview from './pages/Overview';
import Projects from './pages/Projects';
import Scan from './pages/Scan';
import Findings from './pages/Findings';
import Graph from './pages/Graph';
import Rcca from './pages/Rcca';
import Logs from './pages/Logs';
import Traces from './pages/Traces';
import Repairs from './pages/Repairs';
import Testing from './pages/Testing';
import Reports from './pages/Reports';
import History from './pages/History';
import Settings from './pages/Settings';

const NAV = [
  { id: 'overview', icon: 'overview' },
  { id: 'projects', icon: 'projects' },
  { id: 'scan', icon: 'scan' },
  { id: 'findings', icon: 'findings' },
  { id: 'graph', icon: 'graph' },
  { id: 'rcca', icon: 'rcca' },
  { id: 'logs', icon: 'logs' },
  { id: 'traces', icon: 'traces' },
  { id: 'repairs', icon: 'repairs' },
  { id: 'testing', icon: 'play' },
  { id: 'reports', icon: 'reports' },
  { id: 'history', icon: 'clock' },
  { id: 'settings', icon: 'settings' },
];

const PAGES = { overview: Overview, projects: Projects, scan: Scan, findings: Findings, graph: Graph, rcca: Rcca, logs: Logs, traces: Traces, repairs: Repairs, testing: Testing, reports: Reports, history: History, settings: Settings };

const SIMPLE_PAGES = new Set(['overview', 'projects', 'scan', 'findings', 'repairs', 'reports', 'settings']);

function routeFromHash() {
  const raw = window.location.hash.replace(/^#\/?/, '').split('?')[0];
  return PAGES[raw] ? raw : 'overview';
}

class ErrorBoundary extends React.Component {
  constructor(props) { super(props); this.state = { error: null }; }
  static getDerivedStateFromError(error) { return { error }; }
  render() {
    if (this.state.error) {
      return <div className="page"><ErrorBox error={this.state.error} onRetry={() => { this.setState({ error: null }); window.location.reload(); }} /></div>;
    }
    return this.props.children;
  }
}

export default function App() {
  const [boot, setBoot] = useState({ loading: true, error: null });
  const [health, setHealth] = useState(null);
  const [meta, setMeta] = useState(null);
  const [settings, setSettings] = useState(null);
  const [projects, setProjects] = useState([]);
  const [projectId, setProjectId] = useState(() => localStorage.getItem('roottrace.project') || '');
  const [route, setRoute] = useState(routeFromHash);
  const [lang, setLangState] = useState(() => localStorage.getItem('roottrace.lang') || 'en');
  const [theme, setThemeState] = useState(() => localStorage.getItem('roottrace.theme') || (window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));
  const [toasts, setToasts] = useState([]);
  const toastId = useRef(0);

  const t = useMemo(() => translator(lang), [lang]);
  const simple = settings?.ui_mode !== 'advanced';
  const navItems = simple ? NAV.filter((item) => SIMPLE_PAGES.has(item.id)) : NAV;

  const toast = useCallback((kind, message) => {
    const id = ++toastId.current;
    setToasts((all) => [...all.slice(-4), { id, kind, message }]);
    setTimeout(() => setToasts((all) => all.filter((x) => x.id !== id)), kind === 'error' ? 7000 : 3800);
  }, []);

  const loadProjects = useCallback(async () => {
    const data = await api.listProjects();
    setProjects(data.projects);
    return data.projects;
  }, []);

  const loadCore = useCallback(async () => {
    setBoot({ loading: true, error: null });
    try {
      const [h, m, s, p] = await Promise.all([api.health(), api.meta(), api.settings(), api.listProjects()]);
      setHealth(h);
      setMeta(m);
      setSettings(s.settings);
      setProjects(p.projects);
      if (!localStorage.getItem('roottrace.lang') && s.settings.language) setLangState(s.settings.language);
      if (!localStorage.getItem('roottrace.theme') && s.settings.theme) setThemeState(s.settings.theme);
      const stored = localStorage.getItem('roottrace.project');
      const exists = p.projects.some((x) => x.id === stored);
      if (!exists && p.projects[0]) setProjectId(p.projects[0].id);
      setBoot({ loading: false, error: null });
    } catch (error) {
      setBoot({ loading: false, error });
    }
  }, []);

  useEffect(() => { loadCore(); }, [loadCore]);

  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
    localStorage.setItem('roottrace.lang', lang);
  }, [lang]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('roottrace.theme', theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.dataset.uiMode = simple ? 'simple' : 'advanced';
  }, [simple]);

  useEffect(() => {
    if (projectId) localStorage.setItem('roottrace.project', projectId);
    else localStorage.removeItem('roottrace.project');
  }, [projectId]);

  useEffect(() => {
    document.title = `ROOTTRACE · ${t(`nav.${route}`)}`;
  }, [route, t]);

  const navigate = useCallback((next) => {
    window.location.hash = `#/${next}`;
    setRoute(next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const selectProject = useCallback((id) => {
    setProjectId(id);
    try { localStorage.setItem('roottrace.project', id); } catch {}
  }, []);

  const saveSettings = useCallback(async (patch, { silent = false } = {}) => {
    const data = await api.saveSettings(patch);
    setSettings(data.settings);
    if (!silent) toast('success', t('toast.settings'));
    return data.settings;
  }, [toast, t]);

  const setLang = useCallback(async (next) => {
    setLangState(next);
    try { await api.saveSettings({ language: next }); } catch (e) { toast('error', e.message); }
  }, [toast]);

  const setTheme = useCallback(async (next) => {
    setThemeState(next);
    try { await api.saveSettings({ theme: next }); } catch (e) { toast('error', e.message); }
  }, [toast]);

  const project = useMemo(() => projects.find((p) => p.id === projectId) || null, [projects, projectId]);

  const reloadSettings = useCallback(async () => {
    const data = await api.settings();
    setSettings(data.settings);
    return data.settings;
  }, []);

  const value = useMemo(() => ({
    t, lang, setLang, theme, setTheme, route, navigate,
    projects, project, projectId, selectProject, refreshProjects: loadProjects, setProjects,
    settings, saveSettings, reloadSettings,
    health, meta, refreshHealth: async () => setHealth(await api.health()),
    toast,
  }), [t, lang, setLang, theme, setTheme, route, navigate, projects, project, projectId, selectProject, loadProjects, settings, saveSettings, reloadSettings, health, meta, toast]);

  if (boot.loading && !settings) {
    return (
      <AppContext.Provider value={value}>
        <div className="boot-splash"><div className="brand-mark"><Icon name="rcca" size={26} /></div><div className="brand-name">ROOTTRACE</div><Loader label={t('common.loading')} /></div>
      </AppContext.Provider>
    );
  }
  if (boot.error) {
    return (
      <AppContext.Provider value={value}>
        <div className="boot-splash"><ErrorBox error={boot.error} onRetry={loadCore} /></div>
      </AppContext.Provider>
    );
  }

  const Page = PAGES[route] || Overview;
  const critical = health?.counts?.critical || 0;
  const score = project?.health?.score;

  return (
    <AppContext.Provider value={value}>
      <div className="app-shell">
        <aside className="sidebar">
          <div className="brand">
            <span className="brand-mark"><Icon name="rcca" size={22} /></span>
            <div>
              <div className="brand-name">ROOTTRACE</div>
              <div className="brand-sub">{t('brand.tagline')}</div>
            </div>
          </div>
          <nav className="nav">
            {navItems.map((item) => (
              <button key={item.id} className={`nav-item ${route === item.id ? 'active' : ''}`} onClick={() => navigate(item.id)}>
                <Icon name={item.icon} size={17} />
                <span>{t(`nav.${item.id}`)}</span>
                {item.id === 'findings' && critical > 0 && <span className="nav-badge">{formatNumber(critical, lang)}</span>}
              </button>
            ))}
          </nav>
          <div className="sidebar-foot">
            <div className="privacy-chip"><span className="dot" />{health?.privacy || 'localhost · no telemetry'}</div>
            <div className="version-line">v{health?.version || meta?.version || '1.0.0'} · {health?.platform || ''}</div>
          </div>
        </aside>

        <div className="main">
          <header className="topbar">
            <div className="project-switch">
              <span className="label muted small">{t('common.project')}</span>
              <select value={projectId} onChange={(e) => selectProject(e.target.value)} aria-label={t('common.select_project')}>
                <option value="">{t('common.no_project')}</option>
                {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </div>
            <div className="topbar-spacer" />
            <div className="topbar-actions">
              {project && (
                <span className="health-chip" title={t('overview.health')}>
                  <span className="health-dot" style={{ background: score === undefined || score === null ? 'var(--muted)' : score >= 80 ? 'var(--accent)' : score >= 60 ? 'var(--warning)' : 'var(--danger)' }} />
                  {score ?? '—'} / 100
                </span>
              )}
              {critical > 0 && <span className="badge danger" title={t('overview.critical')}>{critical} {t('severity.critical')}</span>}
              <button
                className="btn ghost sm"
                onClick={() => saveSettings({ ui_mode: simple ? 'advanced' : 'simple' }).then(() => toast('success', t('toast.settings'))).catch((e) => toast('error', e.message))}
                title={simple ? t('ui.switch_advanced') : t('ui.switch_simple')}
              >
                <Icon name="layers" size={15} />{simple ? t('ui.simple') : t('ui.advanced')}
              </button>
              <button className="icon-btn" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} title={t('common.theme')}>
                <Icon name={theme === 'dark' ? 'sun' : 'moon'} size={17} />
              </button>
              <button className="btn ghost sm" onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')} title={t('common.language')}>
                <Icon name="globe" size={15} />{lang === 'ar' ? 'EN' : 'عربي'}
              </button>
              <button className="icon-btn" onClick={() => { loadProjects().catch((e) => toast('error', e.message)); api.health().then(setHealth).catch(() => {}); }} title={t('common.refresh')}>
                <Icon name="refresh" size={16} />
              </button>
            </div>
          </header>

          <main className="page">
            <ErrorBoundary><Page /></ErrorBoundary>
          </main>
        </div>
      </div>

      <div className="toast-stack">
        {toasts.map((x) => (
          <div key={x.id} className={`toast ${x.kind}`}>
            <Icon name={x.kind === 'error' ? 'findings' : x.kind === 'info' ? 'info' : 'check'} size={16} />
            <span>{x.message}</span>
          </div>
        ))}
      </div>
    </AppContext.Provider>
  );
}
