import { useEffect, useMemo, useRef, useState } from 'react';
import { useApp } from './context';
import { formatDate, formatNumber } from './i18n';

const ICONS = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></>,
  projects: <><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z" /></>,
  scan: <><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /><path d="M11 7v8M7 11h8" /></>,
  findings: <><path d="M12 3 2.8 19a1.5 1.5 0 0 0 1.3 2.2h15.8A1.5 1.5 0 0 0 21.2 19Z" /><path d="M12 9v5M12 17.5v.01" /></>,
  graph: <><circle cx="5" cy="6" r="2.4" /><circle cx="19" cy="6" r="2.4" /><circle cx="12" cy="18" r="2.4" /><path d="m7.2 7.2 3.6 8.7M16.8 7.2l-3.6 8.7M7.4 6h9.2" /></>,
  rcca: <><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="4.5" /><circle cx="12" cy="12" r="1" /><path d="M12 3v2M12 19v2M3 12h2M19 12h2" /></>,
  logs: <><path d="M5 3h10l4 4v14H5Z" /><path d="M15 3v4h4M8 12h8M8 16h6M8 8h3" /></>,
  traces: <><path d="M3 12h4l3-7 4 14 3-7h4" /></>,
  repairs: <><path d="M14.5 6.5a4.5 4.5 0 0 0-6 6L3 18l3 3 5.5-5.5a4.5 4.5 0 0 0 6-6L14 13l-3-3Z" /></>,
  reports: <><path d="M4 20V10M10 20V4M16 20v-7M22 20H2" /></>,
  settings: <><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06-2.83 2.83-.06-.06a1.7 1.7 0 0 0-1.87-.34 1.7 1.7 0 0 0-1 1.55V21h-4v-.09A1.7 1.7 0 0 0 9 19.36a1.7 1.7 0 0 0-1.87.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.64 15a1.7 1.7 0 0 0-1.55-1H3v-4h.09A1.7 1.7 0 0 0 4.64 9a1.7 1.7 0 0 0-.34-1.87l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 9 4.64a1.7 1.7 0 0 0 1-1.55V3h4v.09A1.7 1.7 0 0 0 15 4.64a1.7 1.7 0 0 0 1.87-.34l.06-.06 2.83 2.83-.06.06A1.7 1.7 0 0 0 19.36 9c.14.6.66 1.04 1.28 1H21v4h-.09a1.7 1.7 0 0 0-1.51 1Z" /></>,
  sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></>,
  moon: <><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z" /></>,
  globe: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3Z" /></>,
  chevron: <><path d="m6 9 6 6 6-6" /></>,
  close: <><path d="m6 6 12 12M18 6 6 18" /></>,
  search: <><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></>,
  check: <><path d="m4 12.5 5 5L20 6.5" /></>,
  play: <><path d="M7 4.5v15l13-7.5Z" /></>,
  refresh: <><path d="M20 11a8 8 0 1 0-.6 4M20 5v6h-6" /></>,
  download: <><path d="M12 3v12M7 10l5 5 5-5M4 21h16" /></>,
  trash: <><path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6M14 11v6" /></>,
  external: <><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" /></>,
  shield: <><path d="M12 3 4 6v6c0 5 3.4 8.3 8 9 4.6-.7 8-4 8-9V6Z" /><path d="m9 12 2 2 4-4" /></>,
  cpu: <><rect x="7" y="7" width="10" height="10" rx="2" /><path d="M10 2v3M14 2v3M10 19v3M14 19v3M2 10h3M2 14h3M19 10h3M19 14h3" /></>,
  database: <><ellipse cx="12" cy="5" rx="8" ry="3" /><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3" /></>,
  git: <><circle cx="6" cy="5" r="2.4" /><circle cx="6" cy="19" r="2.4" /><circle cx="18" cy="8" r="2.4" /><path d="M6 7.5V16M18 10.4c0 3-2 4.2-5 4.6-3 .4-4.6 1.2-5 4" /></>,
  code: <><path d="m8 6-6 6 6 6M16 6l6 6-6 6" /></>,
  plus: <><path d="M12 5v14M5 12h14" /></>,
  upload: <><path d="M12 16V4M7 9l5-5 5 5M4 20h16" /></>,
  clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
  info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v6M12 7.5v.01" /></>,
  arrow: <><path d="M5 12h14M13 6l6 6-6 6" /></>,
  file: <><path d="M6 2h8l4 4v16H6Z" /><path d="M14 2v4h4" /></>,
  layers: <><path d="m12 3 9 5-9 5-9-5Z" /><path d="m3 13 9 5 9-5M3 17l9 5 9-5" /></>,
};

export function Icon({ name, size = 18, className = '' }) {
  return (
    <svg className={`icon ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none"
      stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {ICONS[name] || ICONS.info}
    </svg>
  );
}

export function useAsync(loader, deps = [], { immediate = true } = {}) {
  const [state, setState] = useState({ data: null, loading: immediate, error: null });
  const version = useRef(0);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const run = async () => {
    const v = ++version.current;
    setState((s) => ({ ...s, loading: true, error: null }));
    try {
      const data = await loaderRef.current();
      if (v === version.current) setState({ data, loading: false, error: null });
    } catch (error) {
      if (v === version.current) setState((s) => ({ ...s, loading: false, error }));
    }
  };
  useEffect(() => {
    if (immediate) run();
    return () => { version.current++; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { ...state, reload: run, setData: (data) => setState({ data, loading: false, error: null }) };
}

export function PageHeader({ icon, title, subtitle, actions }) {
  return (
    <header className="page-header">
      <div className="page-title-wrap">
        {icon && <span className="page-icon"><Icon name={icon} size={22} /></span>}
        <div>
          <h1>{title}</h1>
          {subtitle && <p>{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Card({ title, actions, children, className = '', flush = false }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <div className="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </div>
      )}
      <div className={flush ? 'card-body flush' : 'card-body'}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, hint, tone = '', icon }) {
  return (
    <div className={`stat ${tone}`}>
      <div className="stat-top">
        <span>{label}</span>
        {icon && <Icon name={icon} size={16} />}
      </div>
      <strong>{value}</strong>
      {hint && <small>{hint}</small>}
    </div>
  );
}

export function Loader({ label }) {
  const { t } = useApp();
  return <div className="loader"><span className="spinner" />{label || t('common.loading')}</div>;
}

export function ErrorBox({ error, onRetry }) {
  const { t } = useApp();
  return (
    <div className="error-box" role="alert">
      <Icon name="findings" size={20} />
      <div>
        <strong>{t('common.error')}</strong>
        <p>{error?.message || String(error)}</p>
      </div>
      {onRetry && <button className="btn ghost sm" onClick={onRetry}><Icon name="refresh" size={14} />{t('common.retry')}</button>}
    </div>
  );
}

export function Empty({ icon = 'info', title, text, action }) {
  return (
    <div className="empty">
      <span className="empty-icon"><Icon name={icon} size={26} /></span>
      <h3>{title}</h3>
      {text && <p>{text}</p>}
      {action}
    </div>
  );
}

export function Badge({ tone = 'neutral', children, title }) {
  return <span className={`badge ${tone}`} title={title}>{children}</span>;
}

const STATUS_TONE = {
  critical: 'danger', high: 'danger', medium: 'warning', low: 'info', info: 'neutral',
  proposed: 'info', tested_verified: 'success', tested_partial: 'warning', test_failed: 'danger', not_testable: 'neutral',
  applied: 'success', rolled_back: 'neutral', rejected: 'neutral', verified: 'success', partially_verified: 'warning',
  failed: 'danger', passed: 'success', timed_out: 'warning', cancelled: 'neutral', error: 'danger', running: 'info',
  ok: 'success', unset: 'neutral', registered: 'info', scanned: 'success', completed: 'success', fail: 'danger', pass: 'success',
  warn: 'warning', skip: 'neutral',
};

export function SeverityBadge({ value }) {
  const { t } = useApp();
  return <Badge tone={STATUS_TONE[value] || 'neutral'}>{t(`severity.${value}`)}</Badge>;
}

export function StatusBadge({ value, label }) {
  const { t } = useApp();
  return <Badge tone={STATUS_TONE[value] || 'neutral'}>{label || t(`status.${value}`)}</Badge>;
}

export function Confidence({ value, showLabel = true }) {
  const { t } = useApp();
  const raw = Number(value) || 0;
  const pct = Math.max(0, Math.min(100, Math.round(raw <= 1 ? raw * 100 : raw)));
  return (
    <span className="confidence" title={t('findings.confidence_note')}>
      <span className="confidence-track"><span className="confidence-fill" style={{ width: `${pct}%` }} /></span>
      {showLabel && <span className="confidence-num">{pct}%</span>}
    </span>
  );
}

export function TrendBars({ items, max, format }) {
  const peak = max || Math.max(1, ...items.map((i) => i.value || 0));
  return (
    <div className="bars">
      {items.map((item) => (
        <div className="bar-row" key={item.key || item.label}>
          <span className="bar-label">{item.label}</span>
          <span className="bar-track">
            <span className={`bar-fill ${item.tone || ''}`} style={{ width: `${Math.round(((item.value || 0) / peak) * 100)}%` }} />
          </span>
          <span className="bar-value">{format ? format(item.value) : item.value}</span>
        </div>
      ))}
    </div>
  );
}

export function Field({ label, hint, children, inline = false }) {
  return (
    <label className={inline ? 'field inline' : 'field'}>
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function Toggle({ checked, onChange, label, hint, danger = false, disabled = false }) {
  return (
    <label className={`toggle-row ${danger && checked ? 'danger' : ''} ${disabled ? 'disabled' : ''}`}>
      <span className="toggle-text">
        <strong>{label}</strong>
        {hint && <small>{hint}</small>}
      </span>
      <input type="checkbox" checked={!!checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="switch" aria-hidden="true"><span /></span>
    </label>
  );
}

export function Modal({ title, onClose, children, footer, wide = false }) {
  const ref = useRef(null);
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose?.(); };
    window.addEventListener('keydown', onKey);
    const prev = document.activeElement;
    ref.current?.focus();
    return () => { window.removeEventListener('keydown', onKey); prev?.focus?.(); };
  }, [onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose?.(); }}>
      <div className={`modal ${wide ? 'wide' : ''}`} role="dialog" aria-modal="true" ref={ref} tabIndex={-1}>
        <div className="modal-head">
          <h2>{title}</h2>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="close" /></button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function Drawer({ title, onClose, children, footer }) {
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose?.(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="overlay drawer-overlay" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose?.(); }}>
      <aside className="drawer" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{title}</h2>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="close" /></button>
        </div>
        <div className="drawer-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </aside>
    </div>
  );
}

export function CodeBlock({ code, language, maxHeight = 340, line, startLine = 1 }) {
  const { t } = useApp();
  const [copied, setCopied] = useState(false);
  const lines = String(code ?? '').replace(/\r/g, '').split('\n');
  const copy = async () => {
    try { await navigator.clipboard.writeText(code ?? ''); setCopied(true); setTimeout(() => setCopied(false), 1400); } catch {}
  };
  return (
    <div className="code-wrap">
      <div className="code-head">
        <span>{language || 'text'}</span>
        <button className="link-btn" onClick={copy}>{copied ? t('common.copied') : t('common.copy')}</button>
      </div>
      <pre className="code-block" style={{ maxHeight }}>
        {lines.map((text, i) => (
          <div key={i} className={`code-line ${line && i + startLine === line ? 'highlight' : ''}`}>
            <span className="code-num">{i + startLine}</span>
            <span className="code-text">{text || ' '}</span>
          </div>
        ))}
      </pre>
    </div>
  );
}

export function SourceContext({ content, line, language }) {
  const start = Math.max(1, Number(line || 1) - 8);
  const end = Number(line || 1) + 8;
  const text = String(content || '').replace(/\r/g, '').split('\n').slice(start - 1, end).join('\n');
  return <CodeBlock code={text} language={language} line={line} startLine={start} maxHeight={360} />;
}

export function Tabs({ tabs, active, onChange }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((tab) => (
        <button key={tab.id} role="tab" aria-selected={active === tab.id} className={active === tab.id ? 'active' : ''} onClick={() => onChange(tab.id)}>
          {tab.icon && <Icon name={tab.icon} size={15} />}{tab.label}
          {tab.count !== undefined && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function KeyValue({ rows }) {
  return (
    <dl className="kv">
      {rows.filter(Boolean).map(([k, v]) => (
        <div key={k}><dt>{k}</dt><dd>{v}</dd></div>
      ))}
    </dl>
  );
}

export function NoProject({ hint }) {
  const { t, navigate } = useApp();
  return (
    <Empty
      icon="projects"
      title={t('common.no_project')}
      text={hint || t('common.no_project_hint')}
      action={<button className="btn primary" onClick={() => navigate('projects')}><Icon name="projects" size={16} />{t('common.go_projects')}</button>}
    />
  );
}

export function DateText({ value }) {
  const { lang } = useApp();
  return <span title={value || ''}>{value ? formatDate(value, lang) : '—'}</span>;
}

export function Num({ value }) {
  const { lang } = useApp();
  return <>{formatNumber(value, lang)}</>;
}

export function useDebounced(value, delay = 250) {
  const [v, setV] = useState(value);
  useEffect(() => { const id = setTimeout(() => setV(value), delay); return () => clearTimeout(id); }, [value, delay]);
  return v;
}

export function kindColor(kind) {
  return {
    file: '#3ddc97', module: '#5aa9ff', function: '#ffc857', class: '#c792ea', package: '#ff8a4d',
    service: '#4dd0e1', symbol: '#7a8b9c', external: '#ff5d6c', type: '#8bd450', route: '#f78fb3',
  }[kind] || '#7a8b9c';
}

export function computeLayout(nodes, edges, width = 900, height = 560) {
  const list = nodes.slice(0, 400).map((n, i) => {
    const angle = (i / Math.max(1, Math.min(nodes.length, 400))) * Math.PI * 2;
    const radius = 120 + (i % 7) * 42;
    return { ...n, x: width / 2 + Math.cos(angle) * radius, y: height / 2 + Math.sin(angle) * radius, vx: 0, vy: 0 };
  });
  const index = new Map(list.map((n) => [n.id, n]));
  const links = edges.filter((e) => index.has(e.from) && index.has(e.to)).slice(0, 900);
  for (let iter = 0; iter < 90; iter++) {
    for (let i = 0; i < list.length; i++) {
      const a = list[i];
      for (let j = i + 1; j < list.length; j++) {
        const b = list[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = 0.1; dy = 0.1; d2 = 0.02; }
        if (d2 > 90000) continue;
        const f = 900 / d2;
        const d = Math.sqrt(d2);
        a.vx += (dx / d) * f; a.vy += (dy / d) * f;
        b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
      }
    }
    for (const e of links) {
      const a = index.get(e.from), b = index.get(e.to);
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.max(1, Math.sqrt(dx * dx + dy * dy));
      const f = (d - 95) * 0.006;
      a.vx += (dx / d) * f; a.vy += (dy / d) * f;
      b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
    }
    for (const n of list) {
      n.vx += (width / 2 - n.x) * 0.0018;
      n.vy += (height / 2 - n.y) * 0.0018;
      n.x += Math.max(-12, Math.min(12, n.vx));
      n.y += Math.max(-12, Math.min(12, n.vy));
      n.vx *= 0.55; n.vy *= 0.55;
      n.x = Math.max(24, Math.min(width - 24, n.x));
      n.y = Math.max(24, Math.min(height - 24, n.y));
    }
  }
  return { points: list, links, truncated: nodes.length > 400 };
}

export function useMediaQuery(query) {
  const [match, setMatch] = useState(() => typeof window !== 'undefined' && window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const on = () => setMatch(mq.matches);
    mq.addEventListener('change', on);
    return () => mq.removeEventListener('change', on);
  }, [query]);
  return match;
}

export function useToastHelpers() {
  const { toast } = useApp();
  return useMemo(() => ({
    ok: (msg) => toast('success', msg),
    err: (e) => toast('error', e?.message || String(e)),
    info: (msg) => toast('info', msg),
  }), [toast]);
}
