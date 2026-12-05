import { useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, computeLayout, kindColor, Badge } from '../ui';

export default function Graph() {
  const { t, lang, projectId, toast } = useApp();
  const [selected, setSelected] = useState(null);
  const [impact, setImpact] = useState({ loading: false, error: null, data: null });
  const [search, setSearch] = useState('');
  const [hiddenKinds, setHiddenKinds] = useState(() => new Set());
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const drag = useRef(null);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    return api.graph(projectId);
  }, [projectId]);

  const graph = data;
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const kinds = useMemo(() => [...new Set(nodes.map((n) => n.kind))].sort(), [nodes]);
  const layout = useMemo(() => computeLayout(nodes, edges), [nodes, edges]);
  const degree = useMemo(() => {
    const m = new Map();
    for (const e of edges) { m.set(e.from, (m.get(e.from) || 0) + 1); m.set(e.to, (m.get(e.to) || 0) + 1); }
    return m;
  }, [edges]);

  const q = search.trim().toLowerCase();
  const matches = useMemo(() => new Set(q ? nodes.filter((n) => (n.label || '').toLowerCase().includes(q) || (n.path || '').toLowerCase().includes(q)).map((n) => n.id) : []), [q, nodes]);

  const visiblePoint = (n) => {
    if (hiddenKinds.has(n.kind)) return false;
    if (q && !matches.has(n.id)) return false;
    return true;
  };

  const selectNode = async (id) => {
    setSelected(id);
    setImpact({ loading: true, error: null, data: null });
    try { setImpact({ loading: false, error: null, data: await api.impact(projectId, id) }); }
    catch (e) { setImpact({ loading: false, error: e, data: null }); }
  };

  const toggleKind = (kind) => {
    setHiddenKinds((prev) => {
      const next = new Set(prev);
      if (next.has(kind)) next.delete(kind); else next.add(kind);
      return next;
    });
  };

  const onWheel = (e) => {
    e.preventDefault();
    const k = Math.max(0.35, Math.min(3.2, view.k * (e.deltaY < 0 ? 1.12 : 0.89)));
    setView((v) => ({ ...v, k }));
  };

  const onPointerDown = (e) => {
    if (e.button !== 0) return;
    drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };
  const onPointerMove = (e) => {
    if (!drag.current) return;
    setView((v) => ({ ...v, x: drag.current.vx + (e.clientX - drag.current.x), y: drag.current.vy + (e.clientY - drag.current.y) }));
  };
  const onPointerUp = () => { drag.current = null; };

  if (!projectId) return <><PageHeader icon="graph" title={t('graph.title')} subtitle={t('graph.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!graph || nodes.length === 0) {
    return <><PageHeader icon="graph" title={t('graph.title')} subtitle={t('graph.subtitle')} /><Card><Empty icon="graph" title={t('graph.empty')} text={t('scan.no_scan_hint')} /></Card></>;
  }

  const selectedNode = nodes.find((n) => n.id === selected) || null;
  const pointMap = new Map(layout.points.map((p) => [p.id, p]));

  return (
    <>
      <PageHeader icon="graph" title={t('graph.title')} subtitle={t('graph.subtitle')}
        actions={<span className="muted small">{formatNumber(nodes.length, lang)} {t('graph.nodes')} · {formatNumber(edges.length, lang)} {t('graph.edges')}</span>} />

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('graph.nodes')} value={formatNumber(nodes.length, lang)} icon="graph" />
        <Stat label={t('graph.edges')} value={formatNumber(edges.length, lang)} icon="layers" />
        <Stat label={t('graph.cycles')} value={formatNumber(graph.cycles?.length ?? 0, lang)} tone={graph.cycles?.length ? 'tone-warning' : 'tone-success'} icon="refresh" />
        <Stat label={t('graph.legend')} value={formatNumber(kinds.length, lang)} hint={kinds.join(' · ')} icon="info" />
      </div>

      <div className="grid main-side">
        <div className="stack">
          <Card title={t('graph.filter')} actions={
            <input type="search" style={{ maxWidth: 220 }} placeholder={t('graph.search_placeholder')} value={search} onChange={(e) => setSearch(e.target.value)} />
          }>
            <div className="row" style={{ gap: 5 }}>
              {kinds.map((kind) => (
                <button key={kind} className={`check-pill ${hiddenKinds.has(kind) ? '' : 'active'}`} style={{ opacity: hiddenKinds.has(kind) ? 0.45 : 1, padding: '4px 9px' }} onClick={() => toggleKind(kind)}>
                  <i style={{ width: 8, height: 8, borderRadius: 8, background: kindColor(kind), display: 'inline-block' }} />{kind}
                </button>
              ))}
            </div>
          </Card>

          <div className="graph-wrap">
            <svg
              className="graph-svg" viewBox="0 0 900 560" onWheel={onWheel} onPointerDown={onPointerDown}
              onPointerMove={onPointerMove} onPointerUp={onPointerUp} onPointerLeave={onPointerUp}
            >
              <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
                {layout.links.map((e) => {
                  const a = pointMap.get(e.from), b = pointMap.get(e.to);
                  if (!a || !b) return null;
                  const active = !q || matches.has(e.from) || matches.has(e.to);
                  return <line key={e.id} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="var(--line-strong)" strokeWidth={active ? 0.9 : 0.4} opacity={active ? 0.7 : 0.18} />;
                })}
                {layout.points.map((n) => {
                  if (!visiblePoint(n) && !q) return null;
                  const shown = visiblePoint(n);
                  const r = 4.5 + Math.min(9, Math.sqrt(degree.get(n.id) || 0) * 2.2);
                  const isSel = selected === n.id;
                  return (
                    <g key={n.id} opacity={shown ? 1 : 0.12} style={{ cursor: 'pointer' }} onClick={(ev) => { ev.stopPropagation(); selectNode(n.id); }}>
                      <circle cx={n.x} cy={n.y} r={r} fill={kindColor(n.kind)} fillOpacity={isSel ? 0.95 : 0.75}
                        stroke={isSel ? 'var(--text)' : 'var(--bg)'} strokeWidth={isSel ? 2 : 1} />
                      <title>{`${n.kind}: ${n.label}${n.path ? `\n${n.path}` : ''}`}</title>
                      {(n === selectedNode || view.k >= 1.25 || layout.points.length <= 45) && (
                        <text className="node-label" x={n.x + r + 3} y={n.y + 3}>{String(n.label).slice(0, 28)}</text>
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>
            <div className="graph-toolbar">
              <button className="btn sm" onClick={() => setView({ x: 0, y: 0, k: 1 })}><Icon name="refresh" size={12} />100%</button>
              <button className="btn sm" onClick={() => setView((v) => ({ ...v, k: Math.min(3.2, v.k * 1.18) }))}>+</button>
              <button className="btn sm" onClick={() => setView((v) => ({ ...v, k: Math.max(0.35, v.k / 1.18) }))}>−</button>
            </div>
            <span className="graph-hint">{t('graph.zoom_hint')}</span>
          </div>
          {layout.truncated && <div className="notice warning"><Icon name="info" size={15} /><span>{t('graph.truncated')}</span></div>}
          <div className="legend">
            {kinds.map((kind) => <span key={kind}><i style={{ background: kindColor(kind) }} />{kind}</span>)}
          </div>
        </div>

        <div className="stack">
          <Card title={t('graph.node_details')}>
            {!selectedNode ? <div className="empty" style={{ padding: 26 }}><p className="muted">{t('graph.no_node')}</p></div> : (
              <div className="stack">
                <div className="row"><Badge tone="info">{selectedNode.kind}</Badge><span className="mono small">{selectedNode.id}</span></div>
                <div style={{ fontWeight: 600 }}>{selectedNode.label}</div>
                {selectedNode.path && <div className="fs-path">{selectedNode.path}</div>}
                {selectedNode.meta && Object.keys(selectedNode.meta).length > 0 && <pre className="session-output" style={{ maxHeight: 130 }}>{JSON.stringify(selectedNode.meta, null, 2)}</pre>}
              </div>
            )}
          </Card>

          <Card title={t('graph.impact')}>
            {!selected ? <p className="muted small" style={{ margin: 0 }}>{t('graph.no_node')}</p>
              : impact.loading ? <Loader /> : impact.error ? <ErrorBox error={impact.error} onRetry={() => selectNode(selected)} />
                : impact.data ? (
                  <div className="stack">
                    <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                      <Stat label={t('graph.upstream')} value={formatNumber(impact.data.upstream.length, lang)} />
                      <Stat label={t('graph.downstream')} value={formatNumber(impact.data.downstream.length, lang)} />
                    </div>
                    <div>
                      <div className="field-label">{t('graph.affected_files')} ({impact.data.affected_files.length})</div>
                      <div className="stack" style={{ gap: 3, maxHeight: 230, overflow: 'auto', marginTop: 5 }}>
                        {impact.data.affected_files.slice(0, 80).map((f) => <div key={f} className="mono small" style={{ color: 'var(--text-soft)' }}>{f}</div>)}
                      </div>
                    </div>
                  </div>
                ) : null}
          </Card>

          <Card title={t('graph.cycles')} flush>
            {(graph.cycles || []).length === 0 ? <div className="empty" style={{ padding: 22 }}><p className="muted">{t('common.none')}</p></div> : (
              <div style={{ padding: '8px 14px' }}>
                {graph.cycles.slice(0, 12).map((c, i) => <div key={i} className="mono small" style={{ padding: '4px 0', borderBottom: '1px solid var(--line)' }}>{c.join(' → ')}</div>)}
              </div>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
