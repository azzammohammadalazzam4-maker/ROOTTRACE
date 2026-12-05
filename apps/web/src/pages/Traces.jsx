import { useMemo, useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, Modal, CodeBlock, Field, Badge, DateText } from '../ui';

function serviceHue(name) {
  let h = 0;
  for (let i = 0; i < String(name).length; i++) h = (h * 31 + name.charCodeAt(i)) % 360;
  return h;
}
function serviceColor(name) {
  return `hsl(${serviceHue(name)} 62% 52%)`;
}

function Waterfall({ trace, onSelect }) {
  const { t } = useApp();
  const spans = trace?.spans || [];
  const start = Math.min(...spans.map((s) => s.start_ns));
  const end = Math.max(...spans.map((s) => s.end_ns));
  const total = Math.max(1, end - start);
  return (
    <div className="waterfall">
      {spans.map((s) => {
        const left = ((s.start_ns - start) / total) * 100;
        const width = Math.max(0.3, (Math.max(0, s.end_ns - s.start_ns) / total) * 100);
        const error = String(s.status).toLowerCase() === 'error';
        return (
          <div key={s.span_id} className="wf-row" onClick={() => onSelect(s)} title={`${s.service} · ${s.name} · ${s.duration_ms.toFixed(2)} ms`}>
            <div className="wf-name"><small>{s.service}</small>{s.name}</div>
            <div className="wf-track">
              <span className={`wf-bar ${error ? 'error' : ''}`} style={{ left: `${left}%`, width: `${width}%`, background: serviceColor(s.service) }} />
            </div>
            <div className="wf-dur">{s.duration_ms < 1 ? s.duration_ms.toFixed(2) : s.duration_ms.toFixed(1)} ms</div>
          </div>
        );
      })}
    </div>
  );
}

export default function Traces() {
  const { t, lang, projectId, toast } = useApp();
  const [text, setText] = useState('');
  const [file, setFile] = useState('');
  const [busy, setBusy] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [selectedTrace, setSelectedTrace] = useState(null);
  const [selectedSpan, setSelectedSpan] = useState(null);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    return api.traces(projectId);
  }, [projectId, refreshKey]);

  const summary = data?.summary;
  const traces = summary?.traces || [];

  const activeTrace = useMemo(() => traces.find((x) => x.trace_id === selectedTrace) || traces[0] || null, [traces, selectedTrace]);

  const ingest = async (payload) => {
    setBusy(true);
    try {
      const res = await api.ingestTraces(projectId, payload);
      toast('success', `${t('traces.imported')}: ${res.ingested}`);
      if (res.warnings?.length) toast('info', res.warnings.join('; '));
      setRefreshKey((k) => k + 1);
      setText(''); setFile('');
      setSelectedTrace(null);
    } catch (e) { toast('error', e.message); }
    finally { setBusy(false); }
  };

  const clear = async () => {
    if (!window.confirm(t('traces.clear_confirm'))) return;
    try { await api.clearTraces(projectId); toast('success', t('toast.cleared')); setRefreshKey((k) => k + 1); }
    catch (e) { toast('error', e.message); }
  };

  if (!projectId) return <><PageHeader icon="traces" title={t('traces.title')} subtitle={t('traces.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader icon="traces" title={t('traces.title')} subtitle={t('traces.subtitle')}
        actions={<button className="btn danger" onClick={clear} disabled={!summary?.span_count}><Icon name="trash" size={14} />{t('traces.clear')}</button>} />

      {!summary?.span_count ? (
        <>
          <Card title={t('traces.ingest')}>
            <div className="stack">
              <Field label={t('traces.paste')} hint={t('traces.format_note')}>
                <textarea rows={9} value={text} placeholder={'{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api"}}]},"scopeSpans":[{"spans":[{"traceId":"...","spanId":"...","name":"GET /users","startTimeUnixNano":"...","endTimeUnixNano":"..."}]}]}]}'} onChange={(e) => setText(e.target.value)} />
              </Field>
              <div className="row">
                <input type="text" style={{ maxWidth: 300 }} placeholder={t('traces.file')} value={file} onChange={(e) => setFile(e.target.value)} />
                <button className="btn" onClick={() => ingest({ path: file })} disabled={busy || !file.trim()}><Icon name="file" size={15} />{t('traces.file')}</button>
                <button className="btn primary" onClick={() => ingest({ text })} disabled={busy || !text.trim()}><Icon name="upload" size={15} />{t('traces.ingest')}</button>
              </div>
            </div>
          </Card>
          <div style={{ height: 14 }} />
          <Card><Empty icon="traces" title={t('traces.empty')} text={t('traces.format_note')} /></Card>
        </>
      ) : (
        <div className="stack">
          <div className="grid stats">
            <Stat label={t('traces.traces')} value={formatNumber(summary.trace_count, lang)} icon="traces" />
            <Stat label={t('traces.spans')} value={formatNumber(summary.span_count, lang)} icon="layers" />
            <Stat label={t('traces.errors')} value={formatNumber(summary.error_spans, lang)} tone={summary.error_spans ? 'tone-danger' : 'tone-success'} icon="findings" />
            <Stat label={t('traces.slow')} value={formatNumber(summary.slow_spans, lang)} hint={`≥ ${summary.slow_threshold_ms} ms`} tone="tone-warning" icon="clock" />
            <Stat label={t('traces.services')} value={formatNumber(summary.services.length, lang)} hint={summary.services.slice(0, 3).join(' · ')} icon="graph" />
          </div>

          <Card title={t('traces.ingest')}>
            <div className="grid two">
              <Field label={t('traces.paste')} hint={t('traces.format_note')}>
                <textarea rows={4} value={text} onChange={(e) => setText(e.target.value)} placeholder="OTLP JSON / span array / JSON lines" />
              </Field>
              <div className="stack">
                <Field label={t('traces.file')}><input type="text" value={file} onChange={(e) => setFile(e.target.value)} /></Field>
                <div className="row">
                  <button className="btn" onClick={() => ingest({ path: file })} disabled={busy || !file.trim()}><Icon name="file" size={15} />{t('traces.file')}</button>
                  <button className="btn primary" onClick={() => ingest({ text })} disabled={busy || !text.trim()}><Icon name="upload" size={15} />{t('traces.ingest')}</button>
                </div>
              </div>
            </div>
          </Card>

          <div className="grid main-side">
            <div className="stack">
              <Card title={t('traces.traces')} flush>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>{t('traces.trace_id')}</th><th>{t('traces.span')}</th><th className="num">{t('traces.spans')}</th><th className="num">{t('traces.errors')}</th><th className="num">{t('traces.duration')}</th></tr></thead>
                    <tbody>
                      {traces.map((tr) => (
                        <tr key={tr.trace_id} className="clickable" onClick={() => setSelectedTrace(tr.trace_id)} style={activeTrace?.trace_id === tr.trace_id ? { background: 'var(--accent-soft)' } : undefined}>
                          <td className="mono small">{tr.trace_id.slice(0, 14)}</td>
                          <td>{tr.root}<div className="cell-sub">{tr.services.join(' · ')}</div></td>
                          <td className="num">{tr.span_count}</td>
                          <td className="num">{tr.error_count ? <span style={{ color: 'var(--danger)' }}>{tr.error_count}</span> : 0}</td>
                          <td className="num">{tr.duration_ms.toFixed(1)} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>

              <Card title={t('traces.waterfall')} actions={<span className="muted small">{activeTrace ? activeTrace.trace_id : ''}</span>}>
                {activeTrace ? <Waterfall trace={activeTrace} onSelect={setSelectedSpan} /> : <div className="empty" style={{ padding: 24 }}><p className="muted">{t('traces.select')}</p></div>}
              </Card>

              <Card title={t('traces.slowest')} flush>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>{t('traces.service')}</th><th>{t('traces.span')}</th><th className="num">{t('traces.duration')}</th><th>{t('traces.status')}</th></tr></thead>
                    <tbody>
                      {summary.slowest.map((s) => (
                        <tr key={`${s.trace_id}/${s.span_id}`}>
                          <td>{s.service}</td><td>{s.name}</td>
                          <td className="num">{s.duration_ms.toFixed(1)} ms</td>
                          <td><Badge tone={String(s.status).toLowerCase() === 'error' ? 'danger' : 'success'}>{s.status}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            </div>

            <div className="stack">
              <Card title={t('traces.service_edges')} flush>
                {summary.service_edges.length === 0 ? <div className="empty" style={{ padding: 22 }}><p className="muted">{t('common.none')}</p></div> : (
                  <div style={{ padding: '6px 14px' }}>
                    {summary.service_edges.map((e, i) => (
                      <div key={i} className="audit-row">
                        <span className="mono small">{e.from} → {e.to}</span>
                        <span className="muted small" style={{ marginInlineStart: 'auto' }}>{e.calls} calls{e.errors ? ` · ${e.errors} errors` : ''}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
              <Card title={t('traces.services')}>
                <div className="legend">{summary.services.map((s) => <span key={s}><i style={{ background: serviceColor(s) }} />{s}</span>)}</div>
              </Card>
              <Card title={t('logs.notes')}>
                <div className="stack" style={{ gap: 6 }}>{(summary.notes || []).map((n, i) => <div key={i} className="small muted">• {n}</div>)}</div>
              </Card>
            </div>
          </div>
        </div>
      )}

      {selectedSpan && (
        <Modal title={`${selectedSpan.service} · ${selectedSpan.name}`} onClose={() => setSelectedSpan(null)} wide>
          <div className="stack">
            <div className="row"><Badge tone={String(selectedSpan.status).toLowerCase() === 'error' ? 'danger' : 'success'}>{selectedSpan.status}</Badge><span className="muted small">{selectedSpan.duration_ms.toFixed(3)} ms</span></div>
            <div className="kv">
              <div><dt>{t('traces.trace_id')}</dt><dd className="mono small">{selectedSpan.trace_id}</dd></div>
              <div><dt>Span ID</dt><dd className="mono small">{selectedSpan.span_id}</dd></div>
              <div><dt>Parent</dt><dd className="mono small">{selectedSpan.parent_span_id || '—'}</dd></div>
              <div><dt>Start</dt><dd className="mono small">{selectedSpan.start_ns}</dd></div>
              <div><dt>End</dt><dd className="mono small">{selectedSpan.end_ns}</dd></div>
            </div>
            <div className="field-label">{t('traces.attrs')}</div>
            <CodeBlock code={JSON.stringify(selectedSpan.attrs, null, 2)} language="json" maxHeight={320} />
          </div>
        </Modal>
      )}
    </>
  );
}
