import { useMemo, useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, Badge, DateText, Field, Modal, CodeBlock } from '../ui';

const LEVEL_TONE = { critical: 'danger', high: 'danger', medium: 'warning', low: 'info', info: 'neutral' };

export default function Logs() {
  const { t, lang, projectId, toast } = useApp();
  const [tab, setTab] = useState('events');
  const [text, setText] = useState('');
  const [source, setSource] = useState('paste');
  const [file, setFile] = useState('');
  const [busy, setBusy] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [level, setLevel] = useState('');
  const [search, setSearch] = useState('');
  const [selectedGroup, setSelectedGroup] = useState(null);
  const [expanded, setExpanded] = useState(null);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    const [logs, summary] = await Promise.all([api.logs(projectId, 1000), api.logSummary(projectId)]);
    return { logs: logs.logs, summary };
  }, [projectId, refreshKey]);

  const logs = data?.logs || [];
  const summary = data?.summary || { groups: [], levels: {}, trace_count: 0, events_ingested: 0, notes: [] };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((l) => {
      if (level && l.level !== level) return false;
      if (q && !`${l.message} ${l.source} ${l.trace_id || ''} ${l.service || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, level, search]);

  const ingest = async () => {
    if (!text.trim()) return;
    setBusy(true);
    try {
      const res = await api.ingestLogs(projectId, { text, source });
      toast('success', `${t('logs.ingested')}: ${res.ingested}`);
      setRefreshKey((k) => k + 1);
      setText('');
    } catch (e) { toast('error', e.message); }
    finally { setBusy(false); }
  };

  const ingestFile = async () => {
    if (!file.trim()) return;
    setBusy(true);
    try {
      const res = await api.ingestLogFile(projectId, { path: file });
      toast('success', `${t('logs.ingested')}: ${res.ingested}`);
      setRefreshKey((k) => k + 1);
      setFile('');
    } catch (e) { toast('error', e.message); }
    finally { setBusy(false); }
  };

  const clear = async () => {
    if (!window.confirm(t('logs.clear_confirm'))) return;
    try { await api.clearLogs(projectId); toast('success', t('toast.cleared')); setRefreshKey((k) => k + 1); }
    catch (e) { toast('error', e.message); }
  };

  if (!projectId) return <><PageHeader icon="logs" title={t('logs.title')} subtitle={t('logs.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const counts = summary.levels || {};

  return (
    <>
      <PageHeader icon="logs" title={t('logs.title')} subtitle={t('logs.subtitle')}
        actions={<button className="btn danger" onClick={clear} disabled={!logs.length}><Icon name="trash" size={14} />{t('logs.clear')}</button>} />

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('logs.events')} value={formatNumber(summary.events_ingested, lang)} icon="logs" />
        <Stat label={t('logs.groups')} value={formatNumber(summary.groups.length, lang)} icon="layers" />
        <Stat label={t('severity.critical')} value={formatNumber(counts.critical || 0, lang)} tone={counts.critical ? 'tone-danger' : ''} icon="findings" />
        <Stat label={t('severity.high')} value={formatNumber(counts.high || 0, lang)} tone={counts.high ? 'tone-danger' : ''} icon="findings" />
        <Stat label={t('logs.trace_count')} value={formatNumber(summary.trace_count, lang)} icon="traces" />
      </div>

      <Card title={t('logs.ingest')}>
        <div className="grid two">
          <div className="stack">
            <Field label={t('logs.paste')}>
              <textarea rows={6} value={text} placeholder={'{"level":"error","message":"...","timestamp":"..."}\n2026-01-01T10:00:00Z ERROR something failed'} onChange={(e) => setText(e.target.value)} />
            </Field>
            <div className="row">
              <div style={{ width: 180 }}><Field label={t('logs.source')}><input type="text" value={source} onChange={(e) => setSource(e.target.value)} /></Field></div>
              <button className="btn primary" style={{ alignSelf: 'flex-end' }} onClick={ingest} disabled={busy || !text.trim()}><Icon name="upload" size={15} />{t('logs.ingest')}</button>
            </div>
          </div>
          <div className="stack">
            <Field label={t('logs.ingest_file')} hint={t('logs.file_placeholder')}>
              <input type="text" value={file} placeholder={t('logs.file_placeholder')} onChange={(e) => setFile(e.target.value)} />
            </Field>
            <button className="btn" onClick={ingestFile} disabled={busy || !file.trim()}><Icon name="file" size={15} />{t('logs.ingest_file')}</button>
            <div className="notice"><Icon name="shield" size={15} /><span>{t('logs.redaction')}</span></div>
            <div className="small muted">{t('logs.format_note')}</div>
          </div>
        </div>
      </Card>

      <div style={{ height: 14 }} />

      <div className="grid main-side">
        <Card title={t('logs.groups')} flush actions={<span className="muted small">{t('logs.notes')}: {summary.notes?.[0]}</span>}>
          {summary.groups.length === 0 ? <Empty icon="logs" title={t('logs.no_groups')} text={t('logs.redaction')} /> : (
            <div>
              {summary.groups.slice(0, 100).map((g) => (
                <div key={g.fingerprint} className="group-row" onClick={() => setSelectedGroup(g)}>
                  <Badge tone={LEVEL_TONE[g.level] || 'neutral'}>{g.level}</Badge>
                  <span className="mono small">{g.count}×</span>
                  <span className="group-msg">{g.message}</span>
                  <span className="group-time"><DateText value={g.last_seen} /></span>
                </div>
              ))}
            </div>
          )}
        </Card>

        <div className="stack">
          <Card title={t('logs.events')} flush actions={
            <div className="row" style={{ gap: 6 }}>
              <select value={level} onChange={(e) => setLevel(e.target.value)} style={{ width: 120 }} aria-label={t('logs.level')}>
                <option value="">{t('common.all')}</option>
                {['critical', 'high', 'medium', 'low', 'info'].map((l) => <option key={l} value={l}>{t(`severity.${l}`)}</option>)}
              </select>
              <input type="search" style={{ width: 160 }} placeholder={t('common.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
            </div>
          }>
            {filtered.length === 0 ? <div className="empty" style={{ padding: 30 }}><p className="muted">{t('logs.empty')}</p></div> : (
              <div className="table-wrap" style={{ maxHeight: 520 }}>
                <table>
                  <thead><tr><th>{t('logs.level')}</th><th>{t('common.time')}</th><th>{t('common.source')}</th><th>{t('logs.message')}</th><th>{t('logs.trace')}</th></tr></thead>
                  <tbody>
                    {filtered.map((l) => (
                      <tr key={l.id} className="clickable" onClick={() => setExpanded(expanded === l.id ? null : l.id)}>
                        <td><Badge tone={LEVEL_TONE[l.level] || 'neutral'}>{l.level}</Badge></td>
                        <td className="small muted" style={{ whiteSpace: 'nowrap' }}>{l.timestamp ? <DateText value={l.timestamp} /> : '—'}</td>
                        <td className="small mono">{l.source}</td>
                        <td>{l.message}{expanded === l.id && l.stack && <pre className="session-output" style={{ marginTop: 6 }}>{l.stack}</pre>}</td>
                        <td className="small mono">{l.trace_id ? l.trace_id.slice(0, 12) : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      </div>

      {selectedGroup && (
        <Modal title={t('logs.groups')} onClose={() => setSelectedGroup(null)}>
          <div className="stack">
            <div className="row"><Badge tone={LEVEL_TONE[selectedGroup.level] || 'neutral'}>{selectedGroup.level}</Badge><span className="badge neutral">{selectedGroup.count}×</span></div>
            <div>{selectedGroup.message}</div>
            <div className="kv">
              <div><dt>{t('logs.first_seen')}</dt><dd><DateText value={selectedGroup.first_seen} /></dd></div>
              <div><dt>{t('logs.last_seen')}</dt><dd><DateText value={selectedGroup.last_seen} /></dd></div>
              <div><dt>{t('logs.trace')}</dt><dd className="mono small">{selectedGroup.trace_ids?.join(', ') || '—'}</dd></div>
            </div>
            {selectedGroup.sample_stack && <CodeBlock code={selectedGroup.sample_stack} language="stack" maxHeight={260} />}
          </div>
        </Modal>
      )}
    </>
  );
}
