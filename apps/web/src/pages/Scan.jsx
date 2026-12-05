import { useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatBytes, formatDate, formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Tabs, Stat, StatusBadge, DateText, NoProject, Field, useAsync } from '../ui';

export default function Scan() {
  const { t, lang, projectId, project, toast, settings, refreshProjects, refreshHealth } = useApp();
  const [tab, setTab] = useState('scan');
  const [scanning, setScanning] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [runForm, setRunForm] = useState({ command: '', timeout: 120, confirm: false });
  const [running, setRunning] = useState(false);
  const [gitBusy, setGitBusy] = useState(false);
  const [openSession, setOpenSession] = useState(null);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    const [detail, sessions, commits] = await Promise.all([
      api.getProject(projectId),
      api.sessions(projectId),
      api.commits(projectId),
    ]);
    return { detail, sessions: sessions.sessions, commits: commits.commits };
  }, [projectId, refreshKey]);

  if (!projectId) return <><PageHeader icon="scan" title={t('scan.title')} subtitle={t('scan.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const detail = data?.detail;
  const scans = detail?.scans || [];
  const last = scans[0];
  const summary = last?.summary || {};
  const sessions = data?.sessions || [];
  const commits = data?.commits || [];
  const hostAllowed = settings?.security?.allow_host_execution === true;

  const scan = async () => {
    setScanning(true);
    try {
      await api.scanProject(projectId, { include_git: true });
      toast('success', t('scan.completed'));
      setRefreshKey((k) => k + 1);
      await Promise.all([refreshProjects(), refreshHealth()]);
    } catch (e) { toast('error', e.message); }
    finally { setScanning(false); }
  };

  const run = async () => {
    if (!runForm.command.trim() || !runForm.confirm) return;
    setRunning(true);
    try {
      const res = await api.runCommand(projectId, { command: runForm.command, timeout_secs: Number(runForm.timeout), confirm: 'RUN' });
      toast(res.session.status === 'passed' ? 'success' : 'info', `${res.session.status} · exit ${res.session.exit_code ?? 'n/a'}`);
      setRefreshKey((k) => k + 1);
      setOpenSession(res.session.id);
    } catch (e) { toast('error', e.message); }
    finally { setRunning(false); }
  };

  const importGit = async () => {
    setGitBusy(true);
    try {
      await api.importCommits(projectId);
      toast('success', t('toast.imported'));
      setRefreshKey((k) => k + 1);
    } catch (e) { toast('error', e.message); }
    finally { setGitBusy(false); }
  };

  return (
    <>
      <PageHeader
        icon="scan"
        title={t('scan.title')}
        subtitle={t('scan.subtitle')}
        actions={<>
          <span className="muted small">{project?.name}</span>
          <button className="btn primary" onClick={scan} disabled={scanning}>
            <Icon name={scanning ? 'refresh' : 'scan'} size={15} />{scanning ? t('scan.running') : t('scan.run')}
          </button>
        </>}
      />

      <Tabs active={tab} onChange={setTab} tabs={[
        { id: 'scan', label: t('scan.last_result'), icon: 'scan' },
        { id: 'sessions', label: t('scan.sessions'), icon: 'play', count: sessions.length },
        { id: 'git', label: t('scan.git'), icon: 'git', count: commits.length },
      ]} />

      {tab === 'scan' && (
        <div className="stack">
          {!last ? (
            <Card><Empty icon="scan" title={t('scan.no_scan')} text={t('scan.no_scan_hint')} action={<button className="btn primary" onClick={scan} disabled={scanning}><Icon name="scan" size={15} />{t('scan.run')}</button>} /></Card>
          ) : (
            <>
              <div className="grid stats">
                <Stat label={t('scan.files_indexed')} value={formatNumber(last.file_count, lang)} hint={formatBytes(project?.total_bytes)} icon="files" />
                <Stat label={t('scan.reviewed')} value={formatNumber(summary.reviewed_files, lang)} hint={formatBytes(summary.source_bytes)} icon="code" />
                <Stat label={t('scan.node_count')} value={formatNumber(summary.nodes, lang)} hint={`${formatNumber(summary.edges, lang)} ${t('scan.edge_count')}`} icon="graph" />
                <Stat label={t('scan.cycle_count')} value={formatNumber(summary.cycles, lang)} hint={t('nav.graph')} tone={summary.cycles ? 'tone-warning' : ''} icon="refresh" />
                <Stat label={t('scan.hypotheses')} value={formatNumber(summary.hypotheses, lang)} hint={t('nav.rcca')} icon="rcca" />
                <Stat label={t('scan.health')} value={formatNumber(summary.health, lang)} hint={last.status} tone={(summary.health || 0) >= 80 ? 'tone-success' : 'tone-warning'} icon="shield" />
                <Stat label={t('common.findings')} value={formatNumber(last.finding_count, lang)} hint={formatDate(last.finished_at, lang)} icon="findings" />
                <Stat label={t('scan.duration')} value={`${formatNumber(last.duration_ms, lang)} ${t('common.ms')}`} hint={t('scan.finished')} icon="clock" />
              </div>

              {(summary.warnings?.length > 0) && (
                <Card title={t('scan.warnings')}>
                  <div className="stack" style={{ gap: 6 }}>
                    {summary.warnings.map((w, i) => <div key={i} className="notice warning"><Icon name="findings" size={15} /><span>{w}</span></div>)}
                  </div>
                </Card>
              )}

              <Card title={t('scan.stats')}>
                <div className="grid three">
                  <div className="kv">
                    <div><dt>{t('scan.files_indexed')}</dt><dd>{formatNumber(summary.files_seen ?? last.file_count, lang)}</dd></div>
                    <div><dt>{t('scan.reviewed')}</dt><dd>{formatNumber(summary.reviewed_files, lang)}</dd></div>
                    <div><dt>{t('scan.source_bytes')}</dt><dd>{formatBytes(summary.source_bytes)}</dd></div>
                    <div><dt>{t('scan.skipped')} · secret</dt><dd>{formatNumber(summary.skipped_secret, lang)}</dd></div>
                  </div>
                  <div className="kv">
                    <div><dt>{t('scan.skipped')} · binary</dt><dd>{formatNumber(summary.skipped_binary, lang)}</dd></div>
                    <div><dt>{t('scan.skipped')} · large</dt><dd>{formatNumber(summary.skipped_large, lang)}</dd></div>
                    <div><dt>{t('scan.skipped')} · excluded</dt><dd>{formatNumber(summary.skipped_excluded, lang)}</dd></div>
                    <div><dt>{t('common.status')}</dt><dd><StatusBadge value={last.status} /></dd></div>
                  </div>
                  <div className="kv">
                    <div><dt>{t('scan.started') || 'Started'}</dt><dd><DateText value={last.started_at} /></dd></div>
                    <div><dt>{t('scan.finished')}</dt><dd><DateText value={last.finished_at} /></dd></div>
                    <div><dt>{t('common.size')}</dt><dd>{formatBytes(project?.total_bytes)}</dd></div>
                    <div><dt>{t('scan.hypotheses')}</dt><dd>{formatNumber(summary.hypotheses, lang)}</dd></div>
                  </div>
                </div>
              </Card>

              <Card title={t('scan.history')} flush>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>{t('scan.finished')}</th><th className="num">{t('common.files')}</th><th className="num">{t('common.findings')}</th><th className="num">{t('scan.duration')}</th><th>{t('common.status')}</th></tr></thead>
                    <tbody>
                      {scans.map((s) => (
                        <tr key={s.id}>
                          <td><DateText value={s.finished_at} /></td>
                          <td className="num">{formatNumber(s.file_count, lang)}</td>
                          <td className="num">{formatNumber(s.finding_count, lang)}</td>
                          <td className="num">{formatNumber(s.duration_ms, lang)} ms</td>
                          <td><StatusBadge value={s.status} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            </>
          )}
        </div>
      )}

      {tab === 'sessions' && (
        <div className="stack">
          <Card title={t('scan.run_command')}>
            <div className="stack">
              <div className="notice"><Icon name="shield" size={16} /><span>{t('scan.session_hint')}</span></div>
              {!hostAllowed && <div className="notice warning"><Icon name="findings" size={16} /><span>{t('scan.confirm_host_hint')}</span></div>}
              <div className="row" style={{ alignItems: 'flex-end' }}>
                <div style={{ flex: 1, minWidth: 220 }}>
                  <Field label={t('scan.run_command')}><input type="text" value={runForm.command} placeholder={t('scan.command_placeholder')} onChange={(e) => setRunForm({ ...runForm, command: e.target.value })} /></Field>
                </div>
                <div style={{ width: 130 }}>
                  <Field label={t('scan.timeout')}><input type="number" min="1" max="3600" value={runForm.timeout} onChange={(e) => setRunForm({ ...runForm, timeout: e.target.value })} /></Field>
                </div>
                <button className="btn primary" disabled={!hostAllowed || running || !runForm.command.trim() || !runForm.confirm} onClick={run}>
                  <Icon name={running ? 'refresh' : 'play'} size={15} />{running ? t('common.loading') : t('common.run')}
                </button>
              </div>
              <label className="check-pill" style={{ alignSelf: 'flex-start' }}>
                <input type="checkbox" checked={runForm.confirm} onChange={(e) => setRunForm({ ...runForm, confirm: e.target.checked })} />
                {t('scan.confirm_host')}
              </label>
            </div>
          </Card>

          <Card title={t('scan.sessions')} flush>
            {sessions.length === 0 ? <div className="empty" style={{ padding: 30 }}><p className="muted">{t('scan.no_sessions')}</p></div> : (
              <div>
                {sessions.map((s) => (
                  <div key={s.id} style={{ borderBottom: '1px solid var(--line)' }}>
                    <div className="row between" style={{ padding: '9px 14px', cursor: 'pointer' }} onClick={() => setOpenSession(openSession === s.id ? null : s.id)}>
                      <div style={{ minWidth: 0 }}>
                        <div className="mono" style={{ fontSize: 12.3 }}>{s.command}</div>
                        <div className="muted small">{formatDate(s.started_at, lang)} · {formatNumber(s.duration_ms, lang)} ms · {s.isolation}</div>
                      </div>
                      <div className="row" style={{ gap: 8 }}>
                        {s.exit_code !== null && <span className="muted small">exit {s.exit_code}</span>}
                        <StatusBadge value={s.status} />
                      </div>
                    </div>
                    {openSession === s.id && (
                      <div style={{ padding: '0 14px 12px' }}>
                        {s.stdout && <pre className="session-output">{s.stdout}</pre>}
                        {s.stderr && <pre className="session-output" style={{ borderColor: 'rgba(255,93,108,.4)' }}>{s.stderr}</pre>}
                        {(s.notes || []).map((n, i) => <div key={i} className="muted small" style={{ marginTop: 4 }}>• {n}</div>)}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {tab === 'git' && (
        <div className="stack">
          <Card title={t('scan.git')} actions={<button className="btn" onClick={importGit} disabled={gitBusy}><Icon name={gitBusy ? 'refresh' : 'git'} size={15} />{t('scan.import_git')}</button>}>
            <p className="muted small" style={{ margin: 0 }}>{t('scan.git_note')}</p>
          </Card>
          <Card title={`${t('scan.commits')} (${commits.length})`} flush>
            {commits.length === 0 ? <div className="empty" style={{ padding: 30 }}><p className="muted">{t('common.none')}</p></div> : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Hash</th><th>{t('common.source')}</th><th>{t('common.time')}</th><th>Message</th><th className="num">{t('common.files')}</th></tr></thead>
                  <tbody>
                    {commits.map((c) => (
                      <tr key={c.hash}>
                        <td className="mono">{c.hash.slice(0, 8)}</td>
                        <td>{c.author}</td>
                        <td><DateText value={c.date} /></td>
                        <td>{c.message}</td>
                        <td className="num">{c.files?.length ?? 0}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
