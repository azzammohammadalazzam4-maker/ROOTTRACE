import { useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, StatusBadge, DateText, Badge } from '../ui';

export default function History() {
  const { t, projectId, toast } = useApp();
  const [refreshKey, setRefreshKey] = useState(0);
  const [gitBusy, setGitBusy] = useState(false);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    const [scans, sessions, commits, activity] = await Promise.all([
      api.scans(projectId, 50),
      api.sessions(projectId),
      api.commits(projectId),
      api.activity(30),
    ]);
    return { scans: scans.scans || [], sessions: sessions.sessions || [], commits: commits.commits || [], activity: activity.items || [] };
  }, [projectId, refreshKey]);

  const importGit = async () => {
    setGitBusy(true);
    try { await api.importCommits(projectId); toast('success', t('toast.imported')); setRefreshKey((k) => k + 1); }
    catch (e) { toast('error', e.message); }
    finally { setGitBusy(false); }
  };

  if (!projectId) return <><PageHeader icon="clock" title={t('history.title')} subtitle={t('history.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const scans = data?.scans || [];
  const sessions = data?.sessions || [];
  const commits = data?.commits || [];
  const activity = data?.activity || [];

  return (
    <>
      <PageHeader icon="clock" title={t('history.title')} subtitle={t('history.subtitle')} />

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('history.scans')} value={scans.length} icon="scan" />
        <Stat label={t('history.sessions')} value={sessions.length} icon="play" />
        <Stat label={t('history.commits')} value={commits.length} icon="git" />
        <Stat label={t('history.activity')} value={activity.length} icon="layers" />
      </div>

      <div className="stack">
        <Card title={t('history.scans')} flush>
          {scans.length === 0 ? <Empty icon="scan" title={t('scan.no_scan')} text={t('scan.no_scan_hint')} /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>{t('scan.finished')}</th><th>{t('common.status')}</th><th>{t('common.files')}</th><th>{t('common.findings')}</th><th>{t('scan.duration')}</th><th>{t('scan.nodes_edges')}</th></tr></thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td className="small"><DateText value={s.finished_at} /></td>
                      <td><StatusBadge value={s.status} /></td>
                      <td className="num">{s.file_count ?? 0}</td>
                      <td className="num">{s.finding_count ?? 0}</td>
                      <td className="small muted">{s.duration_ms ?? 0} {t('common.ms')}</td>
                      <td className="small muted">{s.summary?.nodes ?? 0} / {s.summary?.edges ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title={t('history.sessions')} flush>
          {sessions.length === 0 ? <Empty icon="play" title={t('scan.no_sessions')} text={t('testing.sessions_hint')} /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>{t('testing.command')}</th><th>{t('common.status')}</th><th>{t('testing.exit')}</th><th>{t('scan.duration')}</th><th>{t('common.time')}</th></tr></thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="mono small" style={{ maxWidth: 340, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={s.command}>{s.command}</td>
                      <td><StatusBadge value={s.status} /></td>
                      <td className="mono small">{s.exit_code ?? '—'}</td>
                      <td className="small muted">{s.duration_ms} {t('common.ms')}</td>
                      <td className="small muted"><DateText value={s.started_at} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title={t('scan.git')} actions={<button className="btn" onClick={importGit} disabled={gitBusy}><Icon name="git" size={14} />{t('scan.import_git')}</button>} flush>
          {commits.length === 0 ? <Empty icon="git" title={t('history.no_commits')} text={t('history.no_commits_hint')} /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>{t('history.commit')}</th><th>{t('history.author')}</th><th>{t('common.time')}</th><th>{t('history.message')}</th><th>{t('common.files')}</th></tr></thead>
                <tbody>
                  {commits.map((c) => (
                    <tr key={c.hash}>
                      <td className="mono">{c.hash.slice(0, 8)}</td>
                      <td>{c.author}</td>
                      <td className="small"><DateText value={c.date} /></td>
                      <td>{c.message}</td>
                      <td className="num">{c.files?.length ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title={t('history.activity')}>
          {activity.length === 0 ? <div className="small muted">{t('overview.no_activity')}</div> : (
            <div className="stack" style={{ gap: 7 }}>
              {activity.map((a, i) => (
                <div key={`${a.at}-${i}`} className="row between">
                  <div className="row" style={{ gap: 8 }}>
                    <Badge tone="neutral">{a.action}</Badge>
                    <span className="small muted">{a.detail}</span>
                  </div>
                  <span className="small muted"><DateText value={a.at} /></span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
