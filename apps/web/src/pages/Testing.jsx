import { useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, StatusBadge, Badge, DateText } from '../ui';

export default function Testing() {
  const { t, projectId, settings, toast, navigate } = useApp();
  const [command, setCommand] = useState('');
  const [timeoutSecs, setTimeoutSecs] = useState(120);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    const [sessions, repairs] = await Promise.all([api.sessions(projectId), api.repairs(projectId)]);
    return { sessions: sessions.sessions || [], repairs: repairs.repairs || [] };
  }, [projectId, refreshKey]);

  const run = async () => {
    if (!command.trim() || !approved) return;
    setBusy(true);
    try {
      const session = await api.runCommand(projectId, { command: command.trim(), timeout_secs: Number(timeoutSecs) || 120, isolation: 'host' });
      toast(session.status === 'passed' ? 'success' : 'info', `${t('testing.finished')}: ${t(`status.${session.status}`)}`);
      setRefreshKey((k) => k + 1);
    } catch (e) { toast('error', e.message); }
    finally { setBusy(false); }
  };

  if (!projectId) return <><PageHeader icon="play" title={t('testing.title')} subtitle={t('testing.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const sessions = data?.sessions || [];
  const repairs = data?.repairs || [];
  const verified = repairs.filter((r) => r.status === 'tested_verified' || r.status === 'applied').length;
  const failed = repairs.filter((r) => r.status === 'test_failed').length;
  const host = settings?.security?.allow_host_execution === true;

  return (
    <>
      <PageHeader icon="play" title={t('testing.title')} subtitle={t('testing.subtitle')}
        actions={<button className="btn" onClick={() => navigate('repairs')}><Icon name="repairs" size={15} />{t('nav.repairs')}</button>} />

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('testing.sessions')} value={sessions.length} icon="play" />
        <Stat label={t('testing.verified')} value={verified} tone="tone-success" icon="check" />
        <Stat label={t('testing.failed')} value={failed} tone={failed ? 'tone-danger' : ''} icon="findings" />
        <Stat label={t('testing.policy')} value={host ? t('common.enabled') : t('common.disabled')} icon="shield" />
      </div>

      <div className="grid main-side">
        <div className="stack">
          <Card title={t('testing.run')}>
            <div className="stack">
              <div className="notice"><Icon name="shield" size={15} /><span>{t('testing.isolation_note')}</span></div>
              <div>
                <div className="field-label">{t('testing.command')}</div>
                <input type="text" value={command} placeholder={t('scan.command_placeholder')} onChange={(e) => setCommand(e.target.value)} />
              </div>
              <div className="row" style={{ alignItems: 'flex-end' }}>
                <div style={{ width: 170 }}>
                  <div className="field-label">{t('scan.timeout')}</div>
                  <input type="number" min="5" max="3600" value={timeoutSecs} onChange={(e) => setTimeoutSecs(Number(e.target.value) || 120)} />
                </div>
                <label className="check-pill">
                  <input type="checkbox" checked={approved} onChange={(e) => setApproved(e.target.checked)} />
                  {t('testing.approve')}
                </label>
                <button className="btn primary" onClick={run} disabled={busy || !approved || !command.trim()} style={{ marginInlineStart: 'auto' }}>
                  <Icon name={busy ? 'refresh' : 'play'} size={14} />{t('testing.run')}
                </button>
              </div>
              {!host && <div className="small muted">{t('scan.confirm_host_hint')}</div>}
            </div>
          </Card>

          <Card title={t('testing.sessions')} flush>
            {sessions.length === 0 ? <Empty icon="play" title={t('scan.no_sessions')} text={t('testing.sessions_hint')} /> : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>{t('testing.command')}</th><th>{t('common.status')}</th><th>{t('testing.exit')}</th><th>{t('scan.duration')}</th><th>{t('common.time')}</th></tr></thead>
                  <tbody>
                    {sessions.map((s) => (
                      <tr key={s.id}>
                        <td className="mono small" style={{ maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={s.command}>{s.command}</td>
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
        </div>

        <div className="stack">
          <Card title={t('testing.verification')}>
            <div className="stack" style={{ gap: 8 }}>
              <div className="row between"><span className="small muted">{t('repairs.verified')}</span><Badge tone="success">{verified}</Badge></div>
              <div className="row between"><span className="small muted">{t('repairs.failed')}</span><Badge tone={failed ? 'danger' : 'neutral'}>{failed}</Badge></div>
              <div className="row between"><span className="small muted">{t('repairs.proposed')}</span><Badge tone="info">{repairs.length}</Badge></div>
              <button className="btn" onClick={() => navigate('repairs')}><Icon name="repairs" size={14} />{t('testing.open_repairs')}</button>
            </div>
          </Card>
          <Card title={t('testing.policy')}>
            <div className="stack" style={{ gap: 7 }}>
              <div className="row between"><span className="small muted">{t('settings.host_exec')}</span><Badge tone={host ? 'warning' : 'success'}>{host ? t('common.enabled') : t('common.disabled')}</Badge></div>
              <div className="row between"><span className="small muted">{t('settings.network_tests')}</span><Badge tone={settings?.security?.allow_network_during_tests ? 'warning' : 'success'}>{settings?.security?.allow_network_during_tests ? t('common.enabled') : t('common.disabled')}</Badge></div>
              <div className="small muted">{t('scan.session_hint')}</div>
            </div>
          </Card>
        </div>
      </div>
    </>
  );
}
