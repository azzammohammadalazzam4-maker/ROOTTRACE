import { useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, Badge, DateText } from '../ui';

const FORMATS = ['html', 'markdown', 'json', 'sarif'];
const TONE = { html: 'info', markdown: 'success', json: 'warning', sarif: 'danger' };

export default function Reports() {
  const { t, projectId, settings, toast } = useApp();
  const [formats, setFormats] = useState(['html', 'markdown', 'json', 'sarif']);
  const [busy, setBusy] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    return api.reports(projectId);
  }, [projectId, refreshKey]);

  const reports = data?.reports || [];

  const toggle = (f) => setFormats((list) => list.includes(f) ? list.filter((x) => x !== f) : [...list, f]);

  const generate = async () => {
    if (!formats.length) return;
    setBusy(true);
    try {
      const res = await api.generateReports(projectId, { formats, language: settings?.language || 'en' });
      toast('success', `${t('toast.report')} · ${res.reports.length}`);
      setRefreshKey((k) => k + 1);
    } catch (e) { toast('error', e.message); }
    finally { setBusy(false); }
  };

  const remove = async (r) => {
    if (!window.confirm(t('reports.delete_confirm'))) return;
    try { await api.deleteReport(r.id); toast('success', t('toast.deleted')); setRefreshKey((k) => k + 1); }
    catch (e) { toast('error', e.message); }
  };

  if (!projectId) return <><PageHeader icon="reports" title={t('reports.title')} subtitle={t('reports.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader icon="reports" title={t('reports.title')} subtitle={t('reports.subtitle')} />

      <div className="grid main-side">
        <div className="stack">
          <Card title={t('reports.generate')} actions={<button className="btn primary" onClick={generate} disabled={busy || !formats.length}><Icon name={busy ? 'refresh' : 'reports'} size={15} />{t('reports.generate')}</button>}>
            <div className="stack">
              <div className="field-label">{t('reports.formats')}</div>
              <div className="report-format">
                {FORMATS.map((f) => (
                  <label key={f} className="check-pill">
                    <input type="checkbox" checked={formats.includes(f)} onChange={() => toggle(f)} />
                    <Badge tone={TONE[f]}>{t(`reports.${f}`)}</Badge>
                  </label>
                ))}
              </div>
              <div className="notice"><Icon name="shield" size={15} /><span>{t('reports.local_note')}</span></div>
            </div>
          </Card>

          <Card title={t('nav.reports')} flush>
            {reports.length === 0 ? <Empty icon="reports" title={t('reports.empty')} text={t('reports.local_note')} /> : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>{t('reports.format')}</th><th>{t('reports.created')}</th><th>{t('reports.generated_path')}</th><th>{t('common.actions')}</th></tr></thead>
                  <tbody>
                    {reports.map((r) => (
                      <tr key={r.id}>
                        <td><Badge tone={TONE[r.format] || 'neutral'}>{t(`reports.${r.format}`) || r.format}</Badge></td>
                        <td><DateText value={r.created_at} /></td>
                        <td className="mono small" style={{ maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={r.path}>{r.path}</td>
                        <td>
                          <div className="row" style={{ gap: 5 }}>
                            <a className="btn sm" href={api.reportUrl(r.id)} target="_blank" rel="noreferrer"><Icon name="external" size={13} />{t('reports.download')}</a>
                            <button className="btn sm danger" onClick={() => remove(r)}><Icon name="trash" size={13} /></button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        <div className="stack">
          <Card title={t('reports.formats')}>
            <div className="stack" style={{ gap: 8 }}>
              <div className="row"><Badge tone="info">HTML</Badge><span className="small muted">{t('reports.html')}</span></div>
              <div className="row"><Badge tone="success">Markdown</Badge><span className="small muted">{t('reports.markdown')}</span></div>
              <div className="row"><Badge tone="warning">JSON</Badge><span className="small muted">{t('reports.json')}</span></div>
              <div className="row"><Badge tone="danger">SARIF</Badge><span className="small muted">{t('reports.sarif')}</span></div>
            </div>
          </Card>
          <Card title={t('settings.privacy')}>
            <div className="small muted">{t('settings.privacy_text')}</div>
          </Card>
          <Card title={t('limitations')}>
            <div className="small muted">{t('reports.limitations_text')}</div>
          </Card>
        </div>
      </div>
    </>
  );
}
