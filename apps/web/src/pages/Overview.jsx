import { useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatBytes, formatNumber } from '../i18n';
import { PageHeader, Card, Stat, Loader, ErrorBox, Empty, SeverityBadge, TrendBars, Icon, DateText, Confidence, useAsync } from '../ui';

function HealthRing({ score, label, t }) {
  const value = Math.max(0, Math.min(100, Number(score) || 0));
  const c = 2 * Math.PI * 40;
  const color = value >= 80 ? 'var(--accent)' : value >= 60 ? 'var(--warning)' : 'var(--danger)';
  return (
    <div className="health-ring">
      <svg className="ring" viewBox="0 0 100 100" aria-label={`health ${value}`}>
        <circle className="ring-bg" cx="50" cy="50" r="40" />
        <circle className="ring-fg" cx="50" cy="50" r="40" style={{ stroke: color, strokeDasharray: c, strokeDashoffset: c * (1 - value / 100) }} />
        <text className="health-score" x="50" y="56" textAnchor="middle">{value}</text>
      </svg>
      <div>
        <div style={{ fontWeight: 600 }}>{label || t('overview.health')}</div>
        <div className="muted small">{t('overview.health_hint')}</div>
      </div>
    </div>
  );
}

export default function Overview() {
  const { t, lang, project, projectId, navigate, toast, refreshProjects, refreshHealth, settings } = useApp();
  const [scanning, setScanning] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const { data, loading, error, reload } = useAsync(async () => {
    const [overview, projectData] = await Promise.all([
      api.overview(),
      projectId ? api.getProject(projectId) : Promise.resolve(null),
    ]);
    return { overview, projectData };
  }, [projectId, refreshKey]);

  const scan = async () => {
    if (!projectId) { navigate('projects'); return; }
    setScanning(true);
    try {
      await api.scanProject(projectId);
      toast('success', t('scan.completed'));
      setRefreshKey((k) => k + 1);
      await Promise.all([refreshProjects(), refreshHealth()]);
    } catch (e) { toast('error', e.message); }
    finally { setScanning(false); }
  };

  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const overview = data?.overview;
  const counts = overview?.counts || {};
  const projectData = data?.projectData;
  const scans = projectData?.scans || [];
  const lastScan = scans[0];
  const severity = overview?.severity_breakdown || {};
  const languages = (overview?.language_breakdown || []).slice(0, 8);

  if (!overview?.projects?.length) {
    return (
      <>
        <PageHeader icon="overview" title={t('overview.title')} subtitle={t('overview.subtitle')} />
        <Card>
          <Empty icon="projects" title={t('overview.no_projects')} text={t('overview.no_projects_hint')}
            action={<button className="btn primary" onClick={() => navigate('projects')}><Icon name="plus" size={15} />{t('projects.add')}</button>} />
        </Card>
      </>
    );
  }

  const hasProject = !!projectData?.project;
  const health = projectData?.project?.health;
  const topFindings = (overview.top_findings || []).filter((f) => !projectId || f.project_id === projectId).slice(0, 8);
  const fallbackFindings = topFindings.length ? topFindings : (overview.top_findings || []).slice(0, 8);
  const activity = overview.recent_activity || [];
  const totalFindings = projectData?.counts?.findings ?? counts.findings;
  const totalFiles = projectData?.counts?.files ?? counts.files;

  return (
    <>
      <PageHeader
        icon="overview"
        title={t('overview.title')}
        subtitle={t('overview.subtitle')}
        actions={<>
          <button className="btn" onClick={() => navigate('findings')}><Icon name="findings" size={15} />{t('overview.view_findings')}</button>
          <button className="btn primary" onClick={scan} disabled={scanning || !projectId}>
            <Icon name={scanning ? 'refresh' : 'scan'} size={15} />{scanning ? t('scan.running') : t('overview.scan_now')}
          </button>
        </>}
      />

      {settings?.ui_mode !== 'advanced' && (
        <Card title={t('guide.title')} actions={<span className="muted small">{t('guide.subtitle')}</span>}>
          <div className="grid three">
            <div className="stack" style={{ gap: 8 }}>
              <div className="row" style={{ gap: 8 }}><span className="badge neutral">1</span><strong>{t('guide.step1')}</strong></div>
              <div className="small muted">{t('guide.step1_hint')}</div>
              <button className="btn" onClick={() => navigate('projects')}><Icon name="plus" size={14} />{t('projects.add')}</button>
            </div>
            <div className="stack" style={{ gap: 8 }}>
              <div className="row" style={{ gap: 8 }}><span className="badge neutral">2</span><strong>{t('guide.step2')}</strong></div>
              <div className="small muted">{t('guide.step2_hint')}</div>
              <button className="btn" onClick={scan} disabled={scanning || !projectId}><Icon name={scanning ? 'refresh' : 'scan'} size={14} />{t('overview.scan_now')}</button>
            </div>
            <div className="stack" style={{ gap: 8 }}>
              <div className="row" style={{ gap: 8 }}><span className="badge neutral">3</span><strong>{t('guide.step3')}</strong></div>
              <div className="small muted">{t('guide.step3_hint')}</div>
              <button className="btn" onClick={() => navigate('findings')}><Icon name="findings" size={14} />{t('overview.view_findings')}</button>
            </div>
          </div>
        </Card>
      )}

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('overview.total_projects')} value={formatNumber(counts.projects, lang)} hint={`${counts.scans || 0} ${t('overview.scans')}`} icon="projects" />
        <Stat label={t('overview.total_files')} value={formatNumber(totalFiles, lang)} hint={hasProject ? projectData.project.path : ''} icon="files" />
        <Stat label={t('overview.total_findings')} value={formatNumber(totalFindings, lang)} hint={`${counts.critical || 0} ${t('severity.critical')} · ${counts.high || 0} ${t('severity.high')}`} tone={counts.critical ? 'tone-danger' : ''} icon="findings" />
        <Stat label={t('overview.critical')} value={formatNumber(counts.critical, lang)} hint={t('severity.critical')} tone={counts.critical ? 'tone-danger' : 'tone-success'} icon="shield" />
        {settings?.ui_mode === 'advanced' && <>
          <Stat label={t('overview.sessions')} value={formatNumber(counts.sessions, lang)} hint={t('scan.sessions')} icon="play" />
          <Stat label={t('overview.verified_repairs')} value={formatNumber(counts.verified_repairs, lang)} hint={t('nav.repairs')} tone="tone-success" icon="repairs" />
        </>}
      </div>

      <div className="grid main-side">
        <div className="stack">
          <Card title={t('overview.severity')} actions={<span className="muted small">{t('overview.data_note')}</span>}>
            <TrendBars
              items={['critical', 'high', 'medium', 'low', 'info'].map((s) => ({
                key: s, label: t(`severity.${s}`), value: severity[s] || 0,
                tone: s === 'critical' ? 'danger' : s === 'high' ? 'danger' : s === 'medium' ? 'warning' : s === 'low' ? 'info' : 'neutral',
              }))}
              format={(v) => formatNumber(v, lang)}
            />
          </Card>

          <Card title={t('overview.top_findings')} flush actions={<button className="link-btn" onClick={() => navigate('findings')}>{t('common.open')}</button>}>
            {fallbackFindings.length === 0 ? <div className="empty" style={{ padding: 30 }}><p>{t('findings.empty')}</p></div> : (
              <div>
                {fallbackFindings.map((f) => (
                  <div key={f.id} className="finding-row" onClick={() => navigate('findings')}>
                    <SeverityBadge value={f.severity} />
                    <div>
                      <div className="finding-title">{f.title}</div>
                      <div className="finding-sub"><span className="mono">{f.rule_id}</span><span>{f.category}</span></div>
                    </div>
                    <Confidence value={f.confidence} />
                    <div className="finding-loc" title={f.file_path}>{f.file_path}:{f.line}</div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card title={t('overview.languages')} flush>
            {languages.length === 0 ? <div className="empty" style={{ padding: 26 }}><p className="muted">{t('overview.empty_project')}</p></div> : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>{t('common.language')}</th><th className="num">{t('common.files')}</th><th className="num">{t('common.size')}</th><th /></tr></thead>
                  <tbody>
                    {languages.map((l) => (
                      <tr key={l.language}>
                        <td>{l.language}</td>
                        <td className="num">{formatNumber(l.files, lang)}</td>
                        <td className="num">{formatBytes(l.bytes)}</td>
                        <td style={{ width: '38%' }}><span className="bar-track"><span className="bar-fill" style={{ width: `${Math.max(3, (l.files / Math.max(1, languages[0].files)) * 100)}%` }} /></span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        <div className="stack">
          <Card title={t('overview.health')}>
            {hasProject ? (
              <div className="stack">
                <HealthRing score={health?.score} label={project?.name} t={t} />
                {health?.formula && <div className="small muted"><strong>{t('overview.health_formula')}:</strong> {health.formula}</div>}
                <div className="kv">
                  <div><dt>{t('projects.last_scan')}</dt><dd><DateText value={lastScan?.finished_at} /></dd></div>
                  <div><dt>{t('scan.files_indexed')}</dt><dd>{formatNumber(projectData.project.file_count, lang)}</dd></div>
                  <div><dt>{t('scan.node_count')} / {t('scan.edge_count')}</dt><dd>{formatNumber(projectData.counts?.nodes, lang)} / {formatNumber(lastScan?.summary?.edges ?? '—', lang)}</dd></div>
                  <div><dt>{t('common.path')}</dt><dd className="mono small">{projectData.project.path}</dd></div>
                </div>
                <button className="btn" onClick={() => navigate('scan')}><Icon name="scan" size={15} />{t('scan.title')}</button>
              </div>
            ) : <Empty icon="projects" title={t('common.no_project')} text={t('common.no_project_hint')} action={<button className="btn" onClick={() => navigate('projects')}>{t('common.go_projects')}</button>} />}
          </Card>

          <Card title={t('overview.quick_actions')}>
            <div className="stack">
              <button className="btn block" onClick={() => navigate('scan')}><Icon name="scan" size={15} />{t('scan.run')}</button>
              <button className="btn block" onClick={() => navigate('findings')}><Icon name="findings" size={15} />{t('overview.view_findings')}</button>
              <button className="btn block" onClick={() => navigate('graph')}><Icon name="graph" size={15} />{t('nav.graph')}</button>
              <button className="btn block" onClick={() => navigate('reports')}><Icon name="reports" size={15} />{t('overview.generate_report')}</button>
              <button className="btn block" onClick={() => navigate('logs')}><Icon name="logs" size={15} />{t('nav.logs')}</button>
              <button className="btn block" onClick={() => navigate('traces')}><Icon name="traces" size={15} />{t('nav.traces')}</button>
            </div>
          </Card>

          <Card title={t('overview.activity')} flush>
            {activity.length === 0 ? <div className="empty" style={{ padding: 24 }}><p className="muted">{t('overview.no_activity')}</p></div> : (
              <div style={{ padding: '6px 14px' }}>
                {activity.slice(0, 10).map((a, i) => (
                  <div key={i} className="audit-row">
                    <Icon name={a.kind?.startsWith('scan') ? 'scan' : a.kind?.startsWith('repair') ? 'repairs' : a.kind?.startsWith('report') ? 'reports' : 'info'} size={14} />
                    <div style={{ flex: 1 }}>
                      <div>{a.title}</div>
                      <div className="audit-detail">{a.detail}</div>
                    </div>
                    <span className="muted small" style={{ whiteSpace: 'nowrap' }}><DateText value={a.at} /></span>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      </div>

      <div className="notice" style={{ marginTop: 14 }}><Icon name="shield" size={16} /><span>{t('overview.data_note')}</span></div>
    </>
  );
}
