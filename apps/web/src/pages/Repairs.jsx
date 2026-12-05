import { useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, StatusBadge, Badge, CodeBlock, Modal, DateText } from '../ui';

export default function Repairs() {
  const { t, lang, projectId, navigate, toast } = useApp();
  const [busy, setBusy] = useState({});
  const [applyTarget, setApplyTarget] = useState(null);
  const [applyText, setApplyText] = useState('');
  const [runTests, setRunTests] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    return api.repairs(projectId);
  }, [projectId, refreshKey]);

  const repairs = data?.repairs || [];

  const verify = async (r) => {
    setBusy((b) => ({ ...b, [r.id]: 'verify' }));
    try {
      const res = await api.verifyRepair(r.id, { run_tests: runTests });
      toast(res.verification?.status === 'verified' ? 'success' : 'info', `${t('toast.verified')}: ${t(`status.${res.verification?.status || 'failed'}`)}`);
      setRefreshKey((k) => k + 1);
    } catch (e) { toast('error', e.message); }
    finally { setBusy((b) => ({ ...b, [r.id]: null })); }
  };

  const apply = async () => {
    if (!applyTarget || applyText !== 'APPLY') return;
    setBusy((b) => ({ ...b, [applyTarget.id]: 'apply' }));
    try {
      await api.applyRepair(applyTarget.id, 'APPLY');
      toast('success', t('toast.applied'));
      setApplyTarget(null); setApplyText('');
      setRefreshKey((k) => k + 1);
    } catch (e) { toast('error', e.message); }
    finally { setBusy((b) => ({ ...b, [applyTarget?.id]: null })); }
  };

  const rollback = async (r) => {
    if (!window.confirm(`${t('repairs.rollback')}?`)) return;
    setBusy((b) => ({ ...b, [r.id]: 'rollback' }));
    try {
      await api.rollbackRepair(r.id);
      toast('success', t('toast.rolledback'));
      setRefreshKey((k) => k + 1);
    } catch (e) { toast('error', e.message); }
    finally { setBusy((b) => ({ ...b, [r.id]: null })); }
  };

  if (!projectId) return <><PageHeader icon="repairs" title={t('repairs.title')} subtitle={t('repairs.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const counts = repairs.reduce((acc, r) => { acc[r.status] = (acc[r.status] || 0) + 1; return acc; }, {});

  return (
    <>
      <PageHeader icon="repairs" title={t('repairs.title')} subtitle={t('repairs.subtitle')}
        actions={<button className="btn" onClick={() => navigate('findings')}><Icon name="findings" size={15} />{t('nav.findings')}</button>} />

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('repairs.proposed')} value={formatNumber(counts.proposed || 0, lang)} icon="repairs" />
        <Stat label={t('repairs.verified')} value={formatNumber((counts.tested_verified || 0) + (counts.applied || 0), lang)} tone="tone-success" icon="check" />
        <Stat label={t('repairs.failed')} value={formatNumber(counts.test_failed || 0, lang)} tone={(counts.test_failed || 0) ? 'tone-danger' : ''} icon="findings" />
        <Stat label={t('repairs.applied')} value={formatNumber(counts.applied || 0, lang)} icon="shield" />
      </div>

      {repairs.length === 0 ? (
        <Card><Empty icon="repairs" title={t('repairs.empty')} text={t('repairs.empty_hint')}
          action={<button className="btn primary" onClick={() => navigate('findings')}><Icon name="findings" size={15} />{t('nav.findings')}</button>} /></Card>
      ) : (
        <div className="stack">
          <label className="check-pill" style={{ alignSelf: 'flex-start' }}>
            <input type="checkbox" checked={runTests} onChange={(e) => setRunTests(e.target.checked)} />
            {t('repairs.run_tests')} <span className="muted small">— {t('repairs.run_tests_hint')}</span>
          </label>
          {repairs.map((r) => {
            const verification = r.verification;
            return (
              <Card key={r.id} title={r.title} actions={<>
                <StatusBadge value={r.status} />
                <Badge tone={r.risk === 'critical' || r.risk === 'high' ? 'danger' : r.risk === 'medium' ? 'warning' : 'info'}>{t('repairs.risk')}: {t(`severity.${r.risk}`)}</Badge>
              </>}>
                <div className="stack">
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-soft)' }}>{r.rationale}</p>

                  <div className="row" style={{ gap: 8 }}>
                    <span className="muted small">{t('repairs.files')}:</span>
                    {(r.files || []).map((f) => <span key={f} className="badge neutral mono">{f}</span>)}
                  </div>

                  {r.side_effects?.length > 0 && (
                    <div className="notice warning"><Icon name="findings" size={15} /><div className="stack" style={{ gap: 3 }}>
                      <strong className="small">{t('repairs.side_effects')}</strong>
                      {r.side_effects.map((s, i) => <span key={i} className="small">{s}</span>)}
                    </div></div>
                  )}

                  <CodeBlock code={r.patch} language="diff" maxHeight={170} />

                  {verification && (
                    <div>
                      <div className="row between" style={{ marginBottom: 5 }}>
                        <span className="field-label">{t('repairs.verification')}</span>
                        <StatusBadge value={verification.status} />
                      </div>
                      <div className="table-wrap" style={{ border: '1px solid var(--line)' }}>
                        <table>
                          <thead><tr><th>{t('repairs.checks')}</th><th>{t('common.status')}</th><th>{t('common.details')}</th></tr></thead>
                          <tbody>
                            {verification.checks.map((c, i) => (
                              <tr key={i}><td className="mono small">{c.name}</td><td><StatusBadge value={c.status} /></td><td className="small muted">{c.detail}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      {verification.notes?.length > 0 && <div className="small muted" style={{ marginTop: 5 }}>{verification.notes.join(' · ')}</div>}
                    </div>
                  )}

                  {r.backup_paths?.length > 0 && (
                    <div className="small muted">{t('repairs.backups')}: <span className="mono">{r.backup_paths.join(', ')}</span></div>
                  )}

                  <div className="row">
                    <button className="btn" onClick={() => verify(r)} disabled={!!busy[r.id] || r.status === 'applied' || r.status === 'rolled_back'}>
                      <Icon name={busy[r.id] === 'verify' ? 'refresh' : 'check'} size={14} />{t('repairs.verify')}
                    </button>
                    <button className="btn primary" onClick={() => { setApplyTarget(r); setApplyText(''); }} disabled={!!busy[r.id] || r.status === 'applied' || r.status === 'rolled_back'}>
                      <Icon name="repairs" size={14} />{t('repairs.apply')}
                    </button>
                    {r.status === 'applied' && <button className="btn warning" onClick={() => rollback(r)} disabled={!!busy[r.id]}><Icon name="refresh" size={14} />{t('repairs.rollback')}</button>}
                    <span className="muted small" style={{ marginInlineStart: 'auto' }}>{t('repairs.created')}: <DateText value={r.created_at} /></span>
                  </div>
                  <div className="muted small">{t('repairs.verify_hint')}</div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {applyTarget && (
        <Modal title={t('repairs.apply')} onClose={() => { setApplyTarget(null); setApplyText(''); }}
          footer={<>
            <button className="btn" onClick={() => { setApplyTarget(null); setApplyText(''); }}>{t('common.cancel')}</button>
            <button className="btn danger" disabled={applyText !== 'APPLY' || !!busy[applyTarget.id]} onClick={apply}><Icon name="repairs" size={14} />{t('common.apply')}</button>
          </>}>
          <div className="stack">
            <div className="notice danger"><Icon name="findings" size={16} /><span>{t('repairs.apply_confirm')}</span></div>
            <div className="mono small">{applyTarget.files.join(', ')}</div>
            <input type="text" value={applyText} placeholder={t('repairs.type_apply')} onChange={(e) => setApplyText(e.target.value)} />
            <div className="muted small">{t('repairs.apply_confirm_hint')}</div>
          </div>
        </Modal>
      )}
    </>
  );
}
