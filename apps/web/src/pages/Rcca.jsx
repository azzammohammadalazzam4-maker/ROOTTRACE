import { api } from '../api';
import { useApp } from '../context';
import { formatDate, formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Stat, NoProject, useAsync, Confidence, Badge, DateText } from '../ui';

export default function Rcca() {
  const { t, lang, projectId } = useApp();
  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    return api.rcca(projectId);
  }, [projectId]);

  if (!projectId) return <><PageHeader icon="rcca" title={t('rcca.title')} subtitle={t('rcca.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const rcca = data?.rcca;
  if (!rcca) return <><PageHeader icon="rcca" title={t('rcca.title')} subtitle={t('rcca.subtitle')} /><Card><Empty icon="rcca" title={t('rcca.no_data')} text={t('scan.no_scan_hint')} /></Card></>;
  const hypotheses = rcca.hypotheses || [];
  const sources = rcca.data_sources || [];

  return (
    <>
      <PageHeader icon="rcca" title={t('rcca.title')} subtitle={t('rcca.subtitle')}
        actions={<span className="muted small">{t('rcca.created')}: <DateText value={rcca.generated_at} /></span>} />

      <div className="grid stats" style={{ marginBottom: 14 }}>
        <Stat label={t('scan.hypotheses')} value={formatNumber(hypotheses.length, lang)} icon="rcca" />
        <Stat label={t('rcca.evidence')} value={formatNumber(hypotheses.reduce((n, h) => n + (h.evidence?.length || 0), 0), lang)} icon="layers" />
        <Stat label={t('rcca.data_sources')} value={`${sources.filter((s) => s.available).length}/${sources.length}`} hint={t('rcca.available')} icon="database" />
        <Stat label={t('rcca.contradictions')} value={formatNumber(hypotheses.reduce((n, h) => n + (h.contradictions?.length || 0), 0), lang)} icon="findings" tone="tone-warning" />
      </div>

      <div className="grid main-side">
        <div className="stack">
          {hypotheses.length === 0 ? <Card><Empty icon="rcca" title={t('rcca.empty')} text={t('rcca.disclaimer')} /></Card> : hypotheses.map((h, i) => (
            <article className="hypothesis" key={h.id}>
              <div className="hypothesis-head">
                <span className="rank">{i + 1}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <h3>{h.title}</h3>
                  <div className="row" style={{ gap: 10, marginTop: 4 }}>
                    <Confidence value={h.confidence} />
                    <Badge tone={h.confidence_label === 'high' ? 'success' : h.confidence_label === 'medium' ? 'warning' : 'neutral'}>{h.confidence_label}</Badge>
                    {h.file_path && <span className="mono small muted">{h.file_path}{h.evidence?.[0]?.line ? `:${h.evidence[0].line}` : ''}</span>}
                  </div>
                </div>
              </div>
              <div className="hypothesis-body">
                <p>{h.summary}</p>

                {h.evidence?.length > 0 && (
                  <div>
                    <div className="field-label">{t('rcca.evidence')}</div>
                    <div className="evidence-list" style={{ marginTop: 5 }}>
                      {h.evidence.map((e, j) => (
                        <div key={j} className="evidence-item">
                          {e.description}
                          <small>{e.source}{e.file ? ` · ${e.file}${e.line ? `:${e.line}` : ''}` : ''} · weight {e.weight}</small>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {h.contradictions?.length > 0 && (
                  <div className="contradictions">
                    <strong>{t('rcca.contradictions')}</strong>
                    <ul>{h.contradictions.map((c, j) => <li key={j}>{c}</li>)}</ul>
                  </div>
                )}

                {h.propagation?.length > 0 && (
                  <div>
                    <div className="field-label">{t('rcca.propagation')}</div>
                    <div className="stack" style={{ gap: 2, marginTop: 4 }}>{h.propagation.map((p, j) => <div key={j} className="small muted">→ {p}</div>)}</div>
                  </div>
                )}

                <div className="notice success"><Icon name="arrow" size={15} /><span><strong>{t('rcca.next_action')}:</strong> {h.next_action}</span></div>

                {h.score_breakdown?.length > 0 && (
                  <div>
                    <div className="field-label">{t('rcca.score')}</div>
                    <div className="score-chips" style={{ marginTop: 5 }}>
                      {h.score_breakdown.map((s, j) => <span key={j} className="score-chip" title={s.reason}>{s.name} · {s.weight}</span>)}
                    </div>
                  </div>
                )}
                {h.candidate_node && <div className="muted small">{t('rcca.candidate')}: <span className="mono">{h.candidate_node}</span></div>}
              </div>
            </article>
          ))}
        </div>

        <div className="stack">
          <Card title={t('rcca.method')}>
            <p style={{ margin: 0, fontSize: 12.4, color: 'var(--text-soft)' }}>{rcca.method}</p>
          </Card>
          <Card title={t('rcca.data_sources')} flush>
            <div style={{ padding: '6px 14px' }}>
              {sources.map((s) => (
                <div key={s.name} className="audit-row">
                  <Badge tone={s.available ? 'success' : 'neutral'}>{s.available ? t('rcca.available') : t('rcca.unavailable')}</Badge>
                  <div style={{ flex: 1 }}>
                    <div>{s.name}</div>
                    <div className="audit-detail">{s.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </Card>
          {(rcca.notes || []).length > 0 && (
            <Card title={t('logs.notes')}>
              <div className="stack" style={{ gap: 6 }}>{rcca.notes.map((n, i) => <div key={i} className="small muted">• {n}</div>)}</div>
            </Card>
          )}
          <div className="notice warning"><Icon name="findings" size={16} /><span>{t('rcca.disclaimer')}</span></div>
        </div>
      </div>
    </>
  );
}
