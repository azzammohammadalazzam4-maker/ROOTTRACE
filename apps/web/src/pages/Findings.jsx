import { useMemo, useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatNumber } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, SeverityBadge, Confidence, Drawer, Modal, CodeBlock, SourceContext, NoProject, useAsync, useDebounced, StatusBadge } from '../ui';

export default function Findings() {
  const { t, lang, projectId, project, navigate, toast, settings } = useApp();
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [text, setText] = useState('');
  const debounced = useDebounced(text, 250);
  const [selected, setSelected] = useState(null);
  const [source, setSource] = useState({ loading: false, error: null, data: null });
  const [sourceOpen, setSourceOpen] = useState(false);
  const [repairBusy, setRepairBusy] = useState(false);
  const [ai, setAi] = useState({ busy: false, error: null, data: null });

  const { data, loading, error, reload } = useAsync(async () => {
    if (!projectId) return null;
    return api.findings(projectId, { severity, category, text: debounced });
  }, [projectId, severity, category, debounced]);

  const findings = data?.findings || [];
  const categories = useMemo(() => ['syntax', 'type', 'dependency', 'runtime', 'configuration', 'security', 'logic', 'maintainability', 'test', 'data', 'performance'], []);

  const openFinding = async (f) => {
    setSelected(f);
    setAi({ busy: false, error: null, data: null });
    setSource({ loading: true, error: null, data: null });
    try {
      const content = await api.fileContent(projectId, f.file_path);
      setSource({ loading: false, error: null, data: content });
    } catch (e) {
      setSource({ loading: false, error: e, data: null });
    }
  };

  const propose = async () => {
    if (!selected) return;
    setRepairBusy(true);
    try {
      await api.proposeRepair(projectId, selected.id);
      toast('success', t('findings.repair_created'));
      setSelected(null);
      navigate('repairs');
    } catch (e) { toast('error', e.message); }
    finally { setRepairBusy(false); }
  };

  const askAi = async () => {
    if (!selected) return;
    if (settings?.ai?.allow_remote && !window.confirm(t('findings.ai_remote_confirm'))) return;
    setAi({ busy: true, error: null, data: null });
    try {
      const res = await api.aiSuggest({
        project: { name: project?.name, path: project?.path, frameworks: project?.frameworks },
        finding: {
          rule_id: selected.rule_id, severity: selected.severity, category: selected.category, title: selected.title,
          description: selected.description, evidence: selected.evidence, suggestion: selected.suggestion,
          file_path: selected.file_path, line: selected.line, confidence: selected.confidence,
        },
        source_excerpt: source.data?.content ? source.data.content.split(/\r?\n/).slice(Math.max(0, selected.line - 12), selected.line + 12).join('\n') : null,
      });
      setAi({ busy: false, error: null, data: res });
    } catch (e) { setAi({ busy: false, error: e, data: null }); }
  };

  if (!projectId) return <><PageHeader icon="findings" title={t('findings.title')} subtitle={t('findings.subtitle')} /><Card><NoProject /></Card></>;
  if (loading && !data) return <Loader />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader
        icon="findings"
        title={t('findings.title')}
        subtitle={t('findings.subtitle')}
        actions={<span className="badge neutral">{formatNumber(findings.length, lang)} {t('common.findings')}</span>}
      />

      <div className="toolbar">
        <input type="search" className="grow" placeholder={t('findings.search')} value={text} onChange={(e) => setText(e.target.value)} />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label={t('findings.severity')}>
          <option value="">{t('findings.severity')}: {t('common.all')}</option>
          {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{t(`severity.${s}`)}</option>)}
        </select>
        <select value={category} onChange={(e) => setCategory(e.target.value)} aria-label={t('findings.category')}>
          <option value="">{t('findings.category')}: {t('common.all')}</option>
          {categories.map((c) => <option key={c} value={c}>{t(`category.${c}`)}</option>)}
        </select>
        {(severity || category || text) && <button className="btn sm ghost" onClick={() => { setSeverity(''); setCategory(''); setText(''); }}>{t('common.clear')}</button>}
      </div>

      <Card flush>
        {findings.length === 0 ? <Empty icon="check" title={t('findings.empty')} text={t('findings.confidence_note')} /> : (
          <div>
            <div className="finding-row" style={{ cursor: 'default', background: 'var(--bg-soft)', fontSize: 10.8, color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: '.5px' }}>
              <span>{t('findings.severity')}</span><span>{t('findings.title_col')}</span><span>{t('findings.confidence')}</span><span style={{ textAlign: 'end' }}>{t('findings.location')}</span>
            </div>
            {findings.map((f) => (
              <div key={f.id} className="finding-row" onClick={() => openFinding(f)}>
                <SeverityBadge value={f.severity} />
                <div>
                  <div className="finding-title">{f.title}</div>
                  <div className="finding-sub">
                    <span className="mono">{f.rule_id}</span>
                    <span>{t(`category.${f.category}`)}</span>
                    <span>{f.engine}</span>
                  </div>
                </div>
                <Confidence value={f.confidence} />
                <div className="finding-loc" title={`${f.file_path}:${f.line}`}>{f.file_path}:{f.line}</div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {selected && (
        <Drawer
          title={t('findings.detail')}
          onClose={() => setSelected(null)}
          footer={<>
            <button className="btn sm" onClick={() => setSourceOpen(true)}><Icon name="code" size={14} />{t('findings.view_source')}</button>
            <button className="btn sm" onClick={askAi} disabled={ai.busy}><Icon name={ai.busy ? 'refresh' : 'rcca'} size={14} />{t('findings.ai_suggest')}</button>
            <button className="btn sm primary" onClick={propose} disabled={repairBusy}><Icon name="repairs" size={14} />{t('findings.propose_repair')}</button>
          </>}
        >
          <div className="stack">
            <div className="row" style={{ gap: 8 }}>
              <SeverityBadge value={selected.severity} />
              <StatusBadge value={selected.category} label={t(`category.${selected.category}`)} />
              <span className="badge neutral mono">{selected.rule_id}</span>
            </div>
            <h3 style={{ margin: 0, fontSize: 16 }}>{selected.title}</h3>
            <div className="row" style={{ gap: 16 }}>
              <span className="muted small">{t('findings.engine')}: {selected.engine}</span>
              <span className="muted small">{t('findings.confidence')}:</span><Confidence value={selected.confidence} />
            </div>
            <div className="mono small" style={{ color: 'var(--accent-2)', wordBreak: 'break-all' }}>{selected.file_path}:{selected.line}:{selected.column}</div>
            <div>
              <div className="field-label">{t('findings.description')}</div>
              <p style={{ margin: '4px 0 0', fontSize: 12.8, color: 'var(--text-soft)' }}>{selected.description}</p>
            </div>
            <div>
              <div className="field-label">{t('findings.evidence')}</div>
              <CodeBlock code={selected.evidence} language="evidence" maxHeight={150} />
            </div>
            <div>
              <div className="field-label">{t('findings.suggestion')}</div>
              <p style={{ margin: '4px 0 0', fontSize: 12.8, color: 'var(--text-soft)' }}>{selected.suggestion || '—'}</p>
            </div>
            {selected.related?.length > 0 && (
              <div>
                <div className="field-label">{t('findings.related')}</div>
                <div className="row" style={{ gap: 5, marginTop: 4 }}>{selected.related.map((r) => <span key={r} className="badge neutral">{r}</span>)}</div>
              </div>
            )}
            <div>
              <div className="field-label">{t('findings.source')}</div>
              {source.loading ? <Loader label={t('common.loading')} /> : source.error ? <div className="notice warning"><Icon name="findings" size={15} /><span>{source.error.message}</span></div>
                : <SourceContext content={source.data.content} line={selected.line} language={source.data.language} />}
            </div>
            {(ai.busy || ai.data || ai.error) && (
              <div>
                <div className="field-label">{t('findings.ai_answer')}</div>
                {ai.busy ? <Loader /> : ai.error ? <div className="notice warning"><Icon name="findings" size={15} /><span>{ai.error.message}</span></div>
                  : <div className="notice"><Icon name="cpu" size={16} /><span style={{ whiteSpace: 'pre-wrap' }}>{ai.data.text || '—'}</span></div>}
                {ai.data && <div className="muted small" style={{ marginTop: 5 }}>{ai.data.model} · {ai.data.duration_ms} ms · {ai.data.note}</div>}
              </div>
            )}
            <div className="muted small">{t('findings.confidence_note')}</div>
          </div>
        </Drawer>
      )}

      {sourceOpen && source.data && (
        <Modal title={`${source.data.path} · ${source.data.language}`} wide onClose={() => setSourceOpen(false)}>
          <CodeBlock code={source.data.content} language={source.data.language} line={selected?.line} maxHeight="62vh" />
        </Modal>
      )}
    </>
  );
}
