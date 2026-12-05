import { useEffect, useState } from 'react';
import { api } from '../api';
import { useApp } from '../context';
import { formatBytes, formatNumber, formatDate } from '../i18n';
import { PageHeader, Card, Loader, ErrorBox, Empty, Icon, Modal, Field, Badge, StatusBadge, useAsync } from '../ui';

function FolderPicker({ onClose, onSelect }) {
  const { t } = useApp();
  const [path, setPath] = useState('');
  const [state, setState] = useState({ loading: true, error: null, data: null });
  const load = async (p) => {
    setState((s) => ({ ...s, loading: true, error: null }));
    try { setState({ loading: false, error: null, data: await api.listDir(p) }); }
    catch (error) { setState({ loading: false, error, data: null }); }
  };
  useEffect(() => { load(''); }, []);
  return (
    <Modal
      title={t('projects.picker_title')}
      onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>{t('common.cancel')}</button>
        <button className="btn primary" disabled={!state.data?.path} onClick={() => { onSelect(state.data.path); onClose(); }}>
          {t('projects.picker_select')}
        </button>
      </>}
    >
      <div className="row between" style={{ marginBottom: 8 }}>
        <div className="fs-path">{state.data?.path || t('projects.picker_roots')}</div>
        {state.data?.parent && <button className="btn sm" onClick={() => load(state.data.parent)}><Icon name="arrow" size={13} style={{ transform: 'rotate(180deg)' }} />{t('projects.picker_up')}</button>}
      </div>
      <div className="fs-list">
        {state.loading && <Loader />}
        {state.error && <ErrorBox error={state.error} onRetry={() => load(path)} />}
        {!state.loading && state.data?.entries?.length === 0 && <div className="empty" style={{ padding: 24 }}><p>{t('projects.picker_empty')}</p></div>}
        {state.data?.entries?.map((e) => (
          <div key={e.path} className="fs-item" onClick={() => { setPath(e.path); load(e.path); }}>
            <Icon name="projects" size={16} />
            <span>{e.name}</span>
          </div>
        ))}
      </div>
    </Modal>
  );
}

export default function Projects() {
  const { t, lang, navigate, selectProject, refreshProjects, toast, projectId } = useApp();
  const { data, loading, error, reload } = useAsync(() => api.listProjects(), []);
  const [addOpen, setAddOpen] = useState(false);
  const [picker, setPicker] = useState(false);
  const [form, setForm] = useState({ path: '', name: '', scan: true });
  const [busy, setBusy] = useState(false);
  const [addError, setAddError] = useState(null);

  const open = (p) => { selectProject(p.id); navigate('overview'); };

  const remove = async (p) => {
    if (!window.confirm(t('projects.remove_confirm'))) return;
    try {
      await api.deleteProject(p.id);
      toast('success', t('toast.deleted'));
      if (projectId === p.id) selectProject('');
      await reload();
      await refreshProjects();
    } catch (e) { toast('error', e.message); }
  };

  const submit = async () => {
    if (!form.path.trim()) return;
    setBusy(true); setAddError(null);
    try {
      const res = await api.addProject({ path: form.path.trim(), name: form.name.trim() || undefined, scan: form.scan, include_git: true });
      toast('success', res.scanned ? t('toast.scanned') : t('projects.added'));
      setAddOpen(false);
      setForm({ path: '', name: '', scan: true });
      selectProject(res.project.id);
      await reload();
      await refreshProjects();
      if (res.scanned) navigate('overview');
    } catch (e) { setAddError(e); }
    finally { setBusy(false); }
  };

  const projects = data?.projects || [];

  return (
    <>
      <PageHeader
        icon="projects"
        title={t('projects.title')}
        subtitle={t('projects.subtitle')}
        actions={<button className="btn primary" onClick={() => setAddOpen(true)}><Icon name="plus" size={15} />{t('projects.add')}</button>}
      />

      {loading ? <Loader /> : error ? <ErrorBox error={error} onRetry={reload} /> : projects.length === 0 ? (
        <Card>
          <Empty icon="projects" title={t('projects.empty')} text={t('projects.empty_hint')}
            action={<button className="btn primary" onClick={() => setAddOpen(true)}><Icon name="plus" size={15} />{t('projects.add')}</button>} />
        </Card>
      ) : (
        <div className="grid three">
          {projects.map((p) => {
            const health = p.health?.score;
            return (
              <Card key={p.id} className="project-card" actions={<StatusBadge value={p.status} />}>
                <div className="stack" style={{ gap: 10 }}>
                  <div className="row between">
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 650, fontSize: 14.5 }}>{p.name}</div>
                      <div className="fs-path" title={p.path}>{p.path}</div>
                    </div>
                    <span className={`badge ${health === undefined || health === null ? 'neutral' : health >= 80 ? 'success' : health >= 60 ? 'warning' : 'danger'}`}>
                      {health ?? '—'}/100
                    </span>
                  </div>
                  <div className="row" style={{ gap: 14, fontSize: 11.8 }} >
                    <span className="muted">{formatNumber(p.file_count, lang)} {t('common.files')}</span>
                    <span className="muted">{formatBytes(p.total_bytes)}</span>
                    <span className="muted">{t('projects.last_scan')}: {p.last_scan_at ? formatDate(p.last_scan_at, lang) : t('common.never')}</span>
                  </div>
                  {(p.languages?.length > 0 || p.frameworks?.length > 0) && (
                    <div className="row" style={{ gap: 5 }}>
                      {(p.frameworks || []).slice(0, 4).map((f) => <Badge key={f} tone="info">{f}</Badge>)}
                      {(p.languages || []).slice(0, 5).map((l) => <Badge key={l.language} tone="neutral">{l.language} · {l.files}</Badge>)}
                    </div>
                  )}
                  <div className="row" style={{ marginTop: 2 }}>
                    <button className="btn sm primary" onClick={() => open(p)}><Icon name="external" size={13} />{t('projects.open')}</button>
                    <button className="btn sm" onClick={() => { selectProject(p.id); navigate('scan'); }}><Icon name="scan" size={13} />{t('scan.title')}</button>
                    <button className="btn sm danger" style={{ marginInlineStart: 'auto' }} onClick={() => remove(p)}><Icon name="trash" size={13} />{t('projects.delete')}</button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <div className="notice" style={{ marginTop: 14 }}><Icon name="shield" size={16} /><span>{t('projects.subtitle')}</span></div>

      {addOpen && (
        <Modal
          title={t('projects.add')}
          onClose={() => { if (!busy) setAddOpen(false); }}
          footer={<>
            <button className="btn" disabled={busy} onClick={() => setAddOpen(false)}>{t('common.cancel')}</button>
            <button className="btn primary" disabled={busy || !form.path.trim()} onClick={submit}>
              {busy ? <><span className="spinner" />{t('projects.scanning')}</> : <><Icon name="scan" size={15} />{form.scan ? t('projects.scan_now') : t('projects.register_only')}</>}
            </button>
          </>}
        >
          <div className="stack">
            <Field label={t('common.path')}>
              <div className="row" style={{ flexWrap: 'nowrap' }}>
                <input type="text" value={form.path} placeholder={t('projects.path_placeholder')} onChange={(e) => setForm({ ...form, path: e.target.value })} />
                <button className="btn" onClick={() => setPicker(true)}><Icon name="projects" size={15} />{t('projects.browse')}</button>
              </div>
            </Field>
            <Field label={`${t('common.name')} (${t('common.optional')})`}>
              <input type="text" value={form.name} placeholder={t('common.name')} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <label className="check-pill" style={{ alignSelf: 'flex-start' }}>
              <input type="checkbox" checked={form.scan} onChange={(e) => setForm({ ...form, scan: e.target.checked })} />
              {t('projects.scan_now')}
            </label>
            {busy && <div className="notice warning"><Icon name="clock" size={16} /><span>{t('projects.scanning')}</span></div>}
            {addError && <ErrorBox error={addError} />}
          </div>
        </Modal>
      )}

      {picker && <FolderPicker onClose={() => setPicker(false)} onSelect={(path) => setForm((f) => ({ ...f, path }))} />}
    </>
  );
}
