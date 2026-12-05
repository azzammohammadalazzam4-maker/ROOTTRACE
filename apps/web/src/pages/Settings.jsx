import { useState, useEffect } from 'react';
import { useApp } from '../context';
import { PageHeader, Card, Loader, ErrorBox, Icon } from '../ui';
import { api } from '../api';
import { AI_PRESETS, matchPreset } from '../presets';

export default function Settings() {
  const { t, lang, theme, settings, saveSettings, setLang, setTheme, toast } = useApp();
  const [state, setState] = useState({ loading: true, error: null, settings: null });
  const [aiKey, setAiKey] = useState('');
  const [aiTest, setAiTest] = useState(null);

  const load = async () => {
    try {
      const s = await api.settings();
      setState({ loading: false, error: null, settings: s.settings });
    } catch (e) { setState({ loading: false, error: e, settings: null }); }
  };

  useEffect(() => { load(); }, []);

  if (state.loading && !state.settings) return <Loader />;
  if (state.error) return <ErrorBox error={state.error} onRetry={load} />;

  const s = state.settings || {};
  const ai = s.ai || { enabled: false, provider: 'ollama', base_url: 'http://127.0.0.1:11434', model: 'llama3.2', api_key: '', key_set: false, allow_remote: false, timeout_secs: 120 };
  const security = s.security || {};
  const dataDir = (s && (s.data_dir)) || (window.localStorage.getItem('roottrace.data_dir')) || '';

  const save = async () => { try { await saveSettings({}); toast('success', t('settings.saved')); } catch (e) { toast('error', e.message); } };
  const reset = async () => { if (!window.confirm(t('settings.reset'))) return; try { await saveSettings({}); toast('success', t('settings.saved')); } catch (e) { toast('error', e.message); } };
  const saveAi = async (patch) => {
    try {
      // Silent, because this helper shows its own toast; otherwise every AI
      // toggle would pop two notifications.
      const updated = await saveSettings({ ai: patch }, { silent: true });
      setState((prev) => ({ ...prev, settings: { ...prev.settings, ai: updated.ai } }));
      toast('success', t('settings.saved'));
      return true;
    } catch (e) { toast('error', e.message); return false; }
  };
  const changeProvider = (provider) => {
    const base = ai.base_url;
    const nextBase = provider === 'openai-compatible'
      ? (base === 'http://127.0.0.1:11434' ? 'http://127.0.0.1:11434/v1' : base)
      : (base === 'http://127.0.0.1:11434/v1' ? 'http://127.0.0.1:11434' : base);
    saveAi({ provider, base_url: nextBase });
  };
  // Choosing a preset is what makes "paste a key and go" work: it fills the
  // endpoint and a starting model, and for a hosted provider it also records the
  // consent that remote endpoints require. The warning stays visible either way.
  const applyPreset = (id) => {
    const preset = AI_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setAiTest(null);
    saveAi({
      provider: preset.provider,
      base_url: preset.base_url,
      model: preset.model,
      allow_remote: preset.remote,
    });
  };
  const storeKey = async () => {
    const value = aiKey.trim();
    if (!value) return;
    if (await saveAi({ api_key: value })) setAiKey('');
  };
  const clearKey = async () => { setAiKey(''); await saveAi({ api_key: '' }); };
  const runAiTest = async () => {
    setAiTest({ busy: true });
    try { setAiTest(await api.testAi()); } catch (e) { setAiTest({ ok: false, status: 'error', detail: e.message }); }
  };

  return (
    <>
      <PageHeader icon="settings" title={t('settings.title')} subtitle={t('settings.subtitle')} />

      <div className="grid main-side">
        <div className="stack">
          <Card title={t('settings.appearance')}>
            <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div className="grid three">
                <div>
                  <div className="field-label">{t('settings.language')}</div>
                  <select value={lang} onChange={(e) => setLang(e.target.value)}>
                    <option value="en">{t('common.english')}</option>
                    <option value="ar">{t('common.arabic')}</option>
                  </select>
                </div>
                <div>
                  <div className="field-label">{t('settings.theme')}</div>
                  <select value={theme} onChange={(e) => setTheme(e.target.value)}>
                    <option value="dark">{t('common.dark')}</option>
                    <option value="light">{t('common.light')}</option>
                  </select>
                </div>
                <div>
                  <div className="field-label">{t('settings.ui_mode')}</div>
                  <select value={s.ui_mode || 'simple'} onChange={(e) => saveSettings({ ui_mode: e.target.value })}>
                    <option value="simple">{t('settings.ui_simple')}</option>
                    <option value="advanced">{t('settings.ui_advanced')}</option>
                  </select>
                  <div className="small muted" style={{ marginTop: 4 }}>{t('settings.ui_mode_hint')}</div>
                </div>
              </div>
            </div>
            <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div>
                <div className="field-label">{t('settings.exclusions')}</div>
                <textarea rows={4} defaultValue={(s.exclusions || []).join('\n')} placeholder="one per line" onBlur={() => saveSettings({ exclusions: (s.exclusions || []).filter(Boolean) })} />
              </div>
              <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                <div className="field-label">{t('settings.git_limit')}</div>
                <input type="number" min="10" max="500" defaultValue={s.git_history_limit ?? 30} onBlur={(e) => saveSettings({ git_history_limit: Number(e.target.value) || 30 })} />
              </div>
            </div>
          </Card>

          <Card title={t('settings.security')}>
            <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div className="field-label">{t('settings.host_exec')}</div>
              <label className="toggle-row" onClick={() => saveSettings({ 'security.allow_host_execution': !security.allow_host_execution })}>
                <span className="toggle-text"><strong>{t('settings.host_exec')}</strong>{t('settings.host_exec_hint')}</span>
                <input type="checkbox" checked={!!security.allow_host_execution} onChange={(e) => saveSettings({ 'security.allow_host_execution': e.target.checked })} />
                <span className="switch" aria-hidden="true"><span /></span>
              </label>
            </div>
            <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <div className="field-label">{t('settings.network_tests')}</div>
              <label className="toggle-row" onClick={() => saveSettings({ 'security.allow_network_during_tests': !security.allow_network_during_tests })}>
                <span className="toggle-text"><strong>{t('settings.network_tests')}</strong>{t('settings.network_tests_hint')}</span>
                <input type="checkbox" checked={!!security.allow_network_during_tests} onChange={(e) => saveSettings({ 'security.allow_network_during_tests': e.target.checked })} />
                <span className="switch" aria-hidden="true"><span /></span>
              </label>
            </div>
            <div className="row between" style={{ flexDirection: 'row', alignItems: 'flex-end' }}>
              <div style={{ width: 160 }}>
                <div className="field-label">{t('settings.timeout')}</div>
                <input type="number" min="10" max="3600" defaultValue={security.default_timeout_secs ?? 120} onBlur={(e) => saveSettings({ 'security.default_timeout_secs': Number(e.target.value) || 120 })} />
              </div>
              <div style={{ width: 160 }}>
                <div className="field-label">{t('settings.max_file')}</div>
                <input type="number" min="100" max="10240" defaultValue={security.max_file_size_kb ?? 2048} onBlur={(e) => saveSettings({ 'security.max_file_size_kb': Number(e.target.value) || 2048 })} />
              </div>
              <div style={{ width: 180 }}>
                <div className="field-label">{t('settings.max_log')}</div>
                <input type="number" min="1000" max="20000000" defaultValue={security.max_log_bytes ?? 2000000} onBlur={(e) => saveSettings({ 'security.max_log_bytes': Number(e.target.value) || 2000000 })} />
              </div>
            </div>
          </Card>

          <Card title={t('settings.ai')}>
            <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <label className="toggle-row" onClick={() => saveAi({ enabled: !ai.enabled })}>
                <span className="toggle-text"><strong>{t('settings.ai_enabled')}</strong></span>
                <input type="checkbox" checked={!!ai.enabled} onChange={(e) => saveAi({ enabled: e.target.checked })} />
                <span className="switch" aria-hidden="true"><span /></span>
              </label>
            </div>
            <div className="row between" style={{ flexDirection: 'row', alignItems: 'flex-end' }}>
              <div style={{ width: 210 }}>
                <div className="field-label">{t('settings.ai_preset')}</div>
                <select value={matchPreset(ai)} onChange={(e) => { if (e.target.value !== 'custom') applyPreset(e.target.value); }}>
                  {AI_PRESETS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
                  <option value="custom">{t('settings.ai_preset_custom')}</option>
                </select>
              </div>
              <div style={{ width: 210 }}>
                <div className="field-label">{t('settings.ai_provider')}</div>
                <select value={ai.provider || 'ollama'} onChange={(e) => changeProvider(e.target.value)}>
                  <option value="ollama">{t('settings.ai_provider_ollama')}</option>
                  <option value="openai-compatible">{t('settings.ai_provider_openai')}</option>
                </select>
              </div>
              <div style={{ flex: 1, minWidth: 200 }}>
                <div className="field-label">{t('settings.ai_url')}</div>
                <input type="text" defaultValue={ai.base_url} onBlur={(e) => saveAi({ base_url: e.target.value })} />
              </div>
            </div>
            <div className="row between" style={{ flexDirection: 'row', alignItems: 'flex-end' }}>
              <div style={{ flex: 1, minWidth: 200 }}>
                <div className="field-label">{t('settings.ai_model')}</div>
                <input type="text" defaultValue={ai.model} onBlur={(e) => saveAi({ model: e.target.value })} />
              </div>
              <div style={{ width: 130 }}>
                <div className="field-label">{t('settings.ai_timeout')}</div>
                <input type="number" min="5" max="600" defaultValue={ai.timeout_secs ?? 120} onBlur={(e) => saveAi({ timeout_secs: Number(e.target.value) || 120 })} />
              </div>
            </div>
            <div className="row between" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
              <label className="toggle-row" onClick={() => saveAi({ allow_remote: !ai.allow_remote })}>
                <span className="toggle-text"><strong>{t('settings.ai_remote')}</strong>{t('settings.ai_remote_hint')}</span>
                <input type="checkbox" checked={!!ai.allow_remote} onChange={(e) => saveAi({ allow_remote: e.target.checked })} />
                <span className="switch" aria-hidden="true"><span /></span>
              </label>
            </div>
            <div className="row between" style={{ flexDirection: 'row', alignItems: 'flex-end' }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <div className="field-label">{t('settings.ai_key')}</div>
                <input
                  type="password"
                  autoComplete="off"
                  value={aiKey}
                  placeholder={ai.key_set ? t('settings.ai_key_set') : ''}
                  onChange={(e) => setAiKey(e.target.value)}
                />
                <div className="small muted" style={{ marginTop: 4 }}>{t('settings.ai_key_hint')}</div>
              </div>
              <button className="btn" onClick={storeKey} disabled={!aiKey.trim()}>{t('settings.ai_key_save')}</button>
              {ai.key_set && <button className="btn danger" onClick={clearKey}>{t('settings.ai_clear_key')}</button>}
              <button className="btn" onClick={runAiTest} disabled={aiTest?.busy}>{t('settings.ai_test')}</button>
            </div>
            {ai.allow_remote && <div className="notice" style={{ marginTop: 10 }}><Icon name="shield" size={16} /><span>{t('settings.ai_remote_warning')}</span></div>}
            {aiTest && !aiTest.busy && (
              <div style={{ marginTop: 8 }}>
                <div className={`small ${aiTest.ok ? 'muted' : ''}`} style={aiTest.ok ? undefined : { color: 'var(--danger)' }}>
                  {aiTest.detail}
                </div>
                {Array.isArray(aiTest.models) && aiTest.models.length > 0 && (
                  <>
                    <div className="field-label" style={{ marginTop: 8 }}>{t('settings.ai_models_found')}</div>
                    <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                      {aiTest.models.slice(0, 24).map((name) => (
                        <button
                          key={name}
                          className={`btn sm ${name === ai.model ? 'primary' : ''}`}
                          onClick={() => saveAi({ model: name })}
                          title={t('settings.ai_use_model')}
                        >
                          {name}
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}
          </Card>

          <div className="row between">
            <button className="btn danger" onClick={reset} style={{ marginInlineStart: 'auto' }}>{t('settings.reset')}</button>
            <button className="btn primary" onClick={save}>{t('settings.save')}</button>
          </div>

          <Card title={t('settings.audit')} flush>
            <div className="card-body">
              <div className="muted small">{t('settings.audit_hint')}</div>
              <div className="kv" style={{ marginTop: 10 }}>
                <div><dt>{t('settings.integrity')}</dt><dd>{t('settings.audit_integrity')}</dd></div>
                <div><dt>{t('settings.core')}</dt><dd>{t('settings.audit_core')}</dd></div>
                <div><dt>{t('settings.data')}</dt><dd>{t('settings.audit_data')}</dd></div>
                <div><dt>{t('settings.counts')}</dt><dd>{t('settings.audit_counts')}</dd></div>
              </div>
            </div>
          </Card>

          <div className="notice" style={{ marginTop: 14 }}><Icon name="shield" size={16} /><span>{t('settings.privacy_text')}</span></div>
        </div>

        <div className="stack">
          <Card title={t('settings.about')} flush>
            <div className="card-body">
              <div style={{ fontSize: 12.5, color: 'var(--text-soft)' }}>{t('settings.about_text')}</div>
              <div className="small muted" style={{ marginTop: 8 }}>{t('settings.privacy_text')}</div>
              <div className="small muted" style={{ marginTop: 4 }}>{t('settings.host_warning')}</div>
              <div className="small muted" style={{ marginTop: 4 }}>{t('settings.restart_note')}</div>
            </div>
          </Card>

          <Card title={t('settings.data')} flush>
            <div className="card-body">
              <div className="kv"><dt>{t('settings.data_dir')}</dt><dd>{dataDir}</dd></div>
              <div className="kv"><dt>{t('settings.db_size')}</dt><dd>{state.settings?.dbBytes ? (state.settings.dbBytes() / 1024).toFixed(1) + ' KB' : '—'}</dd></div>
            </div>
          </Card>
        </div>
      </div>
    </>
  );
}
