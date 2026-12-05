// Ready-made provider presets.
//
// Picking a preset fills the endpoint (and a sensible starting model) so a user
// only has to paste a key. Model names drift over time, which is why every
// preset's model is only a starting point: "Test connection" lists what the
// endpoint actually offers and the user can switch with one click.
//
// `remote: true` means the endpoint is not on this machine, so choosing it also
// grants the explicit consent ROOTTRACE requires before sending analysis text
// off-machine. Local presets never do that.

export const AI_PRESETS = [
  {
    id: 'ollama',
    label: 'Ollama (local)',
    provider: 'ollama',
    base_url: 'http://127.0.0.1:11434',
    model: 'llama3.2',
    remote: false,
  },
  {
    id: 'lmstudio',
    label: 'LM Studio (local)',
    provider: 'openai-compatible',
    base_url: 'http://127.0.0.1:1234/v1',
    model: 'local-model',
    remote: false,
  },
  {
    id: 'openai',
    label: 'OpenAI',
    provider: 'openai-compatible',
    base_url: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    remote: true,
  },
  {
    id: 'openrouter',
    label: 'OpenRouter',
    provider: 'openai-compatible',
    base_url: 'https://openrouter.ai/api/v1',
    model: 'openai/gpt-4o-mini',
    remote: true,
  },
  {
    id: 'groq',
    label: 'Groq',
    provider: 'openai-compatible',
    base_url: 'https://api.groq.com/openai/v1',
    model: 'llama-3.3-70b-versatile',
    remote: true,
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    provider: 'openai-compatible',
    base_url: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    remote: true,
  },
  {
    id: 'mistral',
    label: 'Mistral',
    provider: 'openai-compatible',
    base_url: 'https://api.mistral.ai/v1',
    model: 'mistral-small-latest',
    remote: true,
  },
  {
    id: 'together',
    label: 'Together AI',
    provider: 'openai-compatible',
    base_url: 'https://api.together.xyz/v1',
    model: 'meta-llama/Llama-3.3-70B-Instruct-Turbo',
    remote: true,
  },
];

/** Matches the current settings against a preset, or returns 'custom'. */
export function matchPreset(ai) {
  const base = String(ai?.base_url || '').replace(/\/+$/, '');
  const found = AI_PRESETS.find(
    (p) => p.provider === ai?.provider && p.base_url.replace(/\/+$/, '') === base,
  );
  return found ? found.id : 'custom';
}
