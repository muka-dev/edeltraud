import { finding } from '../../core/finding.ts';
import type { CheckModule, Finding } from '../../core/types.ts';
import { lineOf, type BundleData } from '../util.ts';

export const LLM_ENDPOINTS: [RegExp, string][] = [
  [/api\.openai\.com\/v1/, 'OpenAI'],
  [/api\.anthropic\.com\/v1/, 'Anthropic'],
  [/generativelanguage\.googleapis\.com/, 'Google Gemini'],
  [/api\.groq\.com/, 'Groq'],
  [/openrouter\.ai\/api/, 'OpenRouter'],
  [/api\.mistral\.ai/, 'Mistral'],
  [/api\.x\.ai\/v1/, 'xAI'],
  [/api\.deepseek\.com/, 'DeepSeek'],
  [/api\.perplexity\.ai/, 'Perplexity'],
  [/api\.elevenlabs\.io/, 'ElevenLabs'],
  [/api\.replicate\.com/, 'Replicate'],
];

/** Country of the company behind each provider (for privacy.llm-data-flow). */
export const LLM_COUNTRY: Record<string, string> = {
  OpenAI: 'US', Anthropic: 'US', 'Google Gemini': 'US', Groq: 'US', OpenRouter: 'US', Mistral: 'FR',
  xAI: 'US', DeepSeek: 'CN', Perplexity: 'US', ElevenLabs: 'US', Replicate: 'US',
};

/**
 * The browser talks to an LLM provider directly. Then either the key is in the client,
 * or anyone can run up costs. Explicit SDK opt-outs are confirmed findings.
 */
export const aiClientLlmCall: CheckModule = {
  manifest: {
    id: 'ai.client-llm-call',
    version: '0.1.0',
    kind: 'analyzer',
    mode: 'passive',
    category: 'ai',
    requires: ['artifact:js-bundle'],
    provides: ['fact:ai.client-llm'],
    params: {},
    budget: {},
  },
  run(ctx) {
    const m = aiClientLlmCall.manifest;
    const out: Finding[] = [];
    const providers = new Set<string>();
    for (const a of ctx.artifacts.list('js-bundle')) {
      const b = a.data as BundleData;
      const flag = b.code.search(/dangerouslyAllowBrowser\s*:\s*(?:!0|true)/);
      if (flag >= 0) {
        out.push(finding(m, { kind: 'browser-flag', severity: 'high', confidence: 'confirmed', location: { url: b.url, line: lineOf(b.code, flag) }, messageKey: 'ai.browser-flag' }));
      }
      for (const [re, name] of LLM_ENDPOINTS) {
        const i = b.code.search(re);
        if (i >= 0 && !providers.has(name)) {
          providers.add(name);
          out.push(finding(m, { kind: 'direct-call', severity: 'high', confidence: 'likely', location: { url: b.url, line: lineOf(b.code, i) }, messageKey: 'ai.client-llm', vars: { provider: name }, discriminator: name }));
        }
      }
    }
    return { findings: out, facts: { 'ai.client-llm': [...providers] } };
  },
};

const HTML_SINK = /dangerouslySetInnerHTML\s*:\s*\{\s*__html\s*:|\.innerHTML\s*=(?!=)|insertAdjacentHTML\s*\(|\bv-html\b|\{@html\s/g;
const AI_OUTPUT = /choices\s*\[\s*0\s*\]|\.message\.content|\bcompletions?\b|generateContent|streamText|useChat|["']assistant["']|\bllm\b|\bgpt-|openai|anthropic|gemini|aiResponse|ai_response|botMessage|chatResponse/i;
const SANITIZER = /DOMPurify|sanitize|purify|xss\s*\(|escapeHtml/i;

/**
 * B11: LLM output that lands in the page as raw HTML. Text an attacker smuggles into the model
 * (prompt injection) then runs as markup or script in the browser of the user. Passive: looks
 * at the delivered code only; whether the rendering really happens cannot be confirmed from outside.
 */
export const aiPromptInjectionSurface: CheckModule = {
  manifest: {
    id: 'ai.prompt-injection-surface',
    version: '0.1.0',
    kind: 'analyzer',
    mode: 'passive',
    category: 'ai',
    requires: ['artifact:js-bundle'],
    provides: [],
    params: {},
    budget: {},
  },
  run(ctx) {
    const m = aiPromptInjectionSurface.manifest;
    const hits: { url: string; line: number }[] = [];
    for (const a of ctx.artifacts.list('js-bundle')) {
      const b = a.data as BundleData;
      for (const s of b.code.matchAll(HTML_SINK)) {
        const around = b.code.slice(Math.max(0, s.index - 400), s.index + 400);
        if (AI_OUTPUT.test(around) && !SANITIZER.test(around)) {
          hits.push({ url: b.url, line: lineOf(b.code, s.index) });
          break; // one per bundle is enough to point at it
        }
      }
    }
    if (!hits.length) return {};
    return {
      findings: [finding(m, { kind: 'llm-html-sink', severity: 'medium', confidence: 'possible', location: hits[0]!, messageKey: 'ai.prompt-injection-surface', vars: { count: String(hits.length) } })],
    };
  },
};
