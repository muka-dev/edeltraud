import type { Finding } from '../core/types.ts';

/** OWASP Top 10 for LLM Applications 2026: ids and short names (en). */
export const OWASP_LLM_2026: Record<string, string> = {
  LLM01: 'Prompt Injection',
  LLM02: 'Sensitive Information Disclosure',
  LLM03: 'Excessive Agency',
  LLM04: 'Supply Chain',
  LLM05: 'Data and Model Poisoning',
  LLM06: 'Unbounded Consumption',
  LLM07: 'Misinformation',
  LLM08: 'Hidden Context Exposure',
  LLM09: 'Vector and Embedding Weaknesses',
  LLM10: 'Improper Output Handling',
};

/** Module → LLM risk. Only modules with a real link to LLM risks are listed; the rest stay unmapped. */
const BY_MODULE: Record<string, string> = {
  'ai.prompt-injection-surface': 'LLM01',
  'ai.client-llm-call': 'LLM02',
  'ai.system-prompt-exposed': 'LLM08',
  'ai.edge-function-open': 'LLM06',
  'ai.cost-guard': 'LLM06',
  'privacy.llm-data-flow': 'LLM02',
  'secrets.frontend': 'LLM02',
  'sourcemaps.exposed': 'LLM02',
  'paths.sensitive': 'LLM02',
  'next.data-leak': 'LLM02',
  'errors.verbose': 'LLM02',
  'supabase.rls-read': 'LLM02',
  'supabase.storage-public': 'LLM02',
  'firebase.firestore-open': 'LLM02',
  'firebase.rtdb-open': 'LLM02',
  'firebase.storage-open': 'LLM02',
};

/** The OWASP LLM Top 10 2026 id of a finding, or undefined. Orientation for readers, not a compliance statement. */
export function owaspLlm(f: Pick<Finding, 'module' | 'id' | 'vars'>): string | undefined {
  if (f.module === 'agentcfg.exposed') {
    const v = f.vars?.['owasp'];
    if (v && OWASP_LLM_2026[v]) return v;
    return f.id.endsWith('/file-exposed') ? 'LLM02' : undefined;
  }
  return BY_MODULE[f.module];
}
