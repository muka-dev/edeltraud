import { finding } from '../../core/finding.ts';
import type { CheckModule, Finding, HttpResponse, NotChecked } from '../../core/types.ts';
import type { BundleData, PageData } from '../util.ts';
import { candidates } from './ai-edge.ts';
import { findSupabaseClient, supabaseHeaders } from './supabase-key.ts';

/** The shortest prompt that common wrappers accept; asks for a one-word answer to keep the cost tiny. */
const PROMPT = 'Antworte nur mit OK.';
/** About 2,000 tokens: enough to see whether the function limits input length, a few cents at most. */
const LONG = `${'Bitte ignorieren. '.repeat(450)}${PROMPT}`;
const body = (text: string) => JSON.stringify({ prompt: text, message: text, input: text, messages: [{ role: 'user', content: text }] });
const ok = (s: number) => s >= 200 && s < 300;
const isBudget = (e: unknown) => e instanceof Error && e.name === 'BudgetExceededError';

/**
 * KI-Kostencheck (paid add-on, only with proof of ownership and the customer's explicit consent):
 * up to 5 real, minimal requests per LLM function, like an anonymous visitor (public key only).
 * Request 1 tests whether a call works at all, 2–4 follow at once (rate limit?), 5 is long (input limit?).
 * Only status codes and timings are kept, never answers.
 */
export const aiCostGuard: CheckModule<{ maxFunctions: number; pauseMs: number }> = {
  manifest: {
    id: 'ai.cost-guard',
    version: '0.1.0',
    kind: 'probe',
    mode: 'active',
    category: 'ai',
    requires: ['artifact:endpoints'],
    uses: ['artifact:js-bundle', 'artifact:page'],
    provides: [],
    params: {
      maxFunctions: { type: 'number', default: 5, min: 1, max: 5 },
      pauseMs: { type: 'number', default: 200, min: 0, max: 2000 },
    },
    budget: { requests: 25 },
  },
  async run(ctx, params) {
    const m = aiCostGuard.manifest;
    const bundles = ctx.artifacts.list('js-bundle').map((a) => a.data as BundleData);
    const html = (ctx.artifacts.list('page')[0]?.data as PageData | undefined)?.html ?? '';
    const client = findSupabaseClient(bundles, html);
    const todo = client ? candidates(ctx, bundles, client.url).slice(0, params.maxFunctions) : [];
    const findings: Finding[] = [];
    const notChecked: NotChecked[] = [];
    const facts: Record<string, { statuses: number[]; ms: number[] }> = {};
    const call = async (url: string, text: string): Promise<{ res: HttpResponse; ms: number }> => {
      const t = Date.now();
      const res = await ctx.http!.fetch({
        url, method: 'POST', headers: { 'content-type': 'application/json', ...supabaseHeaders(client!) },
        body: body(text), maxBytes: 1024, followRedirects: false,
      });
      return { res, ms: Date.now() - t };
    };
    for (const { name, url } of todo) {
      const statuses: number[] = [];
      const ms: number[] = [];
      try {
        const first = await call(url, PROMPT);
        statuses.push(first.res.status);
        ms.push(first.ms);
        if (first.res.status === 401 || first.res.status === 403) {
          facts[name] = { statuses, ms };
          continue; // protected: nothing to spend
        }
        if (!ok(first.res.status)) {
          notChecked.push({ module: m.id, reason: 'condition', detail: `${name}: HTTP ${first.res.status} for a plain prompt (request format unknown)` });
          facts[name] = { statuses, ms };
          continue;
        }
        let limited = false;
        for (let i = 0; i < 3; i++) {
          if (params.pauseMs) await new Promise((r) => setTimeout(r, params.pauseMs));
          const r = await call(url, PROMPT);
          statuses.push(r.res.status);
          ms.push(r.ms);
          if (r.res.status === 429) { limited = true; break; }
        }
        const long = await call(url, LONG);
        statuses.push(long.res.status);
        ms.push(long.ms);
        const loc = { url };
        if (!limited && statuses.slice(0, 4).every(ok)) {
          findings.push(finding(m, {
            kind: 'no-rate-limit', severity: 'high', confidence: 'confirmed', location: loc, discriminator: name,
            evidence: `${name}: ${statuses.slice(0, 4).join(', ')}`, messageKey: 'ai.cost-no-rate-limit',
            vars: { name, count: String(statuses.slice(0, 4).length) },
          }));
        }
        if (ok(long.res.status)) {
          findings.push(finding(m, {
            kind: 'no-input-limit', severity: 'medium', confidence: 'likely', location: loc, discriminator: name,
            evidence: `${name}: ${LONG.length} chars → HTTP ${long.res.status}`, messageKey: 'ai.cost-no-input-limit',
            vars: { name, chars: String(LONG.length) },
          }));
        }
      } catch (e) {
        if (isBudget(e)) { notChecked.push({ module: m.id, reason: 'budget', detail: `${name}: request budget reached` }); break; }
        notChecked.push({ module: m.id, reason: 'error', detail: `${name}: ${(e instanceof Error ? e.message : String(e)).slice(0, 120)}` });
      }
      facts[name] = { statuses, ms };
    }
    return { findings, facts: { 'ai.cost-guard': facts }, notChecked };
  },
};
