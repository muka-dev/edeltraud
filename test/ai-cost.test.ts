// ai.cost-guard (paid KI-Kostencheck): up to 5 real minimal requests per LLM function. Fixture-based, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runOn, parsePlan } from './helpers.ts';
import { MODULES } from '../src/modules/index.ts';
import { FAKE } from './fixtures/sites.ts';
import { findingText } from '../src/i18n/index.ts';
import type { Lang } from '../src/core/types.ts';

const SB = 'https://abcdefghijklmnopqrst.supabase.co';
const URL_ = 'https://app.example.com/';
const ANSWER = 'Marvin-' + '42';
const html = `<!doctype html><html><head><script type="module" src="/assets/index-Ab12Cd34.js"></script></head><body></body></html>`;
const CODE = `const supabase=c("${SB}","${FAKE.anon}");
supabase.functions.invoke("chat", { body: { q } });
supabase.functions.invoke("summarize", { body: { text } });
supabase.functions.invoke("assistant", { body: { q } });
supabase.functions.invoke("translate", { body: { q } });`;
const fn = (n: string) => `${SB}/functions/v1/${n}`;
const plan = parsePlan({
  plan: 't', limits: { totalMs: 10000, requests: 60, browser: false },
  modules: ['collect.page', 'collect.bundles', 'endpoints.discovered', { 'ai.cost-guard': { pauseMs: 0 } }],
  presentation: { showFindings: 'all', fixPrompts: true },
});
const ok = { status: 200, body: `{"answer":"${ANSWER}"}` };
const site = {
  [URL_]: { headers: { 'content-type': 'text/html' }, body: html },
  'https://app.example.com/assets/index-Ab12Cd34.js': { body: CODE },
  [fn('chat')]: ok, // no brake at all
  [fn('summarize')]: { sequence: [ok, ok, { status: 429 }, { status: 413 }] }, // both limits
  [fn('assistant')]: { status: 401 }, // protected: one request only
  [fn('translate')]: { status: 400, body: '{"error":"missing field text"}' }, // unknown body format
} as Record<string, any>;
const run = (own = true) => runOn(site, URL_, plan, { modules: [...MODULES], ownershipVerified: own });

test('ai.cost-guard: no brake vs. limits, protected and unknown format stop after one request', async () => {
  const { result, http } = await run();
  const count = (n: string) => http.requests.filter((r) => r.url === fn(n)).length;
  assert.equal(count('chat'), 5);
  assert.equal(count('summarize'), 4, '429 ends the burst, then one long request');
  assert.equal(count('assistant'), 1);
  assert.equal(count('translate'), 1);
  const ids = result.findings.filter((f) => f.module === 'ai.cost-guard').map((f) => `${f.id.split("/")[1]}:${f.vars!.name}`).sort();
  assert.deepEqual(ids, ['no-input-limit:chat', 'no-rate-limit:chat']);
  assert.ok(result.notChecked.some((n) => n.module === 'ai.cost-guard' && n.detail?.startsWith('translate: HTTP 400')));
  assert.ok(!JSON.stringify(result).includes(ANSWER), 'answers are never kept');
  for (const lang of ['de', 'en', 'pt', 'pt-BR'] as Lang[]) {
    for (const f of result.findings) assert.doesNotMatch(Object.values(findingText(lang, f.messageKey, f.vars)).join(' '), /\{\w+\}/);
  }
});

test('ai.cost-guard: public key only, at most 5 requests per function, long input is the last one', async () => {
  const { http } = await run();
  const reqs = http.requests.filter((r) => r.url === fn('chat'));
  for (const r of reqs) {
    assert.equal(r.method, 'POST');
    assert.equal(r.headers!['apikey'], FAKE.anon);
    assert.equal(r.followRedirects, false);
  }
  assert.ok(reqs.slice(0, 4).every((r) => r.body!.length < 300));
  assert.ok(reqs[4]!.body!.length > 5000);
});

test('ai.cost-guard: active, so nothing is sent without proof of ownership', async () => {
  const { result, http } = await run(false);
  assert.equal(http.requests.filter((r) => r.url.includes('/functions/v1/')).length, 0);
  assert.ok(result.notChecked.some((n) => n.module === 'ai.cost-guard' && n.reason === 'ownership'));
});
