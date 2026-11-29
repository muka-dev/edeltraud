import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runOn, parsePlan } from './helpers.ts';
import { fieldKind, parseForms } from '../src/modules/analyze/forms.ts';

const URL_ = 'https://x.example.com/';
const plan = parsePlan({
  plan: 't', limits: { totalMs: 10000, requests: 50, browser: true },
  modules: ['collect.page', { 'collect.render': { waitMs: 0 } }, 'collect.bundles', 'ai.client-llm-call', 'privacy.forms', 'privacy.llm-data-flow'],
  presentation: { showFindings: 'all', fixPrompts: true },
});
const page = (body: string) => `<!doctype html><html><head><title>x</title></head><body>${body}</body></html>`;
const site = (html: string, extra: Record<string, { headers: Record<string, string>; body: string }> = {}) => ({ [URL_]: { headers: { 'content-type': 'text/html' }, body: html }, ...extra });
const ids = (fs: { id: string }[]) => fs.map((f) => f.id).filter((i) => i.startsWith('privacy.')).sort();

test('fieldKind: type, autocomplete and name decide; hidden and search are ignored', () => {
  assert.equal(fieldKind('<input type="email" name="x">'), 'email');
  assert.equal(fieldKind('<input name="telefon">'), 'phone');
  assert.equal(fieldKind('<input autocomplete="given-name">'), 'name');
  assert.equal(fieldKind('<input name="username">'), 'text');
  assert.equal(fieldKind('<input name="street_address">'), 'address');
  assert.equal(fieldKind('<input type="password" name="pw">'), 'password');
  assert.equal(fieldKind('<input type="hidden" name="email">'), null);
  assert.equal(fieldKind('<input type="search" name="q">'), null);
  assert.equal(fieldKind('<textarea name="message">'), 'text');
});

test('parseForms: action resolved against the page, fields deduplicated', () => {
  const f = parseForms('<form action="/send" method=POST><input type=email><input name=email2 type=email><input name="vorname"></form><form><input type=hidden name=t></form>', URL_);
  assert.deepEqual(f, [{ page: URL_, action: 'https://x.example.com/send', method: 'post', fields: ['email', 'name'] }]);
});

test('privacy.forms: personal data noted, http target high, external target low', async () => {
  const html = page('<form action="http://x.example.com/old"><input type="email"></form><form action="https://formspree.io/f/abc"><input name="name"><input type=tel></form>');
  const { result } = await runOn(site(html), URL_, plan, { render: { [URL_]: { html, requests: [] } } });
  assert.deepEqual(ids(result.findings), ['privacy.forms/external-action', 'privacy.forms/insecure-action', 'privacy.forms/personal-data']);
  const p = result.findings.find((f) => f.id === 'privacy.forms/personal-data')!;
  assert.deepEqual(p.vars, { count: '2', fields: 'email, name, phone' });
  assert.match(result.findings.find((f) => f.id === 'privacy.forms/external-action')!.vars!.list!, /formspree/);
});

test('privacy.llm-data-flow: personal form plus OpenAI in the browser; Mistral (EU) alone is no finding', async () => {
  const html = page('<form><input type="email"></form><script src="/a.js"></script>');
  const js = (u: string) => ({ 'https://x.example.com/a.js': { headers: { 'content-type': 'application/javascript' }, body: `fetch("${u}")` } });
  const us = await runOn(site(html, js('https://api.openai.com/v1/chat/completions')), URL_, plan, { render: { [URL_]: { html, requests: [] } } });
  const f = us.result.findings.find((x) => x.id === 'privacy.llm-data-flow/non-eu-llm')!;
  assert.equal(f.severity, 'medium');
  assert.equal(f.vars!.list, 'OpenAI (US)');
  const eu = await runOn(site(html, js('https://api.mistral.ai/v1/chat')), URL_, plan, { render: { [URL_]: { html, requests: [] } } });
  assert.ok(!eu.result.findings.some((x) => x.id.startsWith('privacy.llm-data-flow')));
  const noForm = page('<script src="/a.js"></script>');
  const none = await runOn(site(noForm, js('https://api.openai.com/v1/x')), URL_, plan, { render: { [URL_]: { html: noForm, requests: [] } } });
  assert.ok(!none.result.findings.some((x) => x.id.startsWith('privacy.')));
});

const aiPlan = parsePlan({
  plan: 'a', limits: { totalMs: 10000, requests: 50, browser: false },
  modules: ['collect.page', 'collect.bundles', 'ai.prompt-injection-surface'],
  presentation: { showFindings: 'all', fixPrompts: true },
});
const jsSite = (code: string) => site(page('<script src="/a.js"></script>'), { 'https://x.example.com/a.js': { headers: { 'content-type': 'application/javascript' }, body: code } });
const pis = async (code: string) => (await runOn(jsSite(code), URL_, aiPlan)).result.findings.filter((f) => f.id.startsWith('ai.prompt-injection-surface'));

test('ai.prompt-injection-surface: AI answer into innerHTML / dangerouslySetInnerHTML, not when sanitised', async () => {
  const [f] = await pis('const r=await res.json();el.innerHTML=r.choices[0].message.content;');
  assert.equal(f!.severity, 'medium');
  assert.equal(f!.confidence, 'possible');
  assert.equal((await pis('jsx("div",{dangerouslySetInnerHTML:{__html:marked(msg.role==="assistant"?msg.content:"")}})')).length, 1);
  assert.equal((await pis('el.innerHTML=DOMPurify.sanitize(r.choices[0].message.content)')).length, 0);
  assert.equal((await pis('el.innerHTML="<b>"+user.name+"</b>"')).length, 0, 'no AI context');
  assert.equal((await pis('if(el.innerHTML==x)r.choices[0]')).length, 0, 'comparison is no sink');
});
