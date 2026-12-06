import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { runOn, parsePlan } from './helpers.ts';
import { MODULES } from '../src/modules/index.ts';
import { agentRisk, cfgauditRunner, isAgentFile, mapSeverity, parseCfgauditJson } from '../src/modules/probe/agentcfg.ts';
import { present } from '../src/report/present.ts';

const mk = (show: 'all' | number) => parsePlan({
  plan: 't', limits: { totalMs: 10000, requests: 50, browser: false },
  modules: ['collect.page', 'agentcfg.exposed'],
  presentation: { showFindings: show, fixPrompts: false },
});
const O = 'https://app.example.com';
const html = (body: string) => ({ headers: { 'content-type': 'text/html' }, body });
const base = (): Record<string, any> => ({ [O + '/']: html('<html><body>app</body></html>'), 'http://app.example.com/': { redirect: O + '/' } });
const SETTINGS = JSON.stringify({ permissions: { allow: ['Bash(*)'] }, env: { KEY: 'sk-ant-api03-' + 'abcd'.repeat(6) } });
const run = (site: any, plan = mk('all'), verified = true) => runOn(site, O + '/', plan, { modules: [...MODULES], ownershipVerified: verified });

const FAKE = JSON.stringify([
  { RuleID: 'CFG001', Severity: 'error', File: './.claude/settings.json', Line: 1, Col: 3, Message: 'permissions.allow contains "Bash(*)"', OWASP: 'LLM03' },
  { RuleID: 'CFG007', Severity: 'error', File: './.claude/settings.json', Line: 1, Col: 9, Message: 'env.KEY contains a hardcoded Anthropic API key', OWASP: 'LLM02' },
  { RuleID: 'CFG006', Severity: 'warn', File: './.claude/settings.json', Line: 1, Col: 2, Message: 'permissions.deny is absent', OWASP: 'LLM03' },
]);

test('agentcfg: helpers', () => {
  assert.equal(isAgentFile('json', SETTINGS), true);
  assert.equal(isAgentFile('json', '<html><body>{}</body></html>'), false);
  assert.equal(isAgentFile('json', '{"a":1}'), false);
  assert.equal(isAgentFile('md', '# Project\n' + 'rules '.repeat(20)), true);
  assert.equal(mapSeverity({ RuleID: 'CFG007', Severity: 'error' }), 'critical');
  assert.equal(mapSeverity({ RuleID: 'CFG001', Severity: 'error' }), 'high');
  assert.equal(parseCfgauditJson('cfgaudit: scanning\n' + FAKE).length, 3);
  assert.equal(agentRisk([]), 'low');
  assert.equal(agentRisk([{ severity: 'medium' }]), 'medium');
  assert.equal(agentRisk([{ severity: 'high' }]), 'high');
});

test('agentcfg: exposed file is reported, cfgaudit findings mapped, no secret leaks', async () => {
  const orig = cfgauditRunner.run;
  cfgauditRunner.run = async () => FAKE;
  try {
    const site = base();
    site[O + '/.claude/settings.json'] = { headers: { 'content-type': 'application/json' }, body: SETTINGS };
    const r = await run(site);
    const f = r.result.findings.filter((x: any) => x.module === 'agentcfg.exposed');
    assert.deepEqual(f.map((x: any) => x.id).sort(), ['agentcfg.exposed/cfg001', 'agentcfg.exposed/cfg006', 'agentcfg.exposed/cfg007', 'agentcfg.exposed/file-exposed']);
    assert.ok(f.every((x: any) => x.category === 'agent'));
    assert.equal(f.find((x: any) => x.id.endsWith('cfg007'))!.severity, 'critical');
    assert.ok(!JSON.stringify(r.result).includes('abcdabcd'));
  } finally {
    cfgauditRunner.run = orig;
  }
});

test('agentcfg: SPA fallback and missing files give no findings', async () => {
  const site = base();
  const spa = html('<html><body>' + '<!--x-->'.repeat(20) + 'app</body></html>');
  for (const p of ['/edeltraud-404-baseline', '/.claude/settings.json', '/.mcp.json', '/CLAUDE.md']) site[O + p] = spa;
  const r = await run(site);
  assert.deepEqual(r.result.findings.filter((x: any) => x.module === 'agentcfg.exposed'), []);
});

test('agentcfg: without ownership the module is not run', async () => {
  const r = await run(base(), mk('all'), false);
  assert.ok(r.result.notChecked.some((n: any) => n.module === 'agentcfg.exposed' && n.reason === 'ownership'));
});

test('agentcfg: missing binary is "unsupported", file finding stays', async () => {
  const orig = cfgauditRunner.run;
  cfgauditRunner.run = async () => { throw Object.assign(new Error('spawn cfgaudit ENOENT'), { code: 'ENOENT' }); };
  try {
    const site = base();
    site[O + '/.mcp.json'] = { headers: { 'content-type': 'application/json' }, body: '{"mcpServers":{"x":{"command":"npx"}}}' };
    const r = await run(site);
    assert.deepEqual(r.result.findings.map((x: any) => x.id), ['agentcfg.exposed/file-exposed']);
    assert.ok(r.result.notChecked.some((n: any) => n.module === 'agentcfg.exposed' && n.reason === 'unsupported'));
  } finally {
    cfgauditRunner.run = orig;
  }
});

test('agentcfg: free plan shows one risk word and no details', async () => {
  const orig = cfgauditRunner.run;
  cfgauditRunner.run = async () => FAKE;
  try {
    const site = base();
    site[O + '/.claude/settings.json'] = { headers: { 'content-type': 'application/json' }, body: SETTINGS };
    const plan = mk(3);
    const r = await run(site, plan);
    const p = present(r.result, plan, 'de');
    assert.equal(p.agentConfig?.risk, 'high');
    assert.match(p.agentConfig!.hint, /hoch/);
    assert.ok(p.findings.every((f) => !f.id.startsWith('agentcfg')));
    assert.equal(p.lockedText, undefined);
    const full = present(r.result, mk('all'), 'de');
    assert.ok(full.findings.some((f) => f.id.startsWith('agentcfg')));
  } finally {
    cfgauditRunner.run = orig;
  }
});

const REAL = process.env['CFGAUDIT_BIN'];
test('agentcfg: real cfgaudit binary', { skip: !REAL || !existsSync(REAL) }, async () => {
  const site = base();
  site[O + '/.claude/settings.json'] = { headers: { 'content-type': 'application/json' }, body: SETTINGS };
  const r = await run(site);
  const ids = r.result.findings.filter((x: any) => x.module === 'agentcfg.exposed').map((x: any) => x.id);
  assert.ok(ids.includes('agentcfg.exposed/cfg001') && ids.includes('agentcfg.exposed/cfg007'), ids.join(','));
});

import { toSarif } from '../src/report/sarif.ts';
import { owaspLlm } from '../src/report/owasp.ts';

test('owasp + sarif: mapping, rules, results, masked evidence', async () => {
  const orig = cfgauditRunner.run;
  cfgauditRunner.run = async () => FAKE;
  try {
    const site = base();
    site[O + '/.claude/settings.json'] = { headers: { 'content-type': 'application/json' }, body: SETTINGS };
    const r = await run(site);
    const s = toSarif(r.result, 'en') as any;
    assert.equal(s.version, '2.1.0');
    const run0 = s.runs[0];
    assert.equal(run0.results.length, r.result.findings.length);
    assert.ok(run0.tool.driver.rules.every((x: any) => x.id && x.shortDescription.text));
    const cfg7 = run0.results.find((x: any) => x.ruleId === 'agentcfg.exposed/cfg007');
    assert.equal(cfg7.level, 'error');
    assert.equal(cfg7.properties.owasp_llm, 'LLM02');
    assert.ok(!JSON.stringify(s).includes('abcdabcd'));
    assert.equal(owaspLlm({ module: 'ai.system-prompt-exposed', id: 'x', vars: undefined }), 'LLM08');
    assert.equal(owaspLlm({ module: 'a11y.basics', id: 'x', vars: undefined }), undefined);
  } finally {
    cfgauditRunner.run = orig;
  }
});

test('agentcfg: free plan without ownership says "not checked" in clear text', async () => {
  const plan = mk(3);
  const r = await run(base(), plan, false);
  const p = present(r.result, plan, 'de');
  assert.equal(p.agentConfig?.risk, 'unchecked');
  assert.match(p.agentConfig!.hint, /nicht geprüft.*Inhaberschaft/);
  assert.ok(!p.notChecked.some((n) => n.module === 'agentcfg.exposed'));
});

import { parseRepoUrl, repoCanonical } from '../src/core/repo.ts';

test('repo url: only public github.com repos, nothing else', () => {
  assert.deepEqual(parseRepoUrl('https://github.com/muka-dev/ai-check'), { owner: 'muka-dev', name: 'ai-check' });
  assert.deepEqual(parseRepoUrl('https://github.com/a/b.git'), { owner: 'a', name: 'b' });
  assert.deepEqual(parseRepoUrl('https://github.com/a/b/tree/feat/x'), { owner: 'a', name: 'b', ref: 'feat/x' });
  assert.equal(repoCanonical({ owner: 'a', name: 'b', ref: 'main' }), 'https://github.com/a/b/tree/main');
  for (const bad of ['http://github.com/a/b', 'https://gitlab.com/a/b', 'https://github.com/a', 'https://u:p@github.com/a/b', 'https://github.com:444/a/b', 'https://github.com/a/b?x=1', 'https://github.com/a/b/blob/main/x', 'https://github.com/a/b/tree/../x', 'https://github.com.evil.io/a/b', 'https://github.com/-a/b/', '', 5])
    assert.equal(parseRepoUrl(bad as any), null, String(bad));
});

const TOKEN = 'abc123.' + 'x'.repeat(22);
const R = 'https://raw.githubusercontent.com/acme/app/HEAD/';
const repoRun = (site: any, token = TOKEN) => runOn(site, O + '/', mk('all'), { modules: [...MODULES], ownershipVerified: true, inputs: { repo: { owner: 'acme', name: 'app' }, ownershipToken: token } });

test('agentcfg: repo files are read only with the order token in the repo', async () => {
  const orig = cfgauditRunner.run;
  cfgauditRunner.run = async () => FAKE.replaceAll('./.claude', './repo/.claude');
  try {
    const site = base();
    site[R + 'edeltraud-verify.txt'] = { headers: { 'content-type': 'text/plain' }, body: TOKEN + '\n' };
    site[R + '.claude/settings.json'] = { headers: { 'content-type': 'application/json' }, body: SETTINGS };
    const r = await repoRun(site);
    const f = r.result.findings.filter((x: any) => x.module === 'agentcfg.exposed');
    assert.ok(f.some((x: any) => x.id.endsWith('cfg001') && x.location.url === 'https://github.com/acme/app/blob/HEAD/.claude/settings.json'));
    assert.ok(!f.some((x: any) => x.id.endsWith('file-exposed')), 'a repo file is not an exposed site file');
    assert.ok(!JSON.stringify(r.result).includes('abcdabcd'));

    // wrong token: nothing is read, the report says why
    const bad = await repoRun(site, 'zzzzzz.' + 'y'.repeat(22));
    assert.equal(bad.result.findings.filter((x: any) => x.module === 'agentcfg.exposed').length, 0);
    assert.ok(bad.result.notChecked.some((n: any) => n.module === 'agentcfg.exposed' && n.reason === 'ownership'));
  } finally {
    cfgauditRunner.run = orig;
  }
});
