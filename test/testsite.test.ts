// Regression test against the test targets of muka-dev/target.m-ko.de (target.m-ko.de and subdomains).
// Runs in process, no network: the targets' handle() is the Http. Expected findings come from the
// targets' expected.json. Locally: clone the repo into .targets/ (or set TARGETS_DIR); CI does it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runPlan } from '../src/core/processor.ts';
import { loadPlan } from '../src/core/plan.ts';
import { createRegistry } from '../src/modules/index.ts';
import type { Http, HttpRequest, HttpResponse } from '../src/core/types.ts';

interface Res { status: number; headers: Record<string, string>; setCookies: string[]; body: string }
type Handle = (host: string, base: string, req: { method: string; url: string; body: string; origin: string }) => Res;
interface Expected { host: string; exact?: boolean; ampel: string[]; report: string[]; deep: string[] }

const DIR = resolve(process.env.TARGETS_DIR ?? '.targets');
const BASE = 'target.test';
const PLANS = ['ampel', 'report', 'deep'] as const;

class TargetsHttp implements Http {
  readonly external: string[] = [];
  private handle: Handle;
  constructor(handle: Handle) {
    this.handle = handle;
  }
  async fetch(req: HttpRequest): Promise<HttpResponse> {
    const u = new URL(req.url);
    const base = { url: req.url, finalUrl: req.url, redirects: [], truncated: false };
    // The targets must answer every probe themselves; nothing may go elsewhere.
    if (u.hostname !== BASE && !u.hostname.endsWith(`.${BASE}`)) {
      this.external.push(req.url);
      return { ...base, status: 404, headers: {}, setCookies: [], body: '' };
    }
    // Caddy in front redirects HTTP to HTTPS.
    if (u.protocol === 'http:') return { ...base, status: 308, headers: { location: req.url.replace(/^http:/, 'https:') }, setCookies: [], body: '' };
    const o = this.handle(u.host, BASE, { method: req.method ?? 'GET', url: u.pathname + u.search, body: req.body ?? '', origin: req.headers?.Origin ?? '' });
    const body = req.method === 'HEAD' ? '' : o.body;
    const max = req.maxBytes ?? Infinity;
    return { ...base, status: o.status, headers: o.headers, setCookies: o.setCookies, body: body.slice(0, max), truncated: body.length > max };
  }
}

const present = existsSync(resolve(DIR, 'expected.json'));
const skip = present ? false : `test targets not found in ${DIR} (clone muka-dev/target.m-ko.de there)`;
if (!present && process.env.CI) throw new Error(String(skip));

const expected: Record<string, Expected> = present ? JSON.parse(readFileSync(resolve(DIR, 'expected.json'), 'utf8')) : {};
for (const [name, exp] of Object.entries(expected)) {
  if (name.startsWith('$')) continue;
  const host = exp.host ? `${exp.host}.${BASE}` : BASE;
  for (const [i, plan] of PLANS.entries()) {
    test(`targets: ${name} / ${plan}`, { skip }, async () => {
      const { handle } = (await import(pathToFileURL(resolve(DIR, 'src/index.ts')).href)) as { handle: Handle };
      const http = new TargetsHttp(handle);
      const { result } = await runPlan({
        plan: loadPlan(plan),
        target: { url: `https://${host}/`, host, ownershipVerified: true },
        registry: createRegistry(),
        http,
      });
      const found = new Set(result.findings.map((f) => f.id));
      // The control site must read as green: a site without JavaScript is not an incomplete scan.
      if (exp.exact) assert.equal(result.verdict.light, 'green', `${name}/${plan}: light ${result.verdict.light}`);
      // Lists build on each other: report expects everything from ampel, deep everything from report.
      const want = PLANS.slice(0, i + 1).flatMap((p) => exp[p]);
      if (exp.exact) assert.deepEqual([...found].sort(), [...new Set(want)].sort(), `${name}/${plan}: unexpected findings`);
      else assert.deepEqual(want.filter((id) => !found.has(id)), [], `${name}/${plan}: missing findings`);
      assert.deepEqual(http.external, [], 'requests left the test targets');
    });
  }
}
