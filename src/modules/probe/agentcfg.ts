import { execFile } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { finding } from '../../core/finding.ts';
import { repoLabel, type RepoRef } from '../../core/repo.ts';
import type { CheckModule, Finding, HttpResponse, ModuleContext, NotChecked, Severity } from '../../core/types.ts';
import type { PageData } from '../util.ts';

/**
 * Agent configuration files that must never be served by a website.
 * Read only: GET with a capped body. The files are checked by cfgaudit (Apache-2.0,
 * https://github.com/cfgaudit/cfgaudit), an external tool; see NOTICE.
 */
export const AGENT_FILES: readonly { path: string; kind: 'json' | 'md' }[] = [
  { path: '/.claude/settings.json', kind: 'json' },
  { path: '/.claude/settings.local.json', kind: 'json' },
  { path: '/.mcp.json', kind: 'json' },
  { path: '/.cursor/mcp.json', kind: 'json' },
  { path: '/.vscode/mcp.json', kind: 'json' },
  { path: '/CLAUDE.md', kind: 'md' },
  { path: '/AGENTS.md', kind: 'md' },
];

/** Files read from the customer's public repository (raw.githubusercontent.com, no clone, no token). */
export const REPO_FILES: readonly { path: string; kind: 'json' | 'md' }[] = [
  ...AGENT_FILES.map((f) => ({ path: f.path.slice(1), kind: f.kind })),
  { path: '.cursorrules', kind: 'md' },
  { path: '.github/copilot-instructions.md', kind: 'md' },
];
export const REPO_PROOF_FILE = 'edeltraud-verify.txt';

const BASELINE_PATH = '/edeltraud-404-baseline';
const MAX_BYTES = 64 * 1024;
const looksLikeHtml = (b: string) => /^\s*(<!doctype html|<html|<head|<body|<!--)/i.test(b) || /<\/?(html|head|body|script)\b/i.test(b.slice(0, 600));

/** True if the body is a real agent file and not an HTML fallback page. */
export function isAgentFile(kind: 'json' | 'md', body: string): boolean {
  if (!body.trim() || looksLikeHtml(body)) return false;
  if (kind === 'md') return /^#{1,3}\s+\S/m.test(body) && body.length > 40;
  try {
    const j = JSON.parse(body);
    return !!j && typeof j === 'object' && ['permissions', 'mcpServers', 'servers', 'hooks', 'env', 'enabledMcpjsonServers'].some((k) => k in j);
  } catch {
    return false;
  }
}

/** One finding of cfgaudit's `--format json` output. */
export interface CfgFinding {
  RuleID: string;
  Severity: 'error' | 'warn' | 'info';
  File: string;
  Line: number;
  Message: string;
  OWASP?: string;
  AVEID?: string;
}

export function parseCfgauditJson(out: string): CfgFinding[] {
  const start = out.indexOf('[');
  if (start < 0) return [];
  const arr = JSON.parse(out.slice(start));
  if (!Array.isArray(arr)) return [];
  return arr.filter((f) => f && /^CFG\d{3}$/.test(f.RuleID) && ['error', 'warn', 'info'].includes(f.Severity));
}

/** cfgaudit error → high, warn → medium, info → low. Hardcoded secrets (CFG007) are critical. */
export function mapSeverity(f: Pick<CfgFinding, 'RuleID' | 'Severity'>): Severity {
  if (f.RuleID === 'CFG007') return 'critical';
  return f.Severity === 'error' ? 'high' : f.Severity === 'warn' ? 'medium' : 'low';
}

/** The one word the free traffic light shows: from the worst finding of this module. */
export function agentRisk(findings: readonly Pick<Finding, 'severity'>[]): 'low' | 'medium' | 'high' {
  if (findings.some((f) => f.severity === 'critical' || f.severity === 'high')) return 'high';
  if (findings.some((f) => f.severity === 'medium')) return 'medium';
  return 'low';
}

/** Runs the pinned cfgaudit binary on a directory. Replaceable in tests. */
export const cfgauditRunner = {
  bin: () => process.env['CFGAUDIT_BIN'] ?? '/usr/local/bin/cfgaudit',
  run(dir: string): Promise<string> {
    return new Promise((resolve, reject) => {
      // The scanned files must not configure their own audit (--config /dev/null), no shell, minimal environment, short timeout.
      execFile(this.bin(), ['--format', 'json', '--config', '/dev/null', '.'], { cwd: dir, timeout: 15_000, maxBuffer: 2_000_000, env: { PATH: '/usr/bin:/bin', HOME: dir } }, (err, stdout) => {
        // Exit code 1 means "findings reported"; anything else without output is a tool error.
        if (err && !stdout) reject(err);
        else resolve(stdout);
      });
    });
  },
};

/**
 * Reads the agent config files of a public GitHub repo. Only after proof that the repo belongs
 * to the customer: the order's ownership token must be in `edeltraud-verify.txt` in the repo root.
 */
async function fetchRepoFiles(ctx: ModuleContext, repo: RepoRef, notChecked: NotChecked[]): Promise<{ path: string; body: string; url: string }[]> {
  const m = agentcfgExposed.manifest;
  const http = ctx.http!;
  const ref = encodeURI(repo.ref ?? 'HEAD');
  const raw = (p: string) => `https://raw.githubusercontent.com/${repo.owner}/${repo.name}/${ref}/${p}`;
  const fail = (reason: NotChecked['reason'], detail: string) => void notChecked.push({ module: m.id, reason, detail });
  try {
    const proof = await http.fetch({ url: raw(REPO_PROOF_FILE), maxBytes: 1024, followRedirects: false });
    if (proof.status !== 200 || !ctx.inputs?.ownershipToken || proof.body.trim() !== ctx.inputs.ownershipToken) {
      fail('ownership', `repo ${repoLabel(repo)}: ${REPO_PROOF_FILE} with the order's token not found`);
      return [];
    }
  } catch (e) {
    fail(isBudget(e) ? 'budget' : 'error', `repo ${repoLabel(repo)}: ${errText(e)}`.slice(0, 120));
    return [];
  }
  const out: { path: string; body: string; url: string }[] = [];
  for (const f of REPO_FILES) {
    try {
      const res = await http.fetch({ url: raw(f.path), maxBytes: MAX_BYTES, followRedirects: false });
      if (res.status === 200 && isAgentFile(f.kind, res.body)) {
        out.push({ path: '/' + f.path, body: res.body, url: `https://github.com/${repo.owner}/${repo.name}/blob/${repo.ref ?? 'HEAD'}/${f.path}` });
      }
    } catch (e) {
      if (isBudget(e)) { fail('budget', errText(e)); break; }
    }
  }
  return out;
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const isBudget = (e: unknown) => e instanceof Error && e.name === 'BudgetExceededError';

/** Requests well-known agent config paths; if any is served, hands the files to cfgaudit. */
export const agentcfgExposed: CheckModule = {
  manifest: {
    id: 'agentcfg.exposed',
    version: '0.1.0',
    kind: 'probe',
    mode: 'active',
    category: 'agent',
    requires: ['artifact:page'],
    uses: [],
    provides: [],
    params: {},
    budget: { requests: AGENT_FILES.length + REPO_FILES.length + 2 },
  },
  async run(ctx) {
    const m = agentcfgExposed.manifest;
    const http = ctx.http!;
    const origin = new URL((ctx.artifacts.list('page')[0]!.data as PageData).finalUrl).origin;
    const notChecked: NotChecked[] = [];
    const findings: Finding[] = [];

    let baseline: HttpResponse | null = null;
    try {
      baseline = await http.fetch({ url: origin + BASELINE_PATH, maxBytes: 2048, followRedirects: false });
    } catch (e) {
      if (isBudget(e)) return { notChecked: [{ module: m.id, reason: 'budget', detail: errText(e) }] };
    }

    const served: { path: string; body: string; url?: string }[] = [];
    for (const f of AGENT_FILES) {
      let res: HttpResponse;
      try {
        res = await http.fetch({ url: origin + f.path, maxBytes: MAX_BYTES, followRedirects: false });
      } catch (e) {
        if (isBudget(e)) { notChecked.push({ module: m.id, reason: 'budget', detail: errText(e) }); break; }
        continue;
      }
      if (res.status !== 200) continue;
      if (baseline?.status === 200 && res.body.slice(0, 256) === baseline.body.slice(0, 256)) continue;
      if (!isAgentFile(f.kind, res.body)) continue;
      served.push({ path: f.path, body: res.body });
      findings.push(finding(m, {
        kind: 'file-exposed', severity: 'medium', confidence: 'confirmed', location: { url: origin + f.path },
        evidence: `${f.path}: 200`, messageKey: 'agentcfg.file-exposed', vars: { path: f.path }, discriminator: f.path,
      }));
    }
    const repoFiles = ctx.inputs?.repo ? await fetchRepoFiles(ctx, ctx.inputs.repo, notChecked) : [];
    for (const r of repoFiles) served.push({ path: r.path, body: r.body, url: r.url });
    if (!served.length) return { findings, notChecked, facts: { 'agentcfg.checked': true } };

    const dir = await mkdtemp(join(tmpdir(), 'edel-agentcfg-'));
    try {
      for (const s of served) {
        const p = join(dir, s.url ? 'repo' : '', s.path);
        await mkdir(dirname(p), { recursive: true });
        await writeFile(p, s.body, { mode: 0o600 });
      }
      let list: CfgFinding[];
      try {
        list = parseCfgauditJson(await cfgauditRunner.run(dir));
      } catch (e) {
        const missing = (e as NodeJS.ErrnoException).code === 'ENOENT';
        notChecked.push({ module: m.id, reason: missing ? 'unsupported' : 'error', detail: `cfgaudit: ${errText(e)}`.slice(0, 120) });
        return { findings, notChecked, facts: { 'agentcfg.checked': true } };
      }
      for (const c of list) {
        // Longest match first: 'repo/CLAUDE.md' (from the repository) before 'CLAUDE.md' (from the site).
        const src = served.map((x) => ({ x, key: ((x.url ? 'repo' : '') + x.path).replace(/^\//, '') })).filter(({ key }) => c.File.endsWith(key)).sort((a, b) => b.key.length - a.key.length)[0]?.x;
        const rel = c.File.replace(/^.*?(\/\.[^/]+\/|\/(?:\.mcp|CLAUDE|AGENTS))/, '$1').replace(/^\.?\//, '/');
        findings.push(finding(m, {
          kind: c.RuleID.toLowerCase(), severity: mapSeverity(c), confidence: 'likely',
          location: { url: src?.url ?? origin + (src?.path ?? rel), ...(c.Line ? { line: c.Line } : {}) },
          // cfgaudit redacts secrets in its message; the text is only shortened here.
          evidence: c.Message.slice(0, 160),
          messageKey: 'agentcfg.rule',
          vars: { rule: c.RuleID, message: c.Message.slice(0, 200), owasp: c.OWASP ?? '', ave: c.AVEID ?? '' },
          discriminator: `${c.RuleID}:${c.Line}`,
        }));
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
    return { findings, notChecked, facts: { 'agentcfg.checked': true } };
  },
};
