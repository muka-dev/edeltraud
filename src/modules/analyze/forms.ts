// B10: forms that collect personal data and where they send it. Passive: reads the HTML that
// was loaded anyway (rendered DOM, else static page and crawled subpages). Field names and types
// only, never values.
import { finding } from '../../core/finding.ts';
import type { CheckModule, Finding, ModuleContext, ModuleResult, RenderData } from '../../core/types.ts';
import type { PageData } from '../util.ts';
import { LLM_COUNTRY, LLM_ENDPOINTS } from './ai.ts';
import { classifyHost, isEuEeaCh, isUnknown } from './thirdparty-db.ts';

export type FieldKind = 'email' | 'phone' | 'name' | 'address' | 'birthdate' | 'payment' | 'password' | 'text';

export interface FormInfo {
  page: string;
  /** Absolute action URL; the page itself when the form has none (JS forms). */
  action: string;
  method: string;
  fields: FieldKind[];
}

const PERSONAL: readonly FieldKind[] = ['email', 'phone', 'name', 'address', 'birthdate', 'payment'];

const attr = (tag: string, name: string) => new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag)?.slice(1).find((x) => x !== undefined) ?? '';

/** Kind of one <input>/<textarea>/<select> from type, autocomplete, name and id. */
export function fieldKind(tag: string): FieldKind | null {
  const type = attr(tag, 'type').toLowerCase();
  if (['hidden', 'submit', 'button', 'reset', 'image', 'checkbox', 'radio', 'search', 'range', 'color', 'file'].includes(type)) return null;
  const hint = [attr(tag, 'autocomplete'), attr(tag, 'name'), attr(tag, 'id')].join(' ').toLowerCase();
  if (type === 'email' || /\be-?mail\b|email/.test(hint)) return 'email';
  if (type === 'tel' || /\btel\b|phone|mobile|telefon|celular|telemovel/.test(hint)) return 'phone';
  if (type === 'password' || /password|passwort|senha/.test(hint)) return 'password';
  if (/\bcc-|card|iban|bic\b|kreditkarte|cartao/.test(hint)) return 'payment';
  if (/bday|birth|geburt|nascimento/.test(hint) || type === 'date' && /birth|geburt|nasc/.test(hint)) return 'birthdate';
  if (/street|address|strasse|straße|plz|postal|zip|city|\bort\b|morada|endereco|cep\b/.test(hint)) return 'address';
  if (/(^|[\s_-])(given-|family-|first|last|full|sur|vor|nach)?name\b|\bnome\b/.test(hint) && !/user-?name|login|company|firma/.test(hint)) return 'name';
  return /^(text|)$/.test(type) || tag.toLowerCase().startsWith('<textarea') ? 'text' : null;
}

/** All <form> elements of one HTML document with their field kinds. */
export function parseForms(html: string, pageUrl: string): FormInfo[] {
  const out: FormInfo[] = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const open = `<form${m[1] ?? ''}>`;
    let action = pageUrl;
    try {
      const a = attr(open, 'action').trim();
      if (a && !/^javascript:/i.test(a)) action = new URL(a, pageUrl).toString();
    } catch { /* keep the page */ }
    const fields = [...(m[2] ?? '').matchAll(/<(input|textarea|select)\b[^>]*>/gi)].map((f) => fieldKind(f[0])).filter((k): k is FieldKind => k !== null);
    if (fields.length) out.push({ page: pageUrl, action, method: (attr(open, 'method') || 'get').toLowerCase(), fields: [...new Set(fields)] });
  }
  return out;
}

function documents(ctx: ModuleContext): { html: string; url: string }[] {
  const render = ctx.artifacts.list('render')[0]?.data as RenderData | undefined;
  const page = ctx.artifacts.list('page')[0]?.data as PageData | undefined;
  const docs = render ? [{ html: render.html, url: render.finalUrl }] : page ? [{ html: page.html, url: page.finalUrl }] : [];
  for (const a of ctx.artifacts.list('subpage')) docs.push({ html: (a.data as PageData).html, url: (a.data as PageData).finalUrl });
  return docs;
}

const hostOf = (u: string) => {
  try { return new URL(u).hostname; } catch { return ''; }
};

// ---------- privacy.forms ----------

export const privacyForms: CheckModule = {
  manifest: {
    id: 'privacy.forms',
    version: '0.1.0',
    kind: 'analyzer',
    mode: 'passive',
    category: 'privacy',
    requires: [],
    uses: ['artifact:render', 'artifact:page', 'artifact:subpage'],
    provides: ['fact:privacy.personalForms'],
    params: {},
    budget: {},
  },
  run(ctx): ModuleResult {
    const m = privacyForms.manifest;
    const forms = documents(ctx).flatMap((d) => parseForms(d.html, d.url));
    const personal = forms.filter((f) => f.fields.some((k) => PERSONAL.includes(k)));
    const sensitive = forms.filter((f) => f.fields.some((k) => PERSONAL.includes(k) || k === 'password'));
    const out: Finding[] = [];
    if (personal.length) {
      const kinds = [...new Set(personal.flatMap((f) => f.fields.filter((k) => PERSONAL.includes(k))))];
      out.push(finding(m, { kind: 'personal-data', severity: 'info', confidence: 'confirmed', location: { url: personal[0]!.page }, messageKey: 'privacy.forms', vars: { count: String(personal.length), fields: kinds.join(', ') } }));
    }
    const insecure = sensitive.filter((f) => f.action.startsWith('http:'));
    if (insecure.length) {
      out.push(finding(m, { kind: 'insecure-action', severity: 'high', confidence: 'confirmed', location: { url: insecure[0]!.page }, messageKey: 'privacy.forms-http', vars: { target: insecure[0]!.action } }));
    }
    const external = new Map<string, string>();
    for (const f of sensitive) {
      const c = classifyHost(f.action, hostOf(f.page));
      if (c) external.set(isUnknown(c) ? c.host : c.name, isUnknown(c) ? c.host : `${c.name} (${c.country})`);
    }
    if (external.size) {
      out.push(finding(m, { kind: 'external-action', severity: 'low', confidence: 'confirmed', location: { url: sensitive[0]!.page }, messageKey: 'privacy.forms-external', vars: { list: [...external.values()].join(', ') }, discriminator: [...external.keys()].sort().join(',') }));
    }
    return { findings: out, facts: { 'privacy.personalForms': personal.length > 0 } };
  },
};

// ---------- privacy.llm-data-flow ----------

/**
 * Personal-data forms plus a direct browser call to an LLM provider outside the EU/EEA/CH:
 * entries may end up with that provider. A hint, no legal assessment.
 */
export const privacyLlmDataFlow: CheckModule = {
  manifest: {
    id: 'privacy.llm-data-flow',
    version: '0.1.0',
    kind: 'analyzer',
    mode: 'passive',
    category: 'privacy',
    requires: [],
    uses: ['fact:privacy.personalForms', 'fact:ai.client-llm', 'artifact:render'],
    provides: [],
    params: {},
    budget: {},
  },
  run(ctx): ModuleResult {
    const m = privacyLlmDataFlow.manifest;
    if (!ctx.facts.get<boolean>('privacy.personalForms')) return {};
    const providers = new Set(ctx.facts.get<string[]>('ai.client-llm') ?? []);
    const render = ctx.artifacts.list('render')[0]?.data as RenderData | undefined;
    for (const r of render?.requests ?? []) for (const [re, name] of LLM_ENDPOINTS) if (re.test(r.url)) providers.add(name);
    const outside = [...providers].filter((p) => !isEuEeaCh(LLM_COUNTRY[p] ?? 'US')).sort();
    if (!outside.length) return {};
    const list = outside.map((p) => `${p} (${LLM_COUNTRY[p] ?? '?'})`).join(', ');
    return {
      findings: [finding(m, { kind: 'non-eu-llm', severity: 'medium', confidence: 'possible', location: { url: render?.finalUrl ?? ctx.target.url }, messageKey: 'privacy.llm-data-flow', vars: { list }, discriminator: outside.join(',') })],
    };
  },
};
