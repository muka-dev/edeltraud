// Registrable domain ("site") by the Public Suffix List, as browsers use it (ICANN and private
// section, so 'a.vercel.app' and 'b.vercel.app' are different sites). The list ships as a file
// (MPL-2.0, src/modules/data/public_suffix_list.dat); refresh it with scripts/update-psl.ts.
import { readFileSync } from 'node:fs';

let rules: { exact: Set<string>; wild: Set<string>; except: Set<string> } | null = null;

function load() {
  if (rules) return rules;
  const exact = new Set<string>();
  const wild = new Set<string>();
  const except = new Set<string>();
  for (const raw of readFileSync(new URL('./data/public_suffix_list.dat', import.meta.url), 'utf8').split('\n')) {
    const line = raw.trim().split(/\s/)[0]!.toLowerCase();
    if (!line || line.startsWith('//')) continue;
    const rule = domainToASCII(line);
    if (rule.startsWith('!')) except.add(rule.slice(1));
    else if (rule.startsWith('*.')) wild.add(rule.slice(2));
    else exact.add(rule);
  }
  return (rules = { exact, wild, except });
}

function domainToASCII(d: string): string {
  if (/^[\x00-\x7f]*$/.test(d)) return d;
  const prefix = d.match(/^(!|\*\.)/)?.[0] ?? '';
  try {
    return prefix + new URL(`http://${d.slice(prefix.length)}`).hostname;
  } catch {
    return d;
  }
}

/** Number of labels of the public suffix of the host (at least 1: unknown TLDs count as suffix). */
function suffixLength(labels: string[]): number {
  const { exact, wild, except } = load();
  let best = 1;
  for (let i = 0; i < labels.length; i++) {
    const s = labels.slice(i).join('.');
    const n = labels.length - i;
    if (except.has(s)) return n - 1;
    if (exact.has(s)) best = Math.max(best, n);
    if (i > 0 && wild.has(s)) best = Math.max(best, n + 1);
  }
  return best;
}

/** eTLD+1, e.g. 'app.example.co.uk' → 'example.co.uk', 'x.vercel.app' → 'x.vercel.app'. A bare suffix is returned as is. */
export function registrableDomain(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 1) return labels.join('.');
  const n = suffixLength(labels);
  return labels.slice(-Math.min(labels.length, n + 1)).join('.');
}
