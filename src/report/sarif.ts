import { findingText } from '../i18n/index.ts';
import type { Finding, Lang, ScanResult, Severity } from '../core/types.ts';
import { OWASP_LLM_2026, owaspLlm } from './owasp.ts';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SCORE: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };

/** SARIF 2.1.0 log for GitHub Code Scanning and other tools. Evidence is already masked in findings. */
export function toSarif(result: ScanResult, lang: Lang = 'en', findings: readonly Finding[] = result.findings) {
  const ruleIds = [...new Set(findings.map((f) => f.id))].sort();
  const first = (id: string) => findings.find((f) => f.id === id)!;
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'EDEL.TRAUD.AI',
            version: result.tool.version,
            informationUri: 'https://github.com/muka-dev/edeltraud',
            rules: ruleIds.map((id) => {
              const f = first(id);
              const t = findingText(lang, f.messageKey, f.vars);
              const owasp = owaspLlm(f);
              return {
                id,
                name: id.replace(/[^A-Za-z0-9]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()).replace(/ /g, ''),
                shortDescription: { text: t.title },
                fullDescription: { text: t.explain || t.title },
                help: { text: t.fix || t.title },
                properties: { category: f.category, ...(owasp ? { owasp_llm: owasp, owasp_llm_name: OWASP_LLM_2026[owasp], tags: [`OWASP-${owasp}`] } : {}) },
              };
            }),
          },
        },
        results: findings.map((f) => {
          const t = findingText(lang, f.messageKey, f.vars);
          const owasp = owaspLlm(f);
          const uri = f.location.url ?? f.location.file ?? result.target.url;
          return {
            ruleId: f.id,
            level: LEVEL[f.severity],
            message: { text: t.explain ? `${t.title}. ${t.explain}` : t.title },
            locations: [{ physicalLocation: { artifactLocation: { uri }, ...(f.location.line ? { region: { startLine: f.location.line } } : {}) } }],
            partialFingerprints: { 'edeltraud/v1': f.fingerprint },
            properties: {
              severity: f.severity,
              confidence: f.confidence,
              'security-severity': SCORE[f.severity],
              ...(owasp ? { owasp_llm: owasp } : {}),
              ...(f.evidence ? { evidence: f.evidence } : {}),
            },
          };
        }),
        properties: { target: result.target.url, complete: result.complete },
      },
    ],
  };
}
