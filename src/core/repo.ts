/** A public GitHub repository named by the customer for the agent config check. */
export interface RepoRef {
  owner: string;
  name: string;
  /** Branch, tag or commit; absent = default branch. */
  ref?: string;
}

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const NAME = /^[A-Za-z0-9._-]{1,100}$/;
const REF = /^[A-Za-z0-9._\/-]{1,100}$/;

/**
 * Accepts only `https://github.com/<owner>/<repo>` (optionally `/tree/<branch>` or `.git`).
 * Returns null for anything else: other hosts, credentials, ports, queries, odd characters.
 */
export function parseRepoUrl(input: unknown): RepoRef | null {
  if (typeof input !== 'string' || input.length > 300) return null;
  let u: URL;
  try {
    u = new URL(input.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.hostname !== 'github.com' || u.port || u.username || u.password || u.search || u.hash) return null;
  const parts = u.pathname.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0]!;
  const name = parts[1]!.replace(/\.git$/, '');
  if (!OWNER.test(owner) || !NAME.test(name) || name === '.' || name === '..') return null;
  let ref: string | undefined;
  if (parts.length > 2) {
    if (parts[2] !== 'tree' || parts.length < 4) return null;
    ref = parts.slice(3).join('/');
    if (!REF.test(ref) || ref.includes('..') || ref.startsWith('/') || ref.endsWith('/')) return null;
  }
  return { owner, name, ...(ref ? { ref } : {}) };
}

export const repoLabel = (r: RepoRef) => `${r.owner}/${r.name}${r.ref ? `@${r.ref}` : ''}`;
export const repoCanonical = (r: RepoRef) => `https://github.com/${r.owner}/${r.name}${r.ref ? `/tree/${r.ref}` : ''}`;
