import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { deflateRawSync, crc32 } from 'node:zlib';
import { PATTERNS } from '../src/modules/analyze/secrets.ts';

const ctx: Record<string, unknown> = { TextDecoder, DecompressionStream, Blob, Response, atob, Buffer };
ctx.self = ctx;
vm.runInNewContext(readFileSync('web/assets/repo-core.js', 'utf8'), ctx);
const R = ctx.RepoCheck as {
  scan(files: { path: string; text: string }[]): { findings: { id: string; severity: string; file: string; line: number; vars: Record<string, string> }[]; light: string; files: number };
  readZip(b: ArrayBuffer): Promise<{ path: string; text: string }[]>;
  SECRETS: [string, string, RegExp, string][];
};
const plain = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const ids = (r: ReturnType<typeof R.scan>) => plain(r.findings.map((f) => f.id));

test('repo-core: secret patterns are the same as on the server', () => {
  assert.deepEqual(plain(R.SECRETS.map((s) => [s[0], s[2].source, s[3]])), PATTERNS.map((p) => [p.kind, p.re.source, p.severity]));
});

test('repo-core: keys masked, .env, public secret variables, service_role JWT', () => {
  const key = 'sk-proj-' + 'A'.repeat(48);
  const jwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ role: 'service_role' })).toString('base64url')}.${'s'.repeat(20)}`;
  const r = R.scan([
    { path: '.env.local', text: `OPENAI_API_KEY=${key}` },
    { path: 'src/lib/ai.ts', text: `\n\nconst k = import.meta.env.VITE_OPENAI_API_KEY;\nconst admin = "${jwt}"` },
    { path: 'node_modules/x/index.js', text: key },
    { path: '.env.example', text: 'X=1' },
  ]);
  assert.deepEqual(ids(r).sort(), ['repo.env-file', 'repo.public-secret-var', 'repo.secret', 'repo.secret']);
  assert.equal(r.light, 'red');
  assert.equal(r.files, 3, 'node_modules is skipped');
  const s = r.findings.find((f) => f.vars.provider === 'OpenAI')!;
  assert.ok(!JSON.stringify(r).includes(key) && !JSON.stringify(r).includes(jwt), 'no raw secret in the result');
  assert.equal(s.file, '.env.local');
  assert.equal(r.findings.find((f) => f.id === 'repo.public-secret-var')!.line, 3);
});

test('repo-core: Supabase migrations, Firebase rules, LLM in the browser', () => {
  const r = R.scan([
    { path: 'supabase/migrations/1_init.sql', text: 'create table public.notes (id int);\ncreate table if not exists "profiles" (id uuid);\nalter table public.profiles enable row level security;\ncreate policy "all" on profiles for select using (true);' },
    { path: 'firestore.rules', text: 'match /{d=**} { allow read, write: if true; }' },
    { path: 'src/Chat.tsx', text: 'const c = new OpenAI({ dangerouslyAllowBrowser: true });\n<div dangerouslySetInnerHTML={{ __html: msg.role === "assistant" ? msg.content : "" }} />' },
    { path: 'src/Safe.tsx', text: '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(answer.choices[0].message.content) }} />' },
  ]);
  assert.deepEqual(ids(r).sort(), ['repo.firebase-open-rules', 'repo.llm-browser-flag', 'repo.llm-html-sink', 'repo.sql-no-rls', 'repo.sql-open-policy']);
  assert.equal(r.findings.find((f) => f.id === 'repo.sql-no-rls')!.vars.table, 'notes');
  assert.equal(R.scan([{ path: 'src/a.ts', text: 'export const x = 1;' }]).light, 'green');
});

function zip(entries: { name: string; data: string; store?: boolean }[]): ArrayBuffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let off = 0;
  for (const e of entries) {
    const raw = Buffer.from(e.data);
    const body = e.store ? raw : deflateRawSync(raw);
    const name = Buffer.from(e.name);
    const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(e.store ? 0 : 8, 8);
    h.writeUInt32LE(crc32(raw), 14); h.writeUInt32LE(body.length, 18); h.writeUInt32LE(raw.length, 22); h.writeUInt16LE(name.length, 26);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(e.store ? 0 : 8, 10);
    c.writeUInt32LE(crc32(raw), 16); c.writeUInt32LE(body.length, 20); c.writeUInt32LE(raw.length, 24); c.writeUInt16LE(name.length, 28); c.writeUInt32LE(off, 42);
    parts.push(h, name, body);
    central.push(c, name);
    off += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  const all = Buffer.concat([...parts, cd, end]);
  return all.buffer.slice(all.byteOffset, all.byteOffset + all.length);
}

test('repo-core: ZIP with stored and deflated entries, ignored folders skipped', async () => {
  const files = await R.readZip(zip([
    { name: 'app/src/a.ts', data: 'const x = "' + 'sk-proj-' + 'B'.repeat(48) + '";' },
    { name: 'app/.env', data: 'A=1', store: true },
    { name: 'app/node_modules/y.js', data: 'nope' },
    { name: 'app/logo.png', data: 'png' },
  ]));
  assert.deepEqual(plain(files.map((f) => f.path)), ['app/src/a.ts', 'app/.env']);
  assert.deepEqual(ids(R.scan(files)).sort(), ['repo.env-file', 'repo.secret']);
  await assert.rejects(R.readZip(new ArrayBuffer(10)), /not a zip/);
});
