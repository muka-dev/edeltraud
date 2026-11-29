// Code check for AI-built apps (C7): runs only in the browser, the code never leaves the device.
// Pure functions, no DOM, no network: works in the browser and in Node (tests).
//
// Input:  [{ path: 'src/a.ts', text: '...' }]
// Output: { findings: [{ id, severity, file, line, vars }], counts, light, files }
// Findings carry names and positions only; secret values are masked.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.RepoCheck = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var LIMITS = { maxFiles: 8000, maxFileBytes: 1024 * 1024, maxTotalBytes: 80 * 1024 * 1024 };
  var IGNORE_DIRS = ['node_modules', '.git', 'dist', 'build', '.next', '.nuxt', '.output', '.vercel', '.svelte-kit', 'coverage', 'vendor', '.venv', 'venv', '__pycache__', 'target'];
  var BINARY_EXT = /\.(png|jpe?g|gif|webp|avif|ico|pdf|zip|gz|tgz|woff2?|ttf|otf|eot|mp[34]|mov|webm|wasm|so|dll|exe|bin|pyc|lock)$/i;
  var LOCKFILE = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb)$/i;

  // Same patterns as src/modules/analyze/secrets.ts (a test keeps them in sync).
  var SECRETS = [
    ["anthropic-key", "Anthropic", /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}/g, "critical"],
    ["openai-key", "OpenAI", /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g, "critical"],
    ["openai-key", "OpenAI", /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g, "critical"],
    ["openrouter-key", "OpenRouter", /\bsk-or-v1-[a-f0-9]{64}\b/g, "critical"],
    ["groq-key", "Groq", /\bgsk_[A-Za-z0-9]{52}\b/g, "critical"],
    ["xai-key", "xAI", /\bxai-[A-Za-z0-9]{70,}\b/g, "critical"],
    ["replicate-key", "Replicate", /\br8_[A-Za-z0-9]{37}\b/g, "critical"],
    ["huggingface-key", "Hugging Face", /\bhf_[A-Za-z0-9]{34,}\b/g, "high"],
    ["stripe-secret", "Stripe", /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g, "critical"],
    ["stripe-test-secret", "Stripe", /\b(?:sk|rk)_test_[A-Za-z0-9]{20,}/g, "medium"],
    ["supabase-secret", "Supabase", /\bsb_secret_[A-Za-z0-9_-]{20,}/g, "critical"],
    ["aws-access-key", "AWS", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "high"],
    ["github-token", "GitHub", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}/g, "critical"],
    ["sendgrid-key", "SendGrid", /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, "critical"],
    ["resend-key", "Resend", /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24,}\b/g, "critical"],
    ["slack-token", "Slack", /\bxox[abprs]-[A-Za-z0-9-]{20,}/g, "critical"],
    ["private-key", "PEM", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g, "critical"]
  ];
  var JWT = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
  var ENV_FILE = /(^|\/)\.env(\.(local|production|prod|development|dev|staging))?$/i;
  var PUBLIC_SECRET_VAR = /\b(VITE|NEXT_PUBLIC|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC|GROQ|STRIPE_SECRET|API_KEY_SECRET)[A-Z0-9_]*\b/g;
  var HTML_SINK = /dangerouslySetInnerHTML\s*=?\s*\{\s*\{?\s*__html\s*:|\.innerHTML\s*=(?!=)|insertAdjacentHTML\s*\(|\bv-html\b|\{@html\s/g;
  var AI_OUTPUT = /choices\s*\[\s*0\s*\]|\.message\.content|\bcompletions?\b|generateContent|streamText|useChat|["']assistant["']|\bllm\b|\bgpt-|openai|anthropic|gemini|aiResponse|ai_response|botMessage|chatResponse/i;
  var SANITIZER = /DOMPurify|sanitize|purify|xss\s*\(|escapeHtml/i;
  var CODE_EXT = /\.(m?[jt]sx?|cjs|vue|svelte|astro|html?)$/i;
  var TEST_PATH = /(^|\/)(tests?|__tests__|spec|e2e|fixtures?|mocks?)\//i;

  function norm(p) { return String(p).replace(/\\/g, '/').replace(/^\.?\//, ''); }

  /** Whether a file is read at all; decided before reading so big trees stay cheap. */
  function plan(path, size) {
    var p = norm(path);
    var parts = p.split('/');
    for (var i = 0; i < parts.length - 1; i++) if (IGNORE_DIRS.indexOf(parts[i]) !== -1) return false;
    if (LOCKFILE.test(p) || BINARY_EXT.test(p)) return false;
    return !(size > LIMITS.maxFileBytes);
  }

  function lineOf(text, index) {
    var n = 1;
    for (var i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
    return n;
  }

  function mask(v) { return v.length <= 12 ? v.slice(0, 2) + '…' : v.slice(0, 6) + '…' + v.slice(-2); }

  function jwtRole(token) {
    try {
      var part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
      var json = typeof atob === 'function' ? atob(part) : Buffer.from(part, 'base64').toString('binary');
      return JSON.parse(json).role;
    } catch (e) { return undefined; }
  }

  /** Supabase migrations: tables without RLS, policies open to everyone. */
  function sqlFindings(path, text, out) {
    var lower = text.toLowerCase();
    var re = /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?/gi;
    var m;
    while ((m = re.exec(text))) {
      var t = m[1].toLowerCase();
      var rls = new RegExp('alter\\s+table\\s+(?:only\\s+)?(?:"?public"?\\.)?"?' + t + '"?\\s+enable\\s+row\\s+level\\s+security');
      if (!rls.test(lower)) out.push({ id: 'repo.sql-no-rls', severity: 'high', file: path, line: lineOf(text, m.index), vars: { table: t } });
    }
    var pol = /create\s+policy[\s\S]{0,300}?using\s*\(\s*true\s*\)/gi;
    while ((m = pol.exec(text))) out.push({ id: 'repo.sql-open-policy', severity: 'medium', file: path, line: lineOf(text, m.index), vars: {} });
  }

  function scanFile(path, text, out, seen) {
    var p = norm(path);
    if (ENV_FILE.test(p)) out.push({ id: 'repo.env-file', severity: 'high', file: p, line: 1, vars: {} });
    var test = TEST_PATH.test(p);
    for (var i = 0; i < SECRETS.length; i++) {
      var s = SECRETS[i];
      s[2].lastIndex = 0;
      var m;
      while ((m = s[2].exec(text))) {
        var key = s[0] + ':' + m[0];
        if (seen[key]) continue;
        seen[key] = true;
        out.push({ id: 'repo.secret', severity: test && s[3] === 'critical' ? 'high' : s[3], file: p, line: lineOf(text, m.index), vars: { provider: s[1], value: mask(m[0]) } });
      }
    }
    JWT.lastIndex = 0;
    var j;
    while ((j = JWT.exec(text))) {
      if (jwtRole(j[0]) === 'service_role' && !seen['jwt:' + j[0]]) {
        seen['jwt:' + j[0]] = true;
        out.push({ id: 'repo.secret', severity: 'critical', file: p, line: lineOf(text, j.index), vars: { provider: 'Supabase service_role', value: mask(j[0]) } });
      }
    }
    PUBLIC_SECRET_VAR.lastIndex = 0;
    var v;
    while ((v = PUBLIC_SECRET_VAR.exec(text))) {
      if (seen['var:' + v[0]]) continue;
      seen['var:' + v[0]] = true;
      out.push({ id: 'repo.public-secret-var', severity: 'high', file: p, line: lineOf(text, v.index), vars: { name: v[0] } });
    }
    if (/\.sql$/i.test(p)) sqlFindings(p, text, out);
    if (/(^|\/)(firestore|storage|database)\.rules$|\.rules$/i.test(p) && /allow\s+(read|write|read\s*,\s*write)\s*:\s*if\s+true/i.test(text)) {
      out.push({ id: 'repo.firebase-open-rules', severity: 'critical', file: p, line: lineOf(text, text.search(/allow\s+(read|write)/i)), vars: {} });
    }
    if (CODE_EXT.test(p) && !test) {
      var flag = text.search(/dangerouslyAllowBrowser\s*:\s*(?:!0|true)/);
      if (flag >= 0) out.push({ id: 'repo.llm-browser-flag', severity: 'high', file: p, line: lineOf(text, flag), vars: {} });
      HTML_SINK.lastIndex = 0;
      var h;
      while ((h = HTML_SINK.exec(text))) {
        var around = text.slice(Math.max(0, h.index - 400), h.index + 400);
        if (AI_OUTPUT.test(around) && !SANITIZER.test(around)) {
          out.push({ id: 'repo.llm-html-sink', severity: 'medium', file: p, line: lineOf(text, h.index), vars: {} });
          break;
        }
      }
    }
  }

  var RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

  function scan(files) {
    var out = [];
    var seen = {};
    var read = 0;
    var total = 0;
    for (var i = 0; i < files.length && read < LIMITS.maxFiles; i++) {
      var f = files[i];
      var text = f.text || '';
      if (!plan(f.path, text.length) || total + text.length > LIMITS.maxTotalBytes) continue;
      read++;
      total += text.length;
      scanFile(f.path, text, out, seen);
    }
    out.sort(function (a, b) { return RANK[b.severity] - RANK[a.severity] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line); });
    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    out.forEach(function (x) { counts[x.severity]++; });
    var light = counts.critical || counts.high ? 'red' : counts.medium ? 'yellow' : 'green';
    return { findings: out, counts: counts, light: light, files: read };
  }

  // ---------- ZIP (stored and deflate) via DecompressionStream ----------

  function u16(d, o) { return d[o] | (d[o + 1] << 8); }
  function u32(d, o) { return (d[o] | (d[o + 1] << 8) | (d[o + 2] << 16)) + d[o + 3] * 16777216; }

  async function inflate(bytes) {
    var ds = new DecompressionStream('deflate-raw');
    var stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  /** Reads the text files of a ZIP archive: [{ path, text }]. Encrypted or unsupported entries are skipped. */
  async function readZip(buffer) {
    var d = new Uint8Array(buffer);
    var eocd = -1;
    for (var i = d.length - 22; i >= Math.max(0, d.length - 65557); i--) if (u32(d, i) === 0x06054b50) { eocd = i; break; }
    if (eocd < 0) throw new Error('not a zip file');
    var count = u16(d, eocd + 10);
    var off = u32(d, eocd + 16);
    var dec = new TextDecoder('utf-8', { fatal: false });
    var files = [];
    var total = 0;
    for (var n = 0; n < count && off + 46 <= d.length; n++) {
      if (u32(d, off) !== 0x02014b50) break;
      var flags = u16(d, off + 8), method = u16(d, off + 10);
      var csize = u32(d, off + 20), usize = u32(d, off + 24);
      var nlen = u16(d, off + 28), elen = u16(d, off + 30), clen = u16(d, off + 32);
      var local = u32(d, off + 42);
      var name = dec.decode(d.subarray(off + 46, off + 46 + nlen));
      off += 46 + nlen + elen + clen;
      if (name.endsWith('/') || flags & 1 || !plan(name, usize) || total + usize > LIMITS.maxTotalBytes) continue;
      if (u32(d, local) !== 0x04034b50) continue;
      var start = local + 30 + u16(d, local + 26) + u16(d, local + 28);
      var raw = d.subarray(start, start + csize);
      var data = method === 0 ? raw : method === 8 ? await inflate(raw) : null;
      if (!data) continue;
      total += data.length;
      files.push({ path: norm(name), text: dec.decode(data) });
    }
    return files;
  }

  return { scan: scan, plan: plan, readZip: readZip, SECRETS: SECRETS, LIMITS: LIMITS };
});
