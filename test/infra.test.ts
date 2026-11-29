import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runOn } from './helpers.ts';
import { cleanSite } from './fixtures/sites.ts';
import { parsePlan } from '../src/core/plan.ts';
import { MODULES } from '../src/modules/index.ts';
import { asnOriginName, detectProvider, type Infra } from '../src/modules/collect/infra.ts';
import { present } from '../src/report/present.ts';
import { LiveHttp } from '../src/fetch/http.ts';
import { LiveTls } from '../src/fetch/tls.ts';
import type { NetInfo } from '../src/core/types.ts';

const plan = parsePlan({
  plan: 't',
  limits: { totalMs: 10000, requests: 50, browser: false },
  modules: ['collect.page', 'collect.tls', 'collect.infra'],
  presentation: { showFindings: 'all', fixPrompts: true },
});

const NET: NetInfo = { ip: '203.0.113.7', port: 443, httpVersion: '1.1', reused: false, dnsMs: 12, connectMs: 20, tlsMs: 31, ttfbMs: 90, totalMs: 180, wireBytes: 2000, bodyBytes: 8000, encoding: 'gzip' };
const DNS = {
  'clean.example.com A': ['203.0.113.7'],
  'clean.example.com AAAA': ['2001:db8::7'],
  'example.com NS': ['ns1.example.net.', 'ns2.example.net.'],
  'example.com SOA': ['ns1.example.net. hostmaster.example.net 2026112801 7200 3600 1209600 300'],
  '203.0.113.7 PTR': ['web7.hosting.example.net.'],
  '7.113.0.203.origin.asn.cymru.com TXT': ['64500 | 203.0.113.0/24 | DE | ripencc | 2010-01-01'],
  'as64500.asn.cymru.com TXT': ['64500 | DE | ripencc | 2010-01-01 | HETZNER-AS, DE'],
};

function site() {
  const s = cleanSite();
  s['https://clean.example.com/'] = {
    ...s['https://clean.example.com/']!,
    headers: { ...s['https://clean.example.com/']!.headers, server: 'nginx/1.27.2', 'x-powered-by': 'Express', 'alt-svc': 'h3=":443"; ma=86400', 'cache-control': 'max-age=60', etag: '"abc"' },
    encodings: ['gzip', 'br'],
    net: NET,
  };
  return s;
}

async function infra(extra: Record<string, unknown> = {}): Promise<Infra> {
  const { result } = await runOn(site(), 'https://clean.example.com/', plan, {
    modules: [...MODULES],
    dns: DNS,
    tls: { 'clean.example.com': { alpn: 'h2', cipher: 'TLS_AES_256_GCM_SHA384', validTo: '2026-12-20T12:00:00.000Z', issuer: "Let's Encrypt", ...extra } },
  });
  return result.facts['infra'] as Infra;
}

test('infra: address, network owner, DNS and server from one scan', async () => {
  const i = await infra();
  assert.equal(i.ip, '203.0.113.7');
  assert.equal(i.port, 443);
  assert.deepEqual(i.ips, ['203.0.113.7', '2001:db8::7']);
  assert.equal(i.ptr, 'web7.hosting.example.net');
  assert.deepEqual(i.asn, { asn: 'AS64500', org: 'HETZNER-AS, DE', country: 'DE', prefix: '203.0.113.0/24' });
  assert.equal(i.provider, 'Hetzner');
  assert.deepEqual(i.dns.ns, ['ns1.example.net', 'ns2.example.net']);
  assert.match(i.dns.soa ?? '', /^ns1\.example\.net\. hostmaster/);
  assert.equal(i.dns.ipv4 && i.dns.ipv6, true);
  assert.equal(i.server.software, 'nginx/1.27.2');
  assert.equal(i.server.poweredBy, 'Express');
});

test('infra: protocols, compression probes, timings, certificate', async () => {
  const i = await infra();
  assert.deepEqual(i.http.versions, ['HTTP/2', 'HTTP/3']);
  assert.equal(i.http.httpsRedirect, true);
  assert.match(i.http.hsts ?? '', /max-age=63072000/);
  assert.deepEqual(i.compression, { gzip: true, br: true, zstd: false, used: 'gzip' });
  assert.deepEqual(i.transfer, { wireBytes: 2000, bodyBytes: 8000 });
  assert.equal(i.timings.dnsMs, 12);
  assert.equal(i.timings.ttfbMs, 90);
  assert.equal(i.timings.samples, 4);
  assert.equal(i.tls?.cipher, 'TLS_AES_256_GCM_SHA384');
  assert.equal(i.tls?.daysLeft, 30);
  assert.equal(i.cache.cacheControl, 'max-age=60');
  assert.equal(i.cache.etag, true);
});

test('infra: without DNS, TLS and live timings it still reports what the page showed', async () => {
  const s = cleanSite();
  const { result } = await runOn(s, 'https://clean.example.com/', parsePlan({ plan: 'p', limits: { totalMs: 5000, requests: 10, browser: false }, modules: ['collect.page', 'collect.infra'], presentation: { showFindings: 'all', fixPrompts: false } }), { modules: [...MODULES] });
  const i = result.facts['infra'] as Infra;
  assert.equal(i.ip, null);
  assert.equal(i.asn, null);
  assert.equal(i.tls, null);
  assert.equal(i.timings.ttfbMs, null);
  assert.equal(i.http.status, 200);
  assert.match(i.http.hsts ?? '', /max-age/);
});

test('infra: presented result carries it, and every string is clipped and free of control characters', async () => {
  const s = site();
  s['https://clean.example.com/']!.headers!['server'] = 'x'.repeat(500) + '\r\nSet-Cookie: a=b';
  const { result, plan: p } = await runOn(s, 'https://clean.example.com/', plan, { modules: [...MODULES], dns: DNS });
  const shown = present(result, p, 'de');
  assert.ok(shown.infra);
  const sw = shown.infra!.server.software ?? '';
  assert.ok(sw.length <= 120);
  assert.doesNotMatch(sw, /[\r\n]/);
});

test('asnOriginName: reversed octets for IPv4, nibbles for IPv6', () => {
  assert.equal(asnOriginName('203.0.113.7'), '7.113.0.203.origin.asn.cymru.com');
  assert.equal(asnOriginName('2001:db8::7'), '7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com');
  assert.equal(asnOriginName('nonsense'), null);
});

test('detectProvider: headers beat the network owner', () => {
  assert.equal(detectProvider({ 'cf-ray': 'x' }, 'HETZNER-AS'), 'Cloudflare');
  assert.equal(detectProvider({ 'x-vercel-id': 'fra1::x' }, null), 'Vercel');
  assert.equal(detectProvider({}, 'AMAZON-02, US'), 'Amazon AWS');
  assert.equal(detectProvider({}, null), null);
});

test('LiveHttp reports address, port, timings and byte counts', async () => {
  const server = http.createServer((_q, res) => { res.setHeader('content-type', 'text/plain'); res.end('hello world'); });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  try {
    const res = await (new LiveHttp() as any).once(new URL(`http://127.0.0.1:${port}/`), {}, null);
    const n = res.net as NetInfo;
    assert.equal(n.ip, '127.0.0.1');
    assert.equal(n.port, port);
    assert.equal(n.httpVersion, '1.1');
    assert.equal(n.dnsMs, null);
    assert.ok(n.connectMs !== null && n.connectMs >= 0);
    assert.equal(n.tlsMs, null);
    assert.ok(n.ttfbMs >= 0 && n.totalMs >= n.ttfbMs);
    assert.equal(n.bodyBytes, 11);
    assert.equal(n.wireBytes, 11);
  } finally {
    server.close();
  }
});

test('LiveTls reports ALPN, cipher and handshake times', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'infra-tls-'));
  let key: string, cert: string;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-days', '7', '-subj', '/CN=localhost'], { stdio: 'ignore' });
    key = readFileSync(join(dir, 'k.pem'), 'utf8');
    cert = readFileSync(join(dir, 'c.pem'), 'utf8');
  } catch {
    rmSync(dir, { recursive: true, force: true });
    return t.skip('openssl unavailable');
  }
  const server = tls.createServer({ key, cert, ALPNProtocols: ['h2', 'http/1.1'] }, (s) => s.end());
  server.on('tlsClientError', () => {});
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', res));
  const port = (server.address() as { port: number }).port;
  try {
    const live = new LiveTls({ lookup: (_h, o, cb) => ((o as any).all ? (cb as any)(null, [{ address: '127.0.0.1', family: 4 }]) : (cb as any)(null, '127.0.0.1', 4)) });
    const info = await live.inspect('localhost', { port, legacyProtocols: false });
    assert.equal(info.alpn, 'h2');
    assert.match(info.cipher ?? '', /^(?:TLS_.*|.*(?:AES|CHACHA).*)$/);
    assert.ok((info.connectMs ?? -1) >= 0 && (info.handshakeMs ?? -1) >= 0);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
