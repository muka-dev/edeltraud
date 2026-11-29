import net from 'node:net';
import type { Artifact, CheckModule, DnsRecordType, TlsInfo } from '../../core/types.ts';
import type { PageData } from '../util.ts';
import { platformOf, registrableDomain, type DnsData } from './dns.ts';

/** Public, passively observable facts about where and how an app is served. Shown as the "engine room" of a result. */
export interface Infra {
  host: string;
  /** Address the page request connected to, and the port. */
  ip: string | null;
  port: number | null;
  /** All A / AAAA answers (max 6). */
  ips: string[];
  ptr: string | null;
  asn: { asn: string; org: string | null; country: string | null; prefix: string | null } | null;
  /** CDN or hosting provider, recognised from headers and the network owner. */
  provider: string | null;
  dns: { ns: string[]; soa: string | null; cname: string[]; ipv4: boolean; ipv6: boolean };
  timings: {
    dnsMs: number | null;
    connectMs: number | null;
    tlsMs: number | null;
    ttfbMs: number | null;
    totalMs: number | null;
    /** Time to first byte over all samples of this scan. */
    ttfbMinMs: number | null;
    ttfbMedianMs: number | null;
    samples: number;
  };
  http: {
    /** Versions seen: from ALPN, the answer and the Alt-Svc advertisement. */
    versions: string[];
    status: number | null;
    redirects: number;
    /** Plain http answers with a redirect: true / false, null = port 80 not answering or not tested. */
    httpsRedirect: boolean | null;
    hsts: string | null;
  };
  tls: { protocol: string | null; cipher: string | null; issuer: string | null; validTo: string | null; daysLeft: number | null; trusted: boolean } | null;
  server: { software: string | null; poweredBy: string | null; via: string | null };
  /** true = the server answered with this encoding when asked for it, false = it did not, null = not tested. */
  compression: { gzip: boolean | null; br: boolean | null; zstd: boolean | null; used: string | null };
  transfer: { wireBytes: number; bodyBytes: number } | null;
  cache: { cacheControl: string | null; etag: boolean; lastModified: boolean };
  contentType: string | null;
}

const CLIP = 120;
const clip = (s: string | undefined | null): string | null => {
  const t = (s ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return t ? t.slice(0, CLIP) : null;
};

function expandV6(ip: string): string | null {
  if (!net.isIPv6(ip)) return null;
  const [head = '', tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  if (ip.includes('.')) return null;
  const fill = ip.includes('::') ? Array(8 - h.length - t.length).fill('0') : [];
  return [...h, ...fill, ...t].map((x) => x.padStart(4, '0')).join('');
}

/** Name of the Team Cymru origin lookup for an address: a DNS TXT query, nothing is sent to the target. */
export function asnOriginName(ip: string): string | null {
  if (net.isIPv4(ip)) return `${ip.split('.').reverse().join('.')}.origin.asn.cymru.com`;
  const x = expandV6(ip);
  return x ? `${x.split('').reverse().join('.')}.origin6.asn.cymru.com` : null;
}

const PROVIDERS: [RegExp, string][] = [
  [/cloudflare/i, 'Cloudflare'], [/amazon|aws|cloudfront/i, 'Amazon AWS'], [/google|gcp|goog/i, 'Google Cloud'],
  [/microsoft|azure/i, 'Microsoft Azure'], [/fastly/i, 'Fastly'], [/akamai/i, 'Akamai'], [/hetzner/i, 'Hetzner'],
  [/digitalocean/i, 'DigitalOcean'], [/\bovh/i, 'OVH'], [/vercel/i, 'Vercel'], [/netlify/i, 'Netlify'],
  [/github/i, 'GitHub Pages'], [/fly\.io|flyio/i, 'Fly.io'], [/render/i, 'Render'], [/linode|akamai connected/i, 'Akamai/Linode'],
  [/scaleway/i, 'Scaleway'], [/ionos|1&1/i, 'IONOS'], [/contabo/i, 'Contabo'], [/oracle/i, 'Oracle Cloud'],
];

/** CDN / hosting from response headers first, then from the owner of the network. */
export function detectProvider(h: Record<string, string>, asnOrg: string | null): string | null {
  if (h['cf-ray'] || /cloudflare/i.test(h['server'] ?? '')) return 'Cloudflare';
  if (h['x-vercel-id'] || /vercel/i.test(h['server'] ?? '')) return 'Vercel';
  if (h['x-nf-request-id'] || /netlify/i.test(h['server'] ?? '')) return 'Netlify';
  if (h['x-amz-cf-id'] || /cloudfront/i.test(h['via'] ?? '')) return 'Amazon CloudFront';
  if (h['x-github-request-id']) return 'GitHub Pages';
  if (h['fly-request-id']) return 'Fly.io';
  if (h['x-azure-ref']) return 'Azure Front Door';
  if (h['x-render-origin-server']) return 'Render';
  if (h['x-served-by'] && /cache-/i.test(h['x-served-by'])) return 'Fastly';
  if (/akamai/i.test(`${h['server'] ?? ''} ${h['x-akamai-transformed'] ?? ''}`)) return 'Akamai';
  if (asnOrg) return PROVIDERS.find(([re]) => re.test(asnOrg))?.[1] ?? null;
  return null;
}

function median(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : Math.round((s[m - 1]! + s[m]!) / 2);
}

const ENCODINGS = ['gzip', 'br', 'zstd'] as const;

/**
 * Collects what can be seen from ordinary requests and public name lookups: address and port, DNS,
 * timings, server software, CDN, protocol versions, compression, caching. Sends a couple of normal
 * GET requests that ask for a specific content encoding; nothing is probed or attacked.
 */
export const collectInfra: CheckModule<{ probeEncodings: string }> = {
  manifest: {
    id: 'collect.infra',
    version: '0.1.0',
    kind: 'collector',
    mode: 'passive',
    category: 'operations',
    requires: [],
    uses: ['artifact:page', 'artifact:tls', 'artifact:dns', 'artifact:http-redirect'],
    provides: ['artifact:infra', 'fact:infra'],
    params: { probeEncodings: { type: 'string', default: 'gzip,br,zstd' } },
    budget: { requests: 3, ms: 12_000 },
  },
  async run(ctx, params) {
    const id = collectInfra.manifest.id;
    const host = ctx.target.host.toLowerCase();
    const page = ctx.artifacts.list('page')[0]?.data as PageData | undefined;
    const tls = ctx.artifacts.list('tls')[0]?.data as TlsInfo | undefined;
    const dnsArt = ctx.artifacts.list('dns')[0]?.data as DnsData | undefined;
    const redirect = ctx.artifacts.list('http-redirect')[0]?.data as { status: number; location: string | null; error?: string } | undefined;
    const h = page?.headers ?? {};

    // --- DNS and network owner (names only) ---
    const q = async (name: string, type: DnsRecordType): Promise<string[]> => {
      if (!ctx.dns) return [];
      try {
        return await ctx.dns.resolve(name, type);
      } catch {
        return [];
      }
    };
    const platform = platformOf(host);
    const domain = registrableDomain(host);
    const [a, aaaa, cname, ns, soa] = await Promise.all([
      dnsArt ? dnsArt.a : q(host, 'A'),
      dnsArt ? dnsArt.aaaa : q(host, 'AAAA'),
      dnsArt ? dnsArt.cname : q(host, 'CNAME'),
      platform ? [] : q(domain, 'NS'),
      platform ? [] : q(domain, 'SOA'),
    ]);
    const ip = page?.net?.ip ?? a[0] ?? aaaa[0] ?? null;
    let ptr: string | null = null;
    let asn: Infra['asn'] = null;
    if (ip && ctx.dns) {
      const origin = asnOriginName(ip);
      const [ptrs, org] = await Promise.all([q(ip, 'PTR'), origin ? q(origin, 'TXT') : Promise.resolve([])]);
      ptr = clip(ptrs[0]?.replace(/\.$/, ''));
      const f = (org[0] ?? '').split('|').map((x) => x.trim());
      if (/^\d+$/.test(f[0] ?? '')) {
        const num = f[0]!.split(/\s+/)[0]!;
        const name = (await q(`AS${num}.asn.cymru.com`, 'TXT'))[0]?.split('|').map((x) => x.trim());
        asn = { asn: `AS${num}`, org: clip(name?.[4]), country: clip(f[2]), prefix: clip(f[1]) };
      }
    }

    // --- Compression probes: ordinary GETs that ask for one encoding ---
    const wanted = params.probeEncodings.split(',').map((x) => x.trim()).filter((x): x is (typeof ENCODINGS)[number] => (ENCODINGS as readonly string[]).includes(x));
    const compression: Infra['compression'] = { gzip: null, br: null, zstd: null, used: clip(page?.net?.encoding ?? h['content-encoding']) };
    const ttfb: number[] = page?.net ? [page.net.ttfbMs] : [];
    if (page && ctx.http) {
      for (const enc of wanted) {
        try {
          const res = await ctx.http.fetch({ url: page.finalUrl, headers: { 'accept-encoding': enc }, maxBytes: 2048, followRedirects: false });
          if (res.status < 400) compression[enc] = (res.headers['content-encoding'] ?? '').toLowerCase() === enc;
          if (res.net) ttfb.push(res.net.ttfbMs);
        } catch {
          // out of budget or network error: stays null
        }
      }
    }
    // What the page itself came with proves that encoding.
    for (const enc of ENCODINGS) if (compression.used?.toLowerCase() === enc) compression[enc] = true;

    // --- Protocol versions seen ---
    const versions: string[] = [];
    if (tls?.alpn === 'h2') versions.push('HTTP/2');
    else if (page?.net) versions.push(`HTTP/${page.net.httpVersion}`);
    if (/\bh3(-\d+)?=/.test(h['alt-svc'] ?? '')) versions.push('HTTP/3');

    const n = page?.net;
    const daysLeft = tls?.validTo ? Math.floor((Date.parse(tls.validTo) - Date.parse(tls.checkedAt)) / 86_400_000) : null;
    const infra: Infra = {
      host,
      ip,
      port: n?.port ?? (ctx.target.url.startsWith('https://') ? 443 : 80),
      ips: [...a, ...aaaa].slice(0, 6),
      ptr,
      asn,
      provider: detectProvider(h, asn?.org ?? null),
      dns: { ns: ns.map((x) => x.replace(/\.$/, '')).slice(0, 6), soa: clip(soa[0]), cname: cname.slice(0, 3), ipv4: a.length > 0, ipv6: aaaa.length > 0 },
      timings: {
        dnsMs: n?.dnsMs ?? null,
        connectMs: n?.connectMs ?? tls?.connectMs ?? null,
        tlsMs: n?.tlsMs ?? tls?.handshakeMs ?? null,
        ttfbMs: n?.ttfbMs ?? null,
        totalMs: n?.totalMs ?? null,
        ttfbMinMs: ttfb.length ? Math.min(...ttfb) : null,
        ttfbMedianMs: median(ttfb),
        samples: ttfb.length,
      },
      http: {
        versions,
        status: page?.status ?? null,
        redirects: page?.redirects.length ?? 0,
        httpsRedirect: redirect ? (redirect.status >= 300 && redirect.status < 400 && /^https:/i.test(redirect.location ?? '') ? true : redirect.status === 0 ? null : false) : null,
        hsts: clip(h['strict-transport-security']),
      },
      tls: tls
        ? { protocol: tls.protocol, cipher: tls.cipher ?? null, issuer: clip(tls.issuer), validTo: tls.validTo, daysLeft, trusted: tls.authorized }
        : null,
      server: { software: clip(h['server']), poweredBy: clip(h['x-powered-by']), via: clip(h['via']) },
      compression,
      transfer: n ? { wireBytes: n.wireBytes, bodyBytes: n.bodyBytes } : null,
      cache: { cacheControl: clip(h['cache-control']), etag: Boolean(h['etag']), lastModified: Boolean(h['last-modified']) },
      contentType: clip(h['content-type']?.split(';')[0]),
    };
    const artifacts: Artifact[] = [{ type: 'infra', key: host, data: infra }];
    return { artifacts, facts: { infra } };
  },
};
