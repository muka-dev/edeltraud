import type { Http, HttpRequest, HttpResponse, NetInfo } from '../core/types.ts';

export interface FixtureResponse {
  status?: number;
  headers?: Record<string, string>;
  setCookies?: string[];
  body?: string;
  /** Redirect target; status defaults to 301. */
  redirect?: string;
  /** Answers per call to this URL, in order; the last one repeats (for rate-limit tests). */
  /** Encodings the server answers with when a request asks for exactly one of them (accept-encoding). */
  encodings?: string[];
  /** Connection facts to report, as a live run would. */
  net?: NetInfo;
  sequence?: Omit<FixtureResponse, 'sequence'>[];
}

/**
 * Serves requests from a map of URL → response. Unknown URLs get a 404.
 * Used by tests and to replay recorded scans deterministically.
 */
export class ReplayHttp implements Http {
  readonly log: string[] = [];
  /** Every request as the module sent it (method, headers, body). */
  readonly requests: HttpRequest[] = [];
  private site: Record<string, FixtureResponse>;
  private calls = new Map<string, number>();
  constructor(site: Record<string, FixtureResponse>) {
    this.site = site;
  }

  async fetch(req: HttpRequest): Promise<HttpResponse> {
    this.requests.push(req);
    const redirects: string[] = [];
    let url = req.url;
    for (let hop = 0; hop <= 5; hop++) {
      this.log.push(`${req.method ?? 'GET'} ${url}`);
      let f = this.site[url];
      if (f?.sequence?.length) {
        const n = this.calls.get(url) ?? 0;
        this.calls.set(url, n + 1);
        f = f.sequence[Math.min(n, f.sequence.length - 1)];
      }
      if (f?.redirect && req.followRedirects !== false) {
        redirects.push(url);
        url = new URL(f.redirect, url).toString();
        continue;
      }
      const headers = Object.fromEntries(Object.entries(f?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
      if (f?.redirect) headers['location'] = f.redirect;
      const asked = req.headers?.['accept-encoding'];
      if (asked && f?.encodings?.includes(asked)) headers['content-encoding'] = asked;
      const body = req.method === 'HEAD' ? '' : (f?.body ?? (f ? '' : 'Not found'));
      const max = req.maxBytes ?? Infinity;
      return {
        url: req.url,
        finalUrl: url,
        status: f ? (f.status ?? (f.redirect ? 301 : 200)) : 404,
        headers,
        setCookies: f?.setCookies ?? [],
        body: body.length > max ? body.slice(0, max) : body,
        truncated: body.length > max,
        redirects,
        ...(f?.net ? { net: f.net } : {}),
      };
    }
    throw new Error('too many redirects');
  }
}
