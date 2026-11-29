// Conversion events to Umami (self-hosted, stats.m-ko.de), sent by the server: no script in the
// browser, nothing about the visitor (no IP, no email, no scanned address), only the event name
// and a few fixed fields. Off without UMAMI_URL and UMAMI_WEBSITE_ID. Never throws, never waits.

export type TrackData = Record<string, string | number | boolean>;
export type Track = (name: string, data?: TrackData) => void;

export interface TrackerOptions {
  url: string;
  websiteId: string;
  hostname?: string;
  fetch?: typeof fetch;
  onError?: (e: unknown) => void;
}

export function umamiTracker(o: TrackerOptions): Track {
  const f = o.fetch ?? fetch;
  const endpoint = `${o.url.replace(/\/$/, '')}/api/send`;
  const hostname = o.hostname ?? 'scan.m-ko.de';
  return (name, data) => {
    const payload = { website: o.websiteId, hostname, url: '/', name, ...(data ? { data } : {}) };
    // Umami answers {"beep":"boop"} and drops the event for anything isbot() flags, so a plain browser string.
    f(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0' },
      body: JSON.stringify({ type: 'event', payload }),
      signal: AbortSignal.timeout(3000),
    }).then(
      (res) => void (res.ok || o.onError?.(new Error(`umami ${res.status}`))),
      (e) => o.onError?.(e),
    );
  };
}

export function trackerFromEnv(env: NodeJS.ProcessEnv): Track | undefined {
  if (!env.UMAMI_URL || !env.UMAMI_WEBSITE_ID) return undefined;
  let warned = false;
  return umamiTracker({
    url: env.UMAMI_URL,
    websiteId: env.UMAMI_WEBSITE_ID,
    onError: (e) => {
      if (!warned) console.warn(`umami tracking failed: ${e instanceof Error ? e.message : e}`);
      warned = true;
    },
  });
}
