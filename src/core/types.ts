// Shared types for EDEL.TRAUD.AI. See docs/spec/architektur.md.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export type Confidence = 'confirmed' | 'likely' | 'possible';
export type Category = 'security' | 'privacy' | 'accessibility' | 'operations' | 'ai' | 'quality' | 'agent';
export type ModuleKind = 'collector' | 'analyzer' | 'probe';
export type ModuleMode = 'passive' | 'active';
export type Lang = 'de' | 'en' | 'pt' | 'pt-BR';

/** Minimal parameter schema: enough to validate plans without a JSON-Schema library. */
export type ParamSpec =
  | { type: 'number'; default: number; min?: number; max?: number }
  | { type: 'boolean'; default: boolean }
  | { type: 'string'; default: string; enum?: readonly string[] };
export type ParamSchema = Record<string, ParamSpec>;
export type Params = Record<string, number | boolean | string>;

export interface Budget {
  /** HTTP requests this module may make. */
  requests?: number;
  /** Wall time this module may take. */
  ms?: number;
  /** Needs a headless browser. */
  browser?: boolean;
}

export interface ModuleManifest {
  /** Stable id, never renamed, e.g. 'secrets.frontend'. */
  id: string;
  version: string;
  kind: ModuleKind;
  mode: ModuleMode;
  category: Category;
  /** Keys of facts or artifact types this module needs, e.g. 'artifact:js-bundle'. */
  requires: readonly string[];
  /** Optional inputs: ordered after their providers, but not required to run. */
  uses?: readonly string[];
  /** Keys this module may produce. Used to build the dependency graph. */
  provides: readonly string[];
  /** Run only if all these facts are truthy once known, e.g. 'fact:stack.supabase'. */
  when?: readonly string[];
  params: ParamSchema;
  budget: Budget;
}

export interface Location {
  url?: string;
  file?: string;
  line?: number;
  selector?: string;
}

export interface Finding {
  /** '<module>/<kind>', e.g. 'secrets.frontend/openai-key'. */
  id: string;
  module: string;
  moduleVersion: string;
  severity: Severity;
  confidence: Confidence;
  category: Category;
  location: Location;
  /** Always masked. Never the raw secret or record. */
  evidence?: string;
  /** Key into the i18n catalogs: '<key>.title', '<key>.explain', '<key>.fix', '<key>.prompt'. */
  messageKey: string;
  vars?: Record<string, string>;
  /** Stable across runs: used by watch (new findings) and re-checks (fixed findings). */
  fingerprint: string;
}

export type NotCheckedReason = 'ownership' | 'budget' | 'condition' | 'error' | 'unsupported' | 'dependency';

export interface NotChecked {
  module: string;
  reason: NotCheckedReason;
  detail?: string;
}

export interface Artifact {
  /** Artifact type, e.g. 'page', 'js-bundle', 'tls', 'sourcemap-head'. */
  type: string;
  /** Unique within the type, usually the URL. */
  key: string;
  data: unknown;
}

export interface ModuleResult {
  findings?: Finding[];
  facts?: Record<string, unknown>;
  artifacts?: Artifact[];
  notChecked?: NotChecked[];
}

export interface Target {
  /** Normalised origin + path, e.g. 'https://app.example.com/'. */
  url: string;
  host: string;
  /** Ownership verified (DNS TXT or .well-known file). Required for active modules. */
  ownershipVerified: boolean;
}

export interface Logger {
  debug(msg: string, extra?: unknown): void;
  warn(msg: string, extra?: unknown): void;
}

export interface HttpRequest {
  url: string;
  /** POST only for ai.edge-function-open (one invalid-JSON body) and the failed fake logins of
   *  ratelimit.auth / auth.enumeration (documented exceptions). */
  method?: 'GET' | 'HEAD' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  /** Max bytes of body to read. */
  maxBytes?: number;
  /** Follow redirects (default true, max 5). */
  followRedirects?: boolean;
}

/** What one live exchange showed about the connection. Absent in replays. */
export interface NetInfo {
  /** Address the socket was connected to, and its port. */
  ip: string | null;
  port: number | null;
  /** HTTP version the server answered with, e.g. '1.1'. */
  httpVersion: string;
  /** The connection was reused: DNS, connect and TLS times are then null. */
  reused: boolean;
  dnsMs: number | null;
  connectMs: number | null;
  tlsMs: number | null;
  /** Request sent until first response byte (headers). */
  ttfbMs: number;
  totalMs: number;
  /** Bytes on the wire (body, after compression) and after decompression. */
  wireBytes: number;
  bodyBytes: number;
  /** content-encoding of the answer. */
  encoding: string | null;
}

export interface HttpResponse {
  url: string;
  /** Final URL after redirects. */
  finalUrl: string;
  status: number;
  headers: Record<string, string>;
  /** Raw 'set-cookie' header lines. */
  setCookies: string[];
  body: string;
  truncated: boolean;
  redirects: string[];
  /** Connection facts of the last hop (live runs only). */
  net?: NetInfo;
}

export interface Http {
  fetch(req: HttpRequest): Promise<HttpResponse>;
}

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'CAA' | 'NS' | 'SOA' | 'PTR';

/**
 * DNS lookups for collectors. Answers are normalised strings:
 * MX 'priority host', TXT chunks joined, CAA 'flags tag "value"', SOA 'mname rname serial refresh retry expire minimum'.
 * PTR takes an IP address as name (reverse lookup).
 * No data / no such name gives []; other failures (timeout, SERVFAIL) throw.
 */
export interface Dns {
  resolve(name: string, type: DnsRecordType): Promise<string[]>;
}

export interface TlsInfo {
  host: string;
  port: number;
  /** ISO time of the handshake; analyzers compute remaining validity from it (deterministic). */
  checkedAt: string;
  /** Negotiated protocol, e.g. 'TLSv1.3'. */
  protocol: string | null;
  /** Certificate chain accepted by Node's trust store for this host name. */
  authorized: boolean;
  authorizationError: string | null;
  validFrom: string | null;
  validTo: string | null;
  issuer: string | null;
  subject: string | null;
  altNames: string[];
  /** Legacy protocols accepted by the server: true/false, null = not tested or inconclusive. */
  legacy: { 'TLSv1': boolean | null; 'TLSv1.1': boolean | null };
  /** Application protocol the server picked via ALPN ('h2', 'http/1.1'); null if none. */
  alpn?: string | null;
  cipher?: string | null;
  /** TCP connect and handshake time in ms (live runs only). */
  connectMs?: number | null;
  handshakeMs?: number | null;
}

export interface TlsInspector {
  inspect(host: string, opts?: { port?: number; legacyProtocols?: boolean }): Promise<TlsInfo>;
}

export interface RenderRequest {
  url: string;
  method: string;
  /** Playwright resource type: document, script, stylesheet, image, font, xhr, fetch, ping, other … */
  resourceType: string;
  /** null if the request failed or was blocked. */
  status: number | null;
  failure: string | null;
}

export interface RenderCookie {
  name: string;
  domain: string;
  path: string;
  /** Unix seconds, -1 for session cookies. */
  expires: number;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string;
}

/**
 * What a headless browser saw while loading the page once, without any interaction.
 * Everything here happened before a visitor could click a consent banner.
 */
export interface RenderData {
  url: string;
  finalUrl: string;
  status: number | null;
  /** DOM after scripts ran. */
  html: string;
  title: string;
  requests: RenderRequest[];
  cookies: RenderCookie[];
  /** Keys only, never values. */
  storage: { local: string[]; session: string[] };
  console: { type: string; text: string; url: string | null }[];
  pageErrors: string[];
  links: { href: string; text: string }[];
  /** Requests the scanner refused because they pointed to internal addresses. */
  blocked: string[];
  /** The request limit cut the page load short. */
  limitReached: boolean;
  /** Only with render option audit: axe-core and lab performance of this one load. */
  audit?: RenderAudit;
}

/** One axe-core rule that failed. Targets are CSS selectors only, never element contents. */
export interface AxeViolation {
  id: string;
  impact: 'minor' | 'moderate' | 'serious' | 'critical' | null;
  nodes: number;
  targets: string[];
}

export interface RenderAudit {
  axe?: { version: string; violations: AxeViolation[] } | { error: string };
  /** Lab values of one desktop load; null where the browser gave no value. */
  perf?: {
    lcpMs: number | null;
    cls: number | null;
    tbtMs: number | null;
    /** Transferred bytes by resource type (document, script, stylesheet, image, font, other). */
    bytes: Record<string, number>;
    /** Largest images by transferred bytes, URL without query. */
    largestImages: { url: string; bytes: number }[];
  };
}

export interface Browser {
  render(url: string, opts: { waitMs: number; maxRequests: number; timeoutMs: number; audit?: boolean }): Promise<RenderData>;
}

export interface ArtifactReader {
  get(type: string, key: string): Artifact | undefined;
  list(type: string): Artifact[];
}

export interface FactReader {
  get<T = unknown>(key: string): T | undefined;
  has(key: string): boolean;
}

/** Extra input of the order, e.g. the customer's public repository. Only set for paid deep checks. */
export interface RunInputs {
  repo?: import('./repo.ts').RepoRef;
  /** Ownership token of the order; the repository must carry it in `edeltraud-verify.txt`. */
  ownershipToken?: string;
}

export interface ModuleContext {
  target: Target;
  inputs?: RunInputs;
  artifacts: ArtifactReader;
  facts: FactReader;
  /** Only for collectors and probes. */
  http?: Http;
  /** Only for collectors and probes. Absent in replay runs without DNS fixtures. */
  dns?: Dns;
  /** Only for collectors and probes. Absent in replay runs without TLS fixtures. */
  tls?: TlsInspector;
  /** Only for modules with budget.browser in plans that allow a browser. */
  browser?: Browser;
  log: Logger;
  signal: AbortSignal;
}

export interface CheckModule<P extends Params = Params> {
  manifest: ModuleManifest;
  run(ctx: ModuleContext, params: P): Promise<ModuleResult> | ModuleResult;
}

export interface PlanStep {
  module: string;
  params: Params;
}

export interface Plan {
  plan: string;
  version: number;
  limits: { totalMs: number; requests: number; browser: boolean };
  modules: PlanStep[];
  presentation: { showFindings: number | 'all'; fixPrompts: boolean };
}

/** 'unknown': the scan was incomplete and found nothing. Never shown as green. */
export type Light = 'red' | 'yellow' | 'green' | 'unknown';

export interface Verdict {
  light: Light;
  rule: string;
  counts: Record<Severity, number>;
}

export interface ScanResult {
  tool: { name: 'edeltraud'; version: string };
  plan: { name: string; version: number };
  target: Target;
  startedAt: string;
  durationMs: number;
  /** False if a module failed or was skipped for a missing input or budget. */
  complete: boolean;
  verdict: Verdict;
  findings: Finding[];
  notChecked: NotChecked[];
  facts: Record<string, unknown>;
  modules: { id: string; version: string; status: 'ok' | 'skipped' | 'error'; ms: number }[];
  requests: number;
}
