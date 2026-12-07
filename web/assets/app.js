// EDEL.TRAUD.AI Ampel. All result data is untrusted: it is only ever written with
// textContent / createElement, never as markup.
import { solve } from './pow.js';

const root = document.documentElement;
const $ = (id) => document.getElementById(id);

const T = {
  de: {
    working: 'Edeltraud schaut nach',
    solving: 'Edeltraud schaut nach: kleine Rechenaufgabe gegen automatische Massenanfragen',
    scanning: 'Edeltraud schaut nach: Die App wird passiv angesehen. Das kann bis zu einer Minute dauern',
    empty: 'Bitte eine Adresse eintragen, zum Beispiel example.com.',
    result: 'Ergebnis',
    cached: 'Ergebnis von vor wenigen Minuten.',
    severityNone: 'Keine Befunde in den sichtbaren Prüfungen.',
    fix: 'Behebung',
    evidence: 'Fundstelle',
    notChecked: 'Nicht geprüft',
    light: { red: 'Rot', yellow: 'Gelb', green: 'Grün', unknown: 'Unklar' },
    ctaReport: 'Vollständiger Bericht mit Schritten zur Behebung und fertigen Prompts',
    ctaAgent: 'Die Tiefenprüfung prüft nach Inhaberschaftsnachweis auch die Agent-Konfig (z. B. .claude/, .mcp.json).',
    ctaReportBtn: 'Bericht kaufen · 49 €',
    ctaWatchBtn: 'WatchDog · 19 €/Monat',
    ctaDeepBtn: 'Tiefenprüfung kaufen · 149 €',
    ctaRepo: "GitHub-Repo für die Agent-Konfig-Prüfung (optional, öffentlich)",
    ctaRepoHint: "Nach dem Kauf kommt eine Datei edeltraud-verify.txt als Nachweis ins Repo. Gelesen werden nur Agent-Konfig-Dateien, kein Quellcode.",
    ctaAiCost: "KI-Kostencheck dazubuchen (+49 €): Es werden bis zu 5 echte Anfragen je KI-Funktion gesendet, die beim Betreiber geringe Kosten verursachen.",
    ctaWatchYBtn: 'WatchDog · 190 €/Jahr',
    ctaAgencyBtn: 'Agentur · 99 €/Monat',
    orderChosen: 'Gewählt',
    orderHint: 'Zuerst die Adresse der App prüfen. Danach geht es direkt zur Bestellung.',
    ctaFallbackBtn: 'Bericht anfragen',
    buying: 'Bezahlseite wird vorbereitet …',
    buyError: 'Die Bezahlseite ließ sich gerade nicht öffnen. Bitte später erneut versuchen.',
    ctaHuman: 'Für alles hinter der Anmeldung braucht es einen Menschen.',
    ctaHumanBtn: 'Produktionscheck ansehen',
    target: 'Adresse',
    sev: { critical: 'Kritisch', high: 'Hoch', medium: 'Mittel', low: 'Niedrig' },
    stackLabel: 'Erkannt',
    durationLabel: 'Dauer',
    coverageLabel: 'Abdeckung',
    coverage: (n) => n ? `${n} Prüfung(en) ausgelassen` : 'vollständig',
    findingsLabel: 'Wichtigste Befunde',
    infra: {
      title: 'Maschinenraum',
      sub: 'Öffentlich sichtbare Daten, ermittelt aus normalen Anfragen und Namensauskünften.',
      gauge: 'Antwortzeit',
      gaugeUnit: 'ms bis zum ersten Byte',
      samples: (n, min, med) => `${n} Messung(en), schnellste ${min} ms, Median ${med} ms`,
      pipe: 'Weg der Anfrage',
      steps: { dns: 'Namenssuche', connect: 'Verbindung', tls: 'Verschlüsselung', wait: 'Wartezeit', load: 'Übertragung' },
      address: 'Adresse', ip: 'IP-Adresse', port: 'Port', ptr: 'Rückwärtsname', network: 'Netz', provider: 'Anbieter / CDN', country: 'Land',
      dns: 'Namensdienst', ns: 'Nameserver', soa: 'Zonenkopf (SOA)', cname: 'Weiterleitung (CNAME)', v4: 'IPv4', v6: 'IPv6', yes: 'ja', no: 'nein', unknown: 'unbekannt',
      server: 'Webserver', software: 'Software', poweredBy: 'Angetrieben von', via: 'Zwischenstation', none: 'nicht angegeben',
      proto: 'Protokolle', http: 'HTTP', tlsVersion: 'TLS', cipher: 'Chiffre', hsts: 'HSTS', httpsRedirect: 'http leitet auf https', status: 'Antwortcode', redirects: 'Weiterleitungen',
      cert: 'Zertifikat', issuer: 'Aussteller', validTo: 'gültig bis', remaining: 'Restlaufzeit', daysLeft: (n) => `${n} Tage`, trusted: 'vertrauenswürdig',
      compress: 'Kompression', used: 'Genutzt',
      transfer: 'Übertragung', wire: 'auf der Leitung', body: 'ausgepackt', saved: 'Ersparnis',
      cache: 'Zwischenspeicher', cacheControl: 'Cache-Control', etag: 'ETag', lastMod: 'Last-Modified', type: 'Inhaltstyp',
      ms: (n) => `${n} ms`,
    },
    err: {
      invalid_repo: 'Das Repo muss ein öffentliches GitHub-Repo sein, z. B. https://github.com/name/repo.',
      invalid_url: 'Diese Adresse lässt sich nicht prüfen (intern oder ungültig).',
      blocked_target: 'Diese Adresse lässt sich nicht prüfen (intern oder ungültig).',
      pow: 'Die Rechenaufgabe war ungültig oder abgelaufen. Bitte noch einmal auf Prüfen drücken.',
      generic: 'Die Anfrage konnte nicht verarbeitet werden. Bitte noch einmal versuchen.',
      network: 'Keine Verbindung zum Prüfdienst. Bitte die Verbindung kontrollieren und später noch einmal versuchen.',
      server: 'Der Prüfdienst meldet gerade einen Fehler. Bitte später noch einmal versuchen.',
      busy: (w) => `Gerade laufen zu viele Prüfungen. Nächster Versuch in etwa ${w} möglich.`,
      ip: (w) => `Von dieser Verbindung wurden zu viele Prüfungen gestartet. Nächster Versuch in etwa ${w} möglich.`,
      target: (w) => `Diese Adresse wurde gerade erst geprüft. Nächster Versuch in etwa ${w} möglich.`,
      global: (w) => `Gerade sind sehr viele Prüfungen unterwegs. Nächster Versuch in etwa ${w} möglich.`,
    },
    min: (n) => (n === 1 ? '1 Minute' : `${n} Minuten`),
    sec: (n) => (n === 1 ? '1 Sekunde' : `${n} Sekunden`),
  },
  en: {
    working: 'Edeltraud is looking',
    solving: 'Edeltraud is looking: solving a small puzzle against automated mass requests',
    scanning: 'Edeltraud is looking: the app is being viewed passively. This can take up to a minute',
    empty: 'Please enter an address, for example example.com.',
    result: 'Result',
    cached: 'Result from a few minutes ago.',
    severityNone: 'No findings in the visible checks.',
    fix: 'Fix',
    evidence: 'Evidence',
    notChecked: 'Not checked',
    light: { red: 'Red', yellow: 'Yellow', green: 'Green', unknown: 'Unclear' },
    ctaReport: 'Full report with steps to fix and ready-made prompts',
    ctaAgent: 'After proof of ownership, the deep check also covers the agent config (e.g. .claude/, .mcp.json).',
    ctaReportBtn: 'Buy report · €49',
    ctaWatchBtn: 'WatchDog · €19/month',
    ctaDeepBtn: 'Buy deep check · €149',
    ctaRepo: "GitHub repo for the agent config check (optional, public)",
    ctaRepoHint: "After purchase, a file edeltraud-verify.txt goes into the repo as proof. Only agent config files are read, no source code.",
    ctaAiCost: "Add the AI cost check (+€49): up to 5 real requests per AI function are sent, causing small costs for the operator.",
    ctaWatchYBtn: 'WatchDog · €190/year',
    ctaAgencyBtn: 'Agency · €99/month',
    orderChosen: 'Selected',
    orderHint: 'First check the address of the app. The order follows right after.',
    ctaFallbackBtn: 'Request report',
    buying: 'Preparing the payment page …',
    buyError: 'The payment page could not be opened right now. Please try again later.',
    ctaHuman: 'Everything behind the login needs a human.',
    ctaHumanBtn: 'See the production check',
    target: 'Address',
    sev: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' },
    stackLabel: 'Detected',
    durationLabel: 'Duration',
    coverageLabel: 'Coverage',
    coverage: (n) => n ? `${n} check(s) skipped` : 'complete',
    findingsLabel: 'Top findings',
    infra: {
      title: 'Engine room',
      sub: 'Publicly visible data, gathered from ordinary requests and name lookups.',
      gauge: 'Response time',
      gaugeUnit: 'ms to first byte',
      samples: (n, min, med) => `${n} sample(s), fastest ${min} ms, median ${med} ms`,
      pipe: 'Path of the request',
      steps: { dns: 'Name lookup', connect: 'Connection', tls: 'Encryption', wait: 'Waiting', load: 'Transfer' },
      address: 'Address', ip: 'IP address', port: 'Port', ptr: 'Reverse name', network: 'Network', provider: 'Provider / CDN', country: 'Country',
      dns: 'Name service', ns: 'Name servers', soa: 'Zone header (SOA)', cname: 'Alias (CNAME)', v4: 'IPv4', v6: 'IPv6', yes: 'yes', no: 'no', unknown: 'unknown',
      server: 'Web server', software: 'Software', poweredBy: 'Powered by', via: 'Via', none: 'not disclosed',
      proto: 'Protocols', http: 'HTTP', tlsVersion: 'TLS', cipher: 'Cipher', hsts: 'HSTS', httpsRedirect: 'http redirects to https', status: 'Status code', redirects: 'Redirects',
      cert: 'Certificate', issuer: 'Issuer', validTo: 'valid until', remaining: 'Remaining', daysLeft: (n) => `${n} days`, trusted: 'trusted',
      compress: 'Compression', used: 'In use',
      transfer: 'Transfer', wire: 'on the wire', body: 'unpacked', saved: 'Saved',
      cache: 'Caching', cacheControl: 'Cache-Control', etag: 'ETag', lastMod: 'Last-Modified', type: 'Content type',
      ms: (n) => `${n} ms`,
    },
    err: {
      invalid_repo: 'The repo must be a public GitHub repo, e.g. https://github.com/name/repo.',
      invalid_url: 'This address cannot be checked (internal or invalid).',
      blocked_target: 'This address cannot be checked (internal or invalid).',
      pow: 'The puzzle was invalid or expired. Please press Check again.',
      generic: 'The request could not be processed. Please try again.',
      network: 'No connection to the check service. Please check the connection and try again later.',
      server: 'The check service reports an error right now. Please try again later.',
      busy: (w) => `Too many checks are running right now. Next try possible in about ${w}.`,
      ip: (w) => `Too many checks were started from this connection. Next try possible in about ${w}.`,
      target: (w) => `This address was just checked. Next try possible in about ${w}.`,
      global: (w) => `A lot of checks are running right now. Next try possible in about ${w}.`,
    },
    min: (n) => (n === 1 ? '1 minute' : `${n} minutes`),
    sec: (n) => (n === 1 ? '1 second' : `${n} seconds`),
  },
  pt: {
    working: 'A Edeltraud está a verificar',
    solving: 'A Edeltraud está a verificar: pequeno desafio contra pedidos automáticos em massa',
    scanning: 'A Edeltraud está a verificar: a app é observada de forma passiva. Pode demorar até um minuto',
    empty: 'Indique um endereço, por exemplo example.com.',
    result: 'Resultado',
    cached: 'Resultado de há poucos minutos.',
    severityNone: 'Sem resultados nas verificações visíveis.',
    fix: 'Correção',
    evidence: 'Indício',
    notChecked: 'Não verificado',
    light: { red: 'Vermelho', yellow: 'Amarelo', green: 'Verde', unknown: 'Incerto' },
    ctaReport: 'Relatório completo com passos de correção e prompts prontos',
    ctaAgent: 'Após a prova de titularidade, a verificação aprofundada verifica também a config. de agente (p. ex. .claude/, .mcp.json).',
    ctaReportBtn: 'Comprar relatório · 49 €',
    ctaWatchBtn: 'WatchDog · 19 €/mês',
    ctaDeepBtn: 'Comprar verificação aprofundada · 149 €',
    ctaRepo: "Repositório GitHub para a verificação da configuração de agentes (opcional, público)",
    ctaRepoHint: "Após a compra, um ficheiro edeltraud-verify.txt é colocado no repositório como comprovativo. Só são lidos ficheiros de configuração de agentes, sem código-fonte.",
    ctaAiCost: "Adicionar a verificação de custos de IA (+49 €): são enviados até 5 pedidos reais por função de IA, com pequenos custos para o operador.",
    ctaWatchYBtn: 'WatchDog · 190 €/ano',
    ctaAgencyBtn: 'Agência · 99 €/mês',
    orderChosen: 'Escolhido',
    orderHint: 'Primeiro verifique o endereço da app. A encomenda segue logo a seguir.',
    ctaFallbackBtn: 'Pedir relatório',
    buying: 'A preparar a página de pagamento …',
    buyError: 'Não foi possível abrir a página de pagamento. Tente novamente mais tarde.',
    ctaHuman: 'Tudo o que está atrás do login precisa de uma pessoa.',
    ctaHumanBtn: 'Ver a verificação de produção',
    target: 'Endereço',
    sev: { critical: 'Crítico', high: 'Alto', medium: 'Médio', low: 'Baixo' },
    stackLabel: 'Detetado',
    durationLabel: 'Duração',
    coverageLabel: 'Cobertura',
    coverage: (n) => n ? `${n} verificação(ões) omitida(s)` : 'completa',
    findingsLabel: 'Resultados principais',
    infra: {
      title: 'Casa das máquinas',
      sub: 'Dados visíveis publicamente, obtidos de pedidos normais e consultas de nomes.',
      gauge: 'Tempo de resposta',
      gaugeUnit: 'ms até ao primeiro byte',
      samples: (n, min, med) => `${n} medição(ões), mais rápida ${min} ms, mediana ${med} ms`,
      pipe: 'Percurso do pedido',
      steps: { dns: 'Resolução do nome', connect: 'Ligação', tls: 'Cifragem', wait: 'Espera', load: 'Transferência' },
      address: 'Endereço', ip: 'Endereço IP', port: 'Porta', ptr: 'Nome inverso', network: 'Rede', provider: 'Fornecedor / CDN', country: 'País',
      dns: 'Serviço de nomes', ns: 'Servidores de nomes', soa: 'Cabeçalho da zona (SOA)', cname: 'Alias (CNAME)', v4: 'IPv4', v6: 'IPv6', yes: 'sim', no: 'não', unknown: 'desconhecido',
      server: 'Servidor web', software: 'Software', poweredBy: 'Movido por', via: 'Via', none: 'não indicado',
      proto: 'Protocolos', http: 'HTTP', tlsVersion: 'TLS', cipher: 'Cifra', hsts: 'HSTS', httpsRedirect: 'http redireciona para https', status: 'Código de estado', redirects: 'Redirecionamentos',
      cert: 'Certificado', issuer: 'Emissor', validTo: 'válido até', remaining: 'Restante', daysLeft: (n) => `${n} dias`, trusted: 'de confiança',
      compress: 'Compressão', used: 'Em uso',
      transfer: 'Transferência', wire: 'na rede', body: 'descomprimido', saved: 'Poupança',
      cache: 'Cache', cacheControl: 'Cache-Control', etag: 'ETag', lastMod: 'Last-Modified', type: 'Tipo de conteúdo',
      ms: (n) => `${n} ms`,
    },
    err: {
      invalid_repo: 'O repositório tem de ser um repositório público do GitHub, p. ex. https://github.com/nome/repo.',
      invalid_url: 'Este endereço não pode ser verificado (interno ou inválido).',
      blocked_target: 'Este endereço não pode ser verificado (interno ou inválido).',
      pow: 'O desafio era inválido ou expirou. Prima Verificar novamente.',
      generic: 'Não foi possível processar o pedido. Tente novamente.',
      network: 'Sem ligação ao serviço de verificação. Verifique a ligação e tente mais tarde.',
      server: 'O serviço de verificação indica um erro neste momento. Tente mais tarde.',
      busy: (w) => `Há demasiadas verificações em curso. Nova tentativa possível dentro de cerca de ${w}.`,
      ip: (w) => `Foram iniciadas demasiadas verificações desta ligação. Nova tentativa possível dentro de cerca de ${w}.`,
      target: (w) => `Este endereço acabou de ser verificado. Nova tentativa possível dentro de cerca de ${w}.`,
      global: (w) => `Há muitas verificações em curso. Nova tentativa possível dentro de cerca de ${w}.`,
    },
    min: (n) => (n === 1 ? '1 minuto' : `${n} minutos`),
    sec: (n) => (n === 1 ? '1 segundo' : `${n} segundos`),
  },
};

const form = $('scan-form');
const input = $('url');
const button = $('go');
const statusBox = $('status');
const statusText = $('status-text');
const statusBar = $('status-bar');
const errorBox = $('error');
const resultBox = $('result');
const resultBody = $('result-body');

/** Product chosen on m-ko.de/check/ (?order=…): offered first after the free check. */
const ORDER = (() => {
  const o = new URLSearchParams(window.location.search).get('order');
  return ['report', 'deep', 'watchdog', 'watchdog-y', 'agency'].includes(o) ? o : null;
})();

function lang() {
  const l = root.getAttribute('data-lang');
  return T[l] ? l : 'en';
}
function t() { return T[lang()]; }

/** Language sent to the API: pt-BR only when pt is shown and the browser is Brazilian. */
export function apiLang() {
  const l = lang();
  if (l === 'pt' && /^pt-br$/i.test(navigator.language || '')) return 'pt-BR';
  return l;
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function clear(node) { node.textContent = ''; }

function waitText(seconds) {
  const s = Math.max(1, Math.ceil(Number(seconds) || 60));
  return s < 90 ? t().sec(s) : t().min(Math.ceil(s / 60));
}

function showStatus(text, progress) {
  errorBox.hidden = true;
  statusBox.hidden = false;
  clear(statusText);
  statusText.append(document.createTextNode(text));
  statusText.append(el('span', '', 'status__dots'));
  if (progress === undefined) {
    statusBar.hidden = true;
  } else {
    statusBar.hidden = false;
    statusBar.value = Math.max(0, Math.min(100, Math.round(progress * 100)));
  }
}

function showError(text) {
  statusBox.hidden = true;
  errorBox.hidden = false;
  errorBox.textContent = text;
}

class ApiError extends Error {
  constructor(message) { super(message); this.name = 'ApiError'; }
}

async function readJson(res) {
  try { return await res.json(); } catch { return {}; }
}

async function getChallenge() {
  let res;
  try { res = await fetch('/v1/challenge', { headers: { accept: 'application/json' }, cache: 'no-store' }); }
  catch { throw new ApiError(t().err.network); }
  if (res.status === 404) return null; // server does not require proof of work
  if (!res.ok) throw await errorFrom(res);
  const c = await readJson(res);
  if (!c || typeof c.salt !== 'string' || !Number.isFinite(c.difficulty)) throw new ApiError(t().err.generic);
  return c;
}

async function errorFrom(res) {
  const body = await readJson(res);
  const e = t().err;
  if (res.status === 429) {
    const scope = ['ip', 'target', 'global'].includes(body.scope) ? body.scope : 'global';
    return new ApiError(e[scope](waitText(body.retryAfter ?? res.headers.get('Retry-After'))));
  }
  if (res.status === 503) return new ApiError(e.busy(waitText(body.retryAfter ?? res.headers.get('Retry-After'))));
  if (res.status === 400) {
    if (body.error === 'blocked_target' || body.error === 'invalid_url') return new ApiError(e.blocked_target);
    if (body.error === 'invalid_repo') return new ApiError(e.invalid_repo);
    if (typeof body.error === 'string' && body.error.startsWith('pow_')) return new ApiError(e.pow);
    return new ApiError(e.generic);
  }
  return new ApiError(res.status >= 500 ? e.server : e.generic);
}

function solveInWorker(challenge, onProgress) {
  const expected = Math.pow(2, challenge.difficulty);
  return new Promise((resolve, reject) => {
    let worker;
    try { worker = new Worker('assets/pow-worker.js', { type: 'module' }); }
    catch (err) { reject(err); return; }
    worker.onmessage = (ev) => {
      const d = ev.data || {};
      if (typeof d.nonce === 'number') { worker.terminate(); resolve(d.nonce); }
      else if (typeof d.progress === 'number') onProgress(Math.min(0.99, d.progress / expected));
      else if (d.error) { worker.terminate(); reject(new Error(d.error)); }
    };
    worker.onerror = (ev) => { worker.terminate(); reject(new Error(ev.message || 'worker')); };
    worker.postMessage({ salt: challenge.salt, difficulty: challenge.difficulty });
  });
}

async function solveChallenge(challenge, onProgress) {
  try {
    return await solveInWorker(challenge, onProgress);
  } catch {
    // No module-worker support: same algorithm on the main thread.
    const expected = Math.pow(2, challenge.difficulty);
    return solve(challenge.salt, challenge.difficulty, { onProgress: (n) => onProgress(Math.min(0.99, n / expected)) });
  }
}

async function postScan(url, challenge, nonce) {
  const body = { url, lang: apiLang() };
  if (challenge) body.pow = { salt: challenge.salt, nonce, expires: challenge.expires, signature: challenge.signature };
  let res;
  try {
    res = await fetch('/v1/scan', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body),
    });
  } catch { throw new ApiError(t().err.network); }
  if (!res.ok) throw await errorFrom(res);
  const data = await readJson(res);
  if (!data || typeof data !== 'object' || !data.light) throw new ApiError(t().err.generic);
  return data;
}

// ---------- buying ----------

/** Starts a Stripe checkout for the checked address. Without payment on the server: link to m-ko.de. */
function buyButton(text, target, product, className) {
  const b = el('button', text, className);
  b.type = 'button';
  b.addEventListener('click', () => buy(b, str(target), product));
  return b;
}

/** KI-Kostencheck: one checkbox that is both the add-on and the customer's consent to real requests. */
const AI_COST = new URLSearchParams(window.location.search).get('addon') === 'ai-cost';
let aiCostBox = null;
function aiCostOption() {
  const label = el('label', null, 'consent addon');
  aiCostBox = document.createElement('input');
  aiCostBox.type = 'checkbox';
  aiCostBox.checked = AI_COST;
  label.append(aiCostBox, el('span', ' ' + t().ctaAiCost));
  return label;
}

/** Optional public GitHub repo for the agent config check (deep check only). */
let repoInput = null;
function repoOption() {
  const wrap = el('label', null, 'addon');
  repoInput = document.createElement('input');
  repoInput.type = 'url';
  repoInput.placeholder = 'https://github.com/owner/repo';
  repoInput.autocomplete = 'off';
  repoInput.spellcheck = false;
  repoInput.maxLength = 300;
  const text = el('span', null);
  text.append(t().ctaRepo, document.createElement('br'), repoInput, document.createElement('br'), el('small', t().ctaRepoHint));
  wrap.append(text);
  return wrap;
}

async function buy(button, url, product) {
  button.disabled = true;
  showStatus(t().buying);
  try {
    const challenge = await getChallenge();
    let nonce;
    if (challenge) nonce = await solveChallenge(challenge, () => {});
    const body = { url, product, lang: apiLang() };
    if (product === 'deep' && aiCostBox && aiCostBox.checked) { body.addons = ['ai-cost']; body.consent = true; }
    if (product === 'deep' && repoInput && repoInput.value.trim()) body.repo = repoInput.value.trim();
    if (challenge) body.pow = { salt: challenge.salt, nonce, expires: challenge.expires, signature: challenge.signature };
    const res = await fetch('/v1/checkout', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body),
    });
    if (res.status === 404) {
      window.location.href = 'https://m-ko.de/check/#report';
      return;
    }
    if (!res.ok) throw await errorFrom(res);
    const data = await readJson(res);
    const next = data && typeof data.checkoutUrl === 'string' ? data.checkoutUrl : '';
    // Only Stripe's hosted checkout: never follow a URL to somewhere else.
    if (!next.startsWith('https://checkout.stripe.com/')) throw new ApiError(t().buyError);
    window.location.href = next;
  } catch (e) {
    showError(e instanceof ApiError ? e.message : t().buyError);
    button.disabled = false;
  }
}

// ---------- rendering (textContent only) ----------

function str(v) { return typeof v === 'string' ? v : ''; }

// Progressive disclosure: the title is the summary, details open on tap; the first finding starts open.
function renderFinding(f, open) {
  const sev = ['critical', 'high', 'medium', 'low', 'info'].includes(f.severity) ? f.severity : 'info';
  const li = el('li', null, `finding panel finding--${sev}`);
  const d = el('details');
  d.open = !!open;
  const head = el('summary');
  head.append(el('span', str(f.severityLabel) || sev, 'finding__sev'), el('h3', str(f.title)));
  d.append(head);
  if (str(f.explain)) d.append(el('p', f.explain));
  if (str(f.evidence)) {
    const ev = el('p', null, 'finding__evidence');
    ev.append(el('span', t().evidence + ': ', 'visually-hidden'));
    ev.append(el('code', f.evidence));
    d.append(ev);
  }
  if (str(f.fix)) {
    const fix = el('p', null, 'finding__fix');
    fix.append(el('strong', t().fix));
    fix.append(document.createTextNode(f.fix));
    d.append(fix);
  }
  li.append(d);
  return li;
}

function ctaLink(text, href, className) {
  const a = el('a', text, className);
  a.href = href;
  return a;
}


// ---------- engine room (infrastructure facts) ----------

const SVG = 'http://www.w3.org/2000/svg';
function svg(tag, attrs, text) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
  if (text !== undefined) n.textContent = text;
  return n;
}
const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const txt = (v) => (typeof v === 'string' && v ? v.slice(0, 160) : '');

/** Position on the dial for a response time: square-root scale, 0 to 2000 ms. */
export function gaugeFraction(ms) {
  return Math.sqrt(Math.min(Math.max(ms, 0), 2000) / 2000);
}

function gaugeSvg(ms, label) {
  const cx = 60, cy = 62, r = 46;
  const pt = (f, rad) => [cx - rad * Math.cos(Math.PI * f), cy - rad * Math.sin(Math.PI * f)];
  const arc = (f0, f1, color) => {
    const [x0, y0] = pt(f0, r), [x1, y1] = pt(f1, r);
    return svg('path', { d: `M${x0.toFixed(1)} ${y0.toFixed(1)} A${r} ${r} 0 0 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`, fill: 'none', stroke: color, 'stroke-width': 7, 'stroke-linecap': 'butt', class: 'gauge__zone' });
  };
  const g = svg('svg', { viewBox: '0 0 120 78', class: 'gauge', role: 'img', 'aria-label': label });
  g.append(svg('path', { d: 'M6 66 L6 62 A54 54 0 0 1 114 62 L114 66 Z', class: 'gauge__bezel' }));
  const zones = [[0, gaugeFraction(200), 'var(--leaf)'], [gaugeFraction(200), gaugeFraction(600), 'var(--sun)'], [gaugeFraction(600), gaugeFraction(1200), '#FF8A3D'], [gaugeFraction(1200), 1, 'var(--red)']];
  for (const [a, b, c] of zones) g.append(arc(a, b, c));
  for (const v of [0, 100, 250, 500, 1000, 2000]) {
    const f = gaugeFraction(v);
    const [x0, y0] = pt(f, r - 6), [x1, y1] = pt(f, r + 5), [tx, ty] = pt(f, r - 13);
    g.append(svg('line', { x1: x0, y1: y0, x2: x1, y2: y1, class: 'gauge__tick' }));
    g.append(svg('text', { x: tx, y: ty + 2, class: 'gauge__num', 'text-anchor': 'middle' }, v >= 1000 ? `${v / 1000}s` : String(v)));
  }
  const needle = svg('g', { class: 'gauge__needle' });
  needle.append(svg('line', { x1: cx, y1: cy + 6, x2: cx, y2: cy - r + 2, class: 'gauge__hand' }));
  needle.style.setProperty('--a', `${(-90 + 180 * gaugeFraction(ms)).toFixed(1)}deg`);
  g.append(needle, svg('circle', { cx, cy, r: 5, class: 'gauge__hub' }));
  return g;
}

/** Brass plate with rows of label/value pairs. Rows with no value are left out. */
function plate(title, rows, extra) {
  const sec = el('section', null, 'plate');
  sec.append(el('h4', title, 'plate__title'));
  const dl = el('dl', null, 'plate__rows');
  for (const [k, v, cls] of rows) {
    if (v === null || v === undefined || v === '') continue;
    const d = el('div');
    d.append(el('dt', k));
    d.append(v instanceof Node ? v : el('dd', String(v), cls || ''));
    dl.append(d);
  }
  sec.append(dl);
  if (extra) sec.append(extra);
  return sec;
}

function lever(label, on) {
  const li = el('li', null, `lever lever--${on === true ? 'on' : on === false ? 'off' : 'na'}`);
  li.append(el('span', '', 'lever__lamp'), el('span', label));
  return li;
}

export function renderInfra(i, tx) {
  if (!i || typeof i !== 'object') return null;
  const n = tx.infra;
  const wrap = el('section', null, 'engine panel span-2');
  wrap.setAttribute('aria-label', n.title);

  const head = el('header', null, 'engine__head');
  const cog = svg('svg', { viewBox: '0 0 24 24', class: 'engine__cog', 'aria-hidden': 'true' });
  cog.append(svg('path', { d: 'M12 8.2a3.8 3.8 0 1 0 0 7.6 3.8 3.8 0 0 0 0-7.6zm9 4.8-2.1.5a7 7 0 0 1-.8 1.9l1.1 1.9-1.9 1.9-1.9-1.1a7 7 0 0 1-1.9.8L13 21h-2l-.5-2.1a7 7 0 0 1-1.9-.8l-1.9 1.1-1.9-1.9 1.1-1.9a7 7 0 0 1-.8-1.9L3 13v-2l2.1-.5a7 7 0 0 1 .8-1.9L4.8 6.7l1.9-1.9 1.9 1.1a7 7 0 0 1 1.9-.8L11 3h2l.5 2.1a7 7 0 0 1 1.9.8l1.9-1.1 1.9 1.9-1.1 1.9a7 7 0 0 1 .8 1.9L21 11z', fill: 'currentColor', 'fill-rule': 'evenodd' }));
  const ht = el('div');
  ht.append(el('h3', n.title, 'engine__title'), el('p', n.sub, 'engine__sub'));
  head.append(cog, ht);
  wrap.append(head);

  const tm = i.timings && typeof i.timings === 'object' ? i.timings : {};
  const ttfb = isNum(tm.ttfbMedianMs) ? tm.ttfbMedianMs : isNum(tm.ttfbMs) ? tm.ttfbMs : null;

  // Dial and pipe: how long the request took, step by step.
  const top = el('div', null, 'engine__top');
  if (ttfb !== null) {
    const gw = el('figure', null, 'gauge-wrap');
    gw.append(gaugeSvg(ttfb, `${n.gauge}: ${ttfb} ms`));
    const cap = el('figcaption');
    cap.append(el('strong', String(ttfb), 'gauge__value'), el('span', ` ${n.gaugeUnit}`));
    if (isNum(tm.samples) && tm.samples > 1 && isNum(tm.ttfbMinMs)) cap.append(el('small', n.samples(tm.samples, tm.ttfbMinMs, ttfb)));
    gw.append(cap);
    top.append(gw);
  }
  const steps = [
    ['dns', tm.dnsMs], ['connect', tm.connectMs], ['tls', tm.tlsMs], ['wait', tm.ttfbMs],
  ].filter(([, v]) => isNum(v));
  if (isNum(tm.totalMs) && steps.length) {
    const used = steps.reduce((a, [, v]) => a + v, 0);
    steps.push(['load', Math.max(0, tm.totalMs - used)]);
    const pw = el('div', null, 'pipe-wrap');
    pw.append(el('span', n.pipe, 'panel__label'));
    const pipe = el('ol', null, 'pipe');
    const total = Math.max(1, steps.reduce((a, [, v]) => a + v, 0));
    for (const [k, v] of steps) {
      const li = el('li', null, `pipe__seg pipe__seg--${k}`);
      li.style.flexGrow = String(Math.max(v, total * 0.06));
      li.append(el('span', n.steps[k], 'pipe__name'), el('span', n.ms(v), 'pipe__ms'));
      pipe.append(li);
    }
    pw.append(pipe);
    pw.append(el('p', n.ms(tm.totalMs), 'pipe__total'));
    top.append(pw);
  }
  if (top.childNodes.length === 1) top.classList.add('engine__top--solo');
  if (top.childNodes.length) wrap.append(top);

  const grid = el('div', null, 'plates');
  const net = i.asn && typeof i.asn === 'object' ? i.asn : null;
  const tag = (v) => txt(v) || null;
  grid.append(plate(n.address, [
    [n.ip, tag(i.ip), 'mono'],
    [n.port, isNum(i.port) ? String(i.port) : null],
    [n.ptr, tag(i.ptr)],
    [n.network, net ? [txt(net.asn), txt(net.org)].filter(Boolean).join(' · ') : null],
    [n.country, net ? tag(net.country) : null],
    [n.provider, tag(i.provider)],
  ]));
  const d = i.dns && typeof i.dns === 'object' ? i.dns : {};
  grid.append(plate(n.dns, [
    [n.ns, Array.isArray(d.ns) && d.ns.length ? d.ns.map(txt).join(', ') : null],
    [n.soa, tag(d.soa)],
    [n.cname, Array.isArray(d.cname) && d.cname.length ? d.cname.map(txt).join(', ') : null],
    [n.v4, d.ipv4 ? n.yes : n.no],
    [n.v6, d.ipv6 ? n.yes : n.no],
  ]));
  const sv = i.server && typeof i.server === 'object' ? i.server : {};
  grid.append(plate(n.server, [
    [n.software, tag(sv.software) || n.none],
    [n.poweredBy, tag(sv.poweredBy)],
    [n.via, tag(sv.via)],
  ]));
  const h = i.http && typeof i.http === 'object' ? i.http : {};
  const t = i.tls && typeof i.tls === 'object' ? i.tls : null;
  const vers = el('dd', null, 'chips');
  for (const v of Array.isArray(h.versions) ? h.versions : []) vers.append(el('span', txt(v), 'chip'));
  grid.append(plate(n.proto, [
    [n.http, vers.childNodes.length ? vers : null],
    [n.tlsVersion, t ? tag(t.protocol) : null],
    [n.cipher, t ? tag(t.cipher) : null],
    [n.hsts, t ? tag(h.hsts) || n.no : null],
    [n.httpsRedirect, h.httpsRedirect === true ? n.yes : h.httpsRedirect === false ? n.no : null],
    [n.status, isNum(h.status) ? String(h.status) : null],
    [n.redirects, isNum(h.redirects) ? String(h.redirects) : null],
  ]));
  if (t) {
    grid.append(plate(n.cert, [
      [n.issuer, tag(t.issuer)],
      [n.validTo, tag(t.validTo) ? t.validTo.slice(0, 10) : null],
      [n.remaining, isNum(t.daysLeft) ? n.daysLeft(t.daysLeft) : null],
      [n.trusted, t.trusted ? n.yes : n.no],
    ]));
  }
  const c = i.compression && typeof i.compression === 'object' ? i.compression : {};
  const levers = el('ul', null, 'levers');
  for (const k of ['gzip', 'br', 'zstd']) levers.append(lever(k, typeof c[k] === 'boolean' ? c[k] : null));
  const tr = i.transfer && typeof i.transfer === 'object' && isNum(i.transfer.wireBytes) && isNum(i.transfer.bodyBytes) ? i.transfer : null;
  const kb = (b) => (b >= 1024 ? `${(b / 1024).toFixed(1)} kB` : `${b} B`);
  const saved = tr && tr.bodyBytes > 0 && tr.wireBytes < tr.bodyBytes ? Math.round((1 - tr.wireBytes / tr.bodyBytes) * 100) : null;
  grid.append(plate(n.compress, [
    [n.used, tag(c.used)],
    [n.wire, tr ? kb(tr.wireBytes) : null],
    [n.body, tr ? kb(tr.bodyBytes) : null],
    [n.saved, saved === null ? null : `${saved} %`],
  ], levers));
  const ca = i.cache && typeof i.cache === 'object' ? i.cache : {};
  grid.append(plate(n.cache, [
    [n.cacheControl, tag(ca.cacheControl)],
    [n.etag, ca.etag ? n.yes : n.no],
    [n.lastMod, ca.lastModified ? n.yes : n.no],
    [n.type, tag(i.contentType)],
  ]));
  wrap.append(grid);
  return wrap;
}

const MORE = {
  de: 'Details und Technik',
  en: 'Details and technical facts',
  pt: 'Detalhes e dados técnicos',
};

export function renderResult(p) {
  const tx = t();
  const light = ['red', 'yellow', 'green', 'unknown'].includes(p.light) ? p.light : 'unknown';
  clear(resultBody);
  resultBox.setAttribute('aria-label', tx.result);

  const dash = el('div', null, 'dash');
  const verdict = el('div', null, 'verdict panel');
  const lamp = el('div', null, `light light--${light}`);
  lamp.setAttribute('aria-hidden', 'true');
  for (let i = 0; i < 3; i++) lamp.append(el('span', '', 'light__lamp'));
  const head = el('div');
  head.append(el('span', tx.light[light], 'verdict__label'));
  const h2 = el('h2', str(p.headline) || tx.light[light]);
  h2.id = 'result-heading';
  h2.tabIndex = -1;
  head.append(h2);
  if (str(p.target)) head.append(el('p', `${tx.target}: ${p.target}`, 'verdict__target'));
  verdict.append(lamp, head);
  dash.append(verdict);

  // Instruments: all findings per severity, including the ones the free check does not show.
  const counts = p.counts && typeof p.counts === 'object' ? p.counts : {};
  const kpis = el('ul', null, 'kpis');
  for (const sev of ['critical', 'high', 'medium', 'low']) {
    const n = Number(counts[sev]) || 0;
    const li = el('li', null, `kpi panel kpi--${sev}${n ? '' : ' kpi--zero'}`);
    li.append(el('span', tx.sev[sev], 'kpi__label'), el('span', String(n), 'kpi__value'));
    kpis.append(li);
  }
  dash.append(kpis);

  const nc = Array.isArray(p.notChecked) ? p.notChecked : [];
  const meta = el('dl', null, 'meta panel span-2');
  const item = (label, value) => { const d = el('div'); d.append(el('dt', label)); if (value) d.append(value); meta.append(d); };
  const stack = Array.isArray(p.stack) ? p.stack.filter((x) => typeof x === 'string').slice(0, 8) : [];
  if (stack.length) {
    const dd = el('dd', null, 'chips');
    for (const x of stack) dd.append(el('span', x, 'chip'));
    item(tx.stackLabel, dd);
  }
  if (typeof p.durationMs === 'number') item(tx.durationLabel, el('dd', `${(p.durationMs / 1000).toFixed(1)} s`));
  item(tx.coverageLabel, el('dd', tx.coverage(nc.length)));
  // Metadata, engine room and not-checked list sit behind one tap, so the verdict and findings come first.
  const more = el('details', null, 'more panel span-2');
  more.append(el('summary', MORE[lang()] || MORE.en));
  more.append(meta);
  if (p.cached) dash.append(el('p', tx.cached, 'note-cached span-2'));
  const engine = renderInfra(p.infra, tx);
  if (engine) more.append(engine);

  const findings = Array.isArray(p.findings) ? p.findings.slice(0, 3) : [];
  if (findings.length) {
    const sec = el('section', null, 'span-2');
    sec.setAttribute('aria-label', tx.findingsLabel);
    sec.append(el('span', tx.findingsLabel, 'panel__label'));
    const ul = el('ul', null, 'findings');
    ul.style.marginTop = '0.5rem';
    findings.forEach((f, i) => ul.append(renderFinding(f || {}, i === 0)));
    sec.append(ul);
    dash.append(sec);
  }
  if (str(p.lockedText)) dash.append(el('p', p.lockedText, 'locked panel span-2'));
  if (p.agentConfig && str(p.agentConfig.hint)) dash.append(el('p', p.agentConfig.hint, 'locked panel span-2'));

  if (nc.length) {
    const d = el('details', null, 'notchecked panel span-2');
    d.append(el('summary', `${tx.notChecked} (${nc.length})`));
    const ul = el('ul');
    for (const n of nc) ul.append(el('li', `${str(n && n.module)}: ${str(n && n.reason)}`));
    d.append(ul);
    more.append(d);
  }
  dash.append(more);

  if (str(p.always)) dash.append(el('p', p.always, 'always span-2'));
  if (str(p.disclaimer)) dash.append(el('p', p.disclaimer, 'disclaimer span-2'));
  resultBody.append(dash);

  const ctas = el('div', null, 'ctas');
  ctas.style.marginTop = '1rem';
  const c1 = el('div', null, 'cta panel');
  const label = { report: tx.ctaReportBtn, deep: tx.ctaDeepBtn, watchdog: tx.ctaWatchBtn, 'watchdog-y': tx.ctaWatchYBtn, agency: tx.ctaAgencyBtn };
  const offer = ORDER && ORDER !== 'report' && ORDER !== 'watchdog' ? ['report', ORDER, 'watchdog'] : ['report', 'watchdog'];
  if (ORDER) offer.sort((a, b) => (b === ORDER) - (a === ORDER));
  c1.append(el('p', tx.ctaReport + (offer.includes('deep') ? ' ' + tx.ctaAgent : '')), ...offer.map((k, i) => buyButton(label[k], p.target, k, i === 0 ? 'btn' : 'btn btn--ghost')));
  if (offer.includes('deep')) c1.append(aiCostOption(), repoOption());
  const c2 = el('div', null, 'cta panel');
  c2.append(el('p', tx.ctaHuman), ctaLink(tx.ctaHumanBtn, 'https://m-ko.de/check/', 'btn btn--ghost'));
  ctas.append(c1, c2);
  resultBody.append(ctas);

  resultBox.hidden = false;
  h2.focus({ preventScroll: true });
  resultBox.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
}

// ---------- flow ----------

let running = false;

async function run(url) {
  running = true;
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  resultBox.hidden = true;
  try {
    showStatus(t().working);
    const challenge = await getChallenge();
    let nonce = 0;
    if (challenge) {
      showStatus(t().solving, 0);
      nonce = await solveChallenge(challenge, (f) => { statusBar.value = Math.round(f * 100); });
    }
    showStatus(t().scanning);
    const presented = await postScan(url, challenge, nonce);
    statusBox.hidden = true;
    renderResult(presented);
  } catch (err) {
    showError(err instanceof ApiError ? err.message : t().err.generic);
  } finally {
    running = false;
    button.disabled = false;
    button.removeAttribute('aria-busy');
  }
}

form.addEventListener('submit', (ev) => {
  ev.preventDefault();
  if (running) return;
  const url = input.value.trim();
  if (!url) { showError(t().empty); input.focus(); return; }
  run(url);
});

// Legitimate test targets: a pick fills the address field.
form.addEventListener('click', (ev) => {
  const pick = ev.target instanceof Element ? ev.target.closest('[data-target]') : null;
  if (!pick) return;
  input.value = pick.getAttribute('data-target');
  pick.closest('details')?.removeAttribute('open');
  input.focus();
});

if (ORDER) {
  // One span per language, switched by the page's lang CSS like the static text.
  const hint = el('p', null, 'consent order-hint');
  for (const l of ['de', 'en', 'pt']) {
    const chosen = { report: T[l].ctaReportBtn, deep: T[l].ctaDeepBtn, watchdog: T[l].ctaWatchBtn, 'watchdog-y': T[l].ctaWatchYBtn, agency: T[l].ctaAgencyBtn }[ORDER];
    const s = el('span', `${T[l].orderChosen}: ${chosen}. ${T[l].orderHint}`);
    s.setAttribute('lang', l);
    hint.append(s);
  }
  form.after(hint);
}
