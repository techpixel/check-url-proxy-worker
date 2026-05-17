interface Env {
  SHARED_SECRET: string;
}

type CheckResult = {
  ok: boolean;
  status: number;
  error?: string;
  favicon?: string | null;
};

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const ALLOWED_PORTS = new Set(['80', '443']);
const MAX_REDIRECTS = 5;
const MAX_URL_LENGTH = 2048;
const MAX_HOSTNAME_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;
const MAX_BODY_BYTES = 4096;
const DOH_TIMEOUT_MS = 3000;

// RFC 2606 / 6762 / 7686 — reserved TLDs that must never resolve publicly.
const RESERVED_TLDS = new Set([
  'localhost', 'local', 'localdomain',
  'internal', 'intranet', 'corp', 'home', 'lan', 'private',
  'test', 'example', 'invalid', 'onion', 'alt',
]);

// Cloud / k8s metadata hostnames — defense in depth on top of the IP-range checks.
const METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
  'metadata.azure.com',
  'kubernetes.default.svc',
  'kubernetes.default',
  'kubernetes',
]);

const ERR_UNREACHABLE = (kind: 'site' | 'repository') =>
  `Hmm, something's not right. We couldn't reach your ${kind} — please make sure the URL is correct and reachable.`;
const ERR_4XX = (kind: 'site' | 'repository') =>
  `Hmm, something's not right. Your ${kind} returned a client error (4xx) — please make sure the URL is correct and publicly accessible.`;
const ERR_5XX = (kind: 'site' | 'repository') =>
  `Hmm, something's not right. Your ${kind} returned a server error (5xx) — please make sure it's running correctly.`;
const ERR_NOT_REPO =
  "This URL doesn't appear to be a git repository. Please provide a link to a git repo (GitHub, GitLab, etc.).";

const bucket = (s: number): 0 | 200 | 400 | 500 =>
  s >= 200 && s < 300 ? 200 : s >= 400 && s < 500 ? 400 : s >= 500 && s < 600 ? 500 : 0;

const json = (body: CheckResult) =>
  new Response(JSON.stringify(body), {
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
    },
  });

const fail = (error: string): CheckResult => ({ ok: false, status: 0, error });

// Length-independent compare — avoid leaking the secret via timing.
function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ba.length, bb.length);
  let mismatch = ba.length ^ bb.length;
  for (let i = 0; i < len; i++) mismatch |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  return mismatch === 0;
}

// Dotted-quad IPv4 in any non-publicly-routable / special-purpose range.
function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return true;
  const n = parts.map((p) => Number(p));
  if (n.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return true;
  const [a, b, c] = n;
  if (a === 0) return true;                                  // 0.0.0.0/8
  if (a === 10) return true;                                 // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true;         // CGNAT
  if (a === 127) return true;                                // loopback
  if (a === 169 && b === 254) return true;                   // link-local + AWS/GCP metadata
  if (a === 172 && b >= 16 && b <= 31) return true;          // RFC1918
  if (a === 192 && b === 0 && c === 0) return true;          // IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true;          // TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true;        // 6to4 relay anycast
  if (a === 192 && b === 168) return true;                   // RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true;      // benchmarking
  if (a === 198 && b === 51 && c === 100) return true;       // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true;        // TEST-NET-3
  if (a >= 224) return true;                                 // multicast/reserved/broadcast
  return false;
}

function expandIPv6(ip: string): Uint8Array | null {
  let v4Tail: number[] | null = null;
  const m = ip.match(/^(.*?:)(\d+\.\d+\.\d+\.\d+)$/);
  if (m) {
    const parts = m[2].split('.').map(Number);
    if (parts.length !== 4 || parts.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
    v4Tail = parts;
    ip = m[1] + '0:0';
  }
  let groups: string[];
  const dc = ip.indexOf('::');
  if (dc === -1) {
    groups = ip.split(':');
    if (groups.length !== 8) return null;
  } else {
    const l = ip.slice(0, dc).split(':').filter((s) => s.length > 0);
    const r = ip.slice(dc + 2).split(':').filter((s) => s.length > 0);
    const pad = 8 - l.length - r.length;
    if (pad < 0) return null;
    groups = [...l, ...Array(pad).fill('0'), ...r];
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) return null;
    const n = parseInt(groups[i], 16);
    out[2 * i] = (n >> 8) & 0xff;
    out[2 * i + 1] = n & 0xff;
  }
  if (v4Tail) {
    out[12] = v4Tail[0]; out[13] = v4Tail[1];
    out[14] = v4Tail[2]; out[15] = v4Tail[3];
  }
  return out;
}

function isPrivateIPv6(ip: string): boolean {
  const b = expandIPv6(ip);
  if (!b) return true;
  if (b.every((x) => x === 0)) return true;                                                 // ::/128
  if (b.slice(0, 15).every((x) => x === 0) && b[15] === 1) return true;                     // ::1/128
  if (b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) {           // ::ffff:0:0/96
    return isPrivateIPv4(`${b[12]}.${b[13]}.${b[14]}.${b[15]}`);
  }
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b
      && b.slice(4, 12).every((x) => x === 0)) {                                            // 64:ff9b::/96 NAT64
    return isPrivateIPv4(`${b[12]}.${b[13]}.${b[14]}.${b[15]}`);
  }
  if (b[0] === 0x01 && b[1] === 0x00 && b.slice(2, 8).every((x) => x === 0)) return true;   // 100::/64 discard
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true;        // 2001:db8::/32 doc
  if (b[0] === 0x20 && b[1] === 0x02) {                                                     // 2002::/16 6to4
    return isPrivateIPv4(`${b[2]}.${b[3]}.${b[4]}.${b[5]}`);
  }
  if ((b[0] & 0xfe) === 0xfc) return true;                                                  // fc00::/7 ULA
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;                                 // fe80::/10 link-local
  if (b[0] === 0xff) return true;                                                           // ff00::/8 multicast
  if ((b[0] & 0xe0) !== 0x20) return true;                                                  // outside 2000::/3 global unicast
  return false;
}

// DoH against 1.1.1.1. Returns A/AAAA records, or null if resolution failed.
async function resolveHost(host: string): Promise<{ a: string[]; aaaa: string[] } | null> {
  const lookup = async (type: 'A' | 'AAAA') => {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`;
    const r = await fetch(url, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
    });
    if (!r.ok) throw new Error(`DoH ${type} ${r.status}`);
    const j = (await r.json()) as { Status: number; Answer?: { type: number; data: string }[] };
    // Status 0 = NOERROR, 3 = NXDOMAIN (treated as empty result, not a hard error).
    if (j.Status !== 0 && j.Status !== 3) throw new Error(`DoH status ${j.Status}`);
    const wanted = type === 'A' ? 1 : 28;
    return (j.Answer ?? []).filter((a) => a.type === wanted).map((a) => a.data);
  };
  try {
    const [a, aaaa] = await Promise.all([lookup('A'), lookup('AAAA')]);
    return { a, aaaa };
  } catch {
    return null;
  }
}

// Resolves host via DoH; returns true iff every returned A/AAAA is a public address.
async function hostResolvesPublicly(host: string): Promise<boolean> {
  const res = await resolveHost(host);
  if (!res) return false;
  if (res.a.length === 0 && res.aaaa.length === 0) return false;
  for (const ip of res.a) if (isPrivateIPv4(ip)) return false;
  for (const ip of res.aaaa) if (isPrivateIPv6(ip)) return false;
  return true;
}

function validate(rawUrl: string | URL, workerHost: string, base?: URL): { url: URL } | { error: string } {
  let url: URL;
  try {
    url = rawUrl instanceof URL ? rawUrl : new URL(rawUrl, base);
  } catch {
    return { error: 'Invalid URL format' };
  }
  if (url.href.length > MAX_URL_LENGTH) return { error: 'URL too long' };
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { error: 'Only HTTP and HTTPS URLs are allowed' };
  }
  // Strip credentials — never forward userinfo, even across same-origin redirects.
  url.username = '';
  url.password = '';

  const host = url.hostname;
  if (!host) return { error: 'URL has no host' };
  if (host.length > MAX_HOSTNAME_LENGTH) return { error: 'Hostname too long' };
  // IPv6 literal (bracketed) OR any colon in hostname → reject.
  if (host.startsWith('[') || host.endsWith(']') || host.includes(':')) {
    return { error: 'URL must be a domain name, not an IP address.' };
  }
  // IPv4 dotted quad. WHATWG URL normalizes octal/hex/decimal IPv4 forms to
  // dotted quad in url.hostname, so this catches those bypasses too.
  if (IPV4_RE.test(host)) {
    return { error: 'URL must be a domain name, not an IP address.' };
  }
  const port = url.port === '' ? (url.protocol === 'https:' ? '443' : '80') : url.port;
  if (!ALLOWED_PORTS.has(port)) {
    return { error: 'Only standard HTTP/HTTPS ports (80, 443) are allowed.' };
  }
  // Normalize: lowercase + strip trailing dot before policy checks.
  const lower = host.toLowerCase().replace(/\.$/, '');
  const labels = lower.split('.');
  if (labels.some((l) => l.length === 0 || l.length > MAX_LABEL_LENGTH)) {
    return { error: 'Invalid URL format' };
  }
  // Single-label hosts (no dot) only resolve on internal/search-domain networks.
  // Public hostnames always have at least two labels (TLD + name).
  if (labels.length < 2) return { error: 'Cannot check this URL.' };
  if (METADATA_HOSTS.has(lower)) return { error: 'Cannot check this URL.' };
  if (RESERVED_TLDS.has(labels[labels.length - 1])) return { error: 'Cannot check this URL.' };
  if (lower === workerHost.toLowerCase()
      || lower.endsWith('.workers.dev')
      || lower === 'cloudflare.com') {
    return { error: 'Cannot check this URL.' };
  }
  return { url };
}

// Manual redirects: re-validate every hop (scheme, port, IP literal, recursion, DNS) and
// share one wall-clock budget across the chain so a redirect loop can't extend the timeout.
async function probeStatus(
  start: URL,
  workerHost: string,
  totalTimeoutMs: number,
  headers: Record<string, string>,
  followRedirects = true,
): Promise<number> {
  const deadline = Date.now() + totalTimeoutMs;
  let current = start;
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    if (Date.now() >= deadline) return 0;
    // Re-resolve immediately before each fetch to shrink the DNS-rebinding window:
    // attacker-controlled DNS can flip between a public IP (validation time) and a
    // private one (fetch time), so we re-check on every hop right before connecting.
    if (!(await hostResolvesPublicly(current.hostname))) return 0;
    const remaining = deadline - Date.now();
    if (remaining <= 0) return 0;

    let r: Response;
    try {
      r = await fetch(current.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(remaining),
        headers,
      });
    } catch {
      return 0;
    }
    // Discard the body without buffering — prevents ReDoS / memory DoS from hostile responses.
    if (r.body) await r.body.cancel().catch(() => {});
    if (r.status < 300 || r.status >= 400) return r.status;
    if (!followRedirects) return 0;
    const loc = r.headers.get('location');
    if (!loc || loc.length > MAX_URL_LENGTH) return 0;
    const v = validate(loc, workerHost, current);
    if ('error' in v) return 0;
    current = v.url;
  }
  return 0;
}

async function findFavicon(origin: string, workerHost: string): Promise<string | null> {
  for (const path of ['/favicon.ico', '/favicon.png']) {
    const candidate = new URL(path, origin);
    const v = validate(candidate, workerHost);
    if ('error' in v) continue;
    const s = await probeStatus(
      v.url,
      workerHost,
      3000,
      { 'User-Agent': 'Mozilla/5.0 (compatible; HorizonBot/1.0)' },
      false,
    );
    if (bucket(s) === 200) return candidate.toString();
  }
  return null;
}

async function handle(req: Request, env: Env): Promise<Response> {
  if (!env.SHARED_SECRET) return new Response(null, { status: 401 });
  const auth = req.headers.get('authorization') ?? '';
  if (!timingSafeEqual(auth, `Bearer ${env.SHARED_SECRET}`)) {
    return new Response(null, { status: 401 });
  }

  const reqUrl = new URL(req.url);
  if (reqUrl.pathname !== '/' || req.method !== 'POST') {
    return new Response(null, { status: 404 });
  }
  const workerHost = reqUrl.hostname;

  // Bound request body — defense in depth on top of Cloudflare's own limits.
  const cl = Number(req.headers.get('content-length'));
  if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) return new Response(null, { status: 413 });
  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) return new Response(null, { status: 413 });

  let body: { url?: unknown; type?: unknown };
  try {
    body = JSON.parse(raw);
  } catch {
    return json(fail('Invalid URL format'));
  }

  const type = body.type === 'repo' ? 'repo' : 'url';
  const kind: 'site' | 'repository' = type === 'repo' ? 'repository' : 'site';

  if (typeof body.url !== 'string') {
    return json(fail('Invalid URL format'));
  }

  const v = validate(body.url, workerHost);
  if ('error' in v) return json(fail(v.error));
  // For type=url, discard the user's path/query/hash — the worker only ever enters the
  // origin at '/', '/favicon.ico', or '/favicon.png'. Repos keep the path (git needs it).
  const target = type === 'url' ? new URL('/', v.url.origin) : v.url;

  const mainStatus = await probeStatus(target, workerHost, 8000, {
    'User-Agent': 'Mozilla/5.0 (compatible; HorizonBot/1.0)',
    Accept: 'text/html,*/*',
  });
  const mainBucket = bucket(mainStatus);

  if (mainBucket !== 200) {
    const error =
      mainBucket === 400 ? ERR_4XX(kind) : mainBucket === 500 ? ERR_5XX(kind) : ERR_UNREACHABLE(kind);
    return json({ ok: false, status: mainBucket, error });
  }

  if (type === 'repo') {
    const refsUrl = new URL(
      `${target.pathname.replace(/\/+$/, '')}/info/refs`,
      target.origin,
    );
    refsUrl.search = '?service=git-upload-pack';
    const refsValid = validate(refsUrl, workerHost);
    if ('error' in refsValid) return json(fail(ERR_NOT_REPO));
    const refsStatus = await probeStatus(refsValid.url, workerHost, 8000, { 'User-Agent': 'git/2.0' }, false);
    if (bucket(refsStatus) === 200) return json({ ok: true, status: 200 });
    return json(fail(ERR_NOT_REPO));
  }

  const favicon = await findFavicon(target.origin, workerHost);
  return json({ ok: true, status: 200, favicon });
}

export default {
  async fetch(req: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    return handle(req, env);
  },
};
