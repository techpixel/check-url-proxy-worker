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
  new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });

const fail = (error: string): CheckResult => ({ ok: false, status: 0, error });

function validate(rawUrl: string | URL, workerHost: string, base?: URL): { url: URL } | { error: string } {
  let url: URL;
  try {
    url = rawUrl instanceof URL ? rawUrl : new URL(rawUrl, base);
  } catch {
    return { error: 'Invalid URL format' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { error: 'Only HTTP and HTTPS URLs are allowed' };
  }
  const host = url.hostname;
  if (IPV4_RE.test(host) || (host.startsWith('[') && host.endsWith(']'))) {
    return { error: 'URL must be a domain name, not an IP address.' };
  }
  const port = url.port === '' ? (url.protocol === 'https:' ? '443' : '80') : url.port;
  if (!ALLOWED_PORTS.has(port)) {
    return { error: 'Only standard HTTP/HTTPS ports (80, 443) are allowed.' };
  }
  const lower = host.toLowerCase();
  if (lower === workerHost.toLowerCase() || lower.endsWith('.workers.dev') || lower === 'cloudflare.com') {
    return { error: 'Cannot check this URL.' };
  }
  return { url };
}

// Manual redirects: re-validate every hop (scheme, port, IP literal, recursion) and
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
    // Status + headers only — never read the body (prevents ReDoS / memory DoS from hostile responses).
    if (r.status < 300 || r.status >= 400) return r.status;
    if (!followRedirects) return 0;
    const loc = r.headers.get('location');
    if (!loc) return 0;
    const v = validate(loc, workerHost, current);
    if ('error' in v) return 0;
    current = v.url;
  }
  return 0;
}

async function findFavicon(origin: string, workerHost: string): Promise<string | null> {
  for (const path of ['/favicon.ico', '/favicon.png']) {
    const candidate = new URL(path, origin);
    const s = await probeStatus(
      candidate,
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
  const auth = req.headers.get('authorization');
  if (!env.SHARED_SECRET || auth !== `Bearer ${env.SHARED_SECRET}`) {
    return new Response(null, { status: 401 });
  }

  const reqUrl = new URL(req.url);
  if (reqUrl.pathname !== '/' || req.method !== 'POST') {
    return new Response(null, { status: 404 });
  }
  const workerHost = reqUrl.hostname;

  let body: { url?: string; type?: string };
  try {
    body = await req.json();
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
    const refsStatus = await probeStatus(refsUrl, workerHost, 8000, { 'User-Agent': 'git/2.0' }, false);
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
