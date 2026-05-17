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

function validate(rawUrl: string, workerHost: string): { url: URL } | { error: string } {
  let url: URL;
  try {
    url = new URL(rawUrl);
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
  const lower = host.toLowerCase();
  if (lower === workerHost.toLowerCase() || lower.endsWith('.workers.dev') || lower === 'cloudflare.com') {
    return { error: 'Cannot check this URL.' };
  }
  return { url };
}

async function probeStatus(url: string, timeoutMs: number, headers: Record<string, string>): Promise<number> {
  try {
    const r = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
      headers,
    });
    return r.status;
  } catch {
    return 0;
  }
}

async function findFavicon(origin: string): Promise<string | null> {
  for (const path of ['/favicon.ico', '/favicon.png']) {
    const candidate = `${origin}${path}`;
    const s = await probeStatus(candidate, 3000, { 'User-Agent': 'Mozilla/5.0 (compatible; HorizonBot/1.0)' });
    if (bucket(s) === 200) return candidate;
  }
  return null;
}

async function handle(req: Request, env: Env): Promise<Response> {
  const auth = req.headers.get('authorization');
  if (!env.SHARED_SECRET || auth !== `Bearer ${env.SHARED_SECRET}`) {
    return new Response(null, { status: 401 });
  }

  const url = new URL(req.url);
  if (url.pathname !== '/' || req.method !== 'POST') {
    return new Response(null, { status: 404 });
  }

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

  const v = validate(body.url, url.hostname);
  if ('error' in v) return json(fail(v.error));
  const target = v.url;

  // Status + headers only — never read the body (prevents ReDoS / memory DoS from hostile responses).
  const mainStatus = await probeStatus(target.toString(), 8000, {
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
    const base = target.toString().replace(/\/+$/, '');
    const refsStatus = await probeStatus(`${base}/info/refs?service=git-upload-pack`, 8000, {
      'User-Agent': 'git/2.0',
    });
    if (bucket(refsStatus) === 200) return json({ ok: true, status: 200 });
    return json(fail(ERR_NOT_REPO));
  }

  const favicon = await findFavicon(target.origin);
  return json({ ok: true, status: 200, favicon });
}

export default {
  async fetch(req: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    return handle(req, env);
  },
};
