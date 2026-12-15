// VulnRadar API Gateway (Node.js + Express) – the only public entry point (:8080).
//  * serves the web client (SPA)
//  * validates the JWT on every /api request except login/registration
//  * forwards the caller's identity to the services as X-User-* headers
//  * routes /api/* to the Inventory Service or the Vuln Service
//  * rate limiting and combined OpenAPI docs at /api/docs
import express from 'express';
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import swaggerUi from 'swagger-ui-express';
import { createProxyMiddleware } from 'http-proxy-middleware';
import { existsSync } from 'node:fs';
import path from 'node:path';

const PORT = Number(process.env.PORT ?? 8080);
const JWT_SECRET = process.env.JWT_SECRET ?? 'change-me-jwt';
const INVENTORY_URL = process.env.INVENTORY_URL ?? 'http://localhost:3001';
const VULN_URL = process.env.VULN_URL ?? 'http://localhost:8000';
const WEB_DIST = path.resolve(process.env.WEB_DIST ?? '../web/dist');

const ROUTES = [
  { prefixes: ['/api/auth', '/api/me', '/api/assets', '/api/software', '/api/findings', '/api/dashboard'], target: INVENTORY_URL },
  { prefixes: ['/api/cves', '/api/products', '/api/sync'], target: VULN_URL },
];
const PUBLIC = ['/api/auth/register', '/api/auth/token', '/api/health', '/api/docs'];

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

// Never trust identity headers coming from outside.
app.use((req, _res, next) => {
  for (const h of Object.keys(req.headers)) if (h.startsWith('x-user-') || h === 'x-org-id' || h === 'x-internal-token') delete req.headers[h];
  next();
});

app.use('/api', rateLimit({ windowMs: 60_000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use(['/api/auth/token', '/api/auth/register'], rateLimit({ windowMs: 15 * 60_000, limit: 20, message: { detail: 'Too many attempts, try again in 15 minutes' } }));

// ---------- health and docs ----------
app.get('/api/health', async (_req, res) => {
  const check = async (url) => {
    try {
      const r = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2000) });
      return r.ok ? 'ok' : `error ${r.status}`;
    } catch {
      return 'unreachable';
    }
  };
  const [inventory, vuln] = await Promise.all([check(INVENTORY_URL), check(VULN_URL)]);
  res.status(inventory === 'ok' && vuln === 'ok' ? 200 : 503).json({ gateway: 'ok', inventory, vuln });
});

const SPECS = { inventory: INVENTORY_URL, vuln: VULN_URL };
app.get('/api/docs/specs/:name.json', async (req, res) => {
  const base = SPECS[req.params.name];
  if (!base) return res.status(404).json({ detail: 'Unknown spec' });
  try {
    const spec = await (await fetch(`${base}/openapi.json`)).json();
    // /internal/* is not reachable through the gateway, so hide it from public docs
    for (const p of Object.keys(spec.paths ?? {})) if (p.startsWith('/internal')) delete spec.paths[p];
    spec.servers = [{ url: '/api', description: 'via API Gateway' }];
    res.json(spec);
  } catch {
    res.status(502).json({ detail: `${req.params.name} service unreachable` });
  }
});
app.use('/api/docs', swaggerUi.serve, swaggerUi.setup(null, {
  customSiteTitle: 'VulnRadar API',
  swaggerOptions: {
    urls: [
      { url: '/api/docs/specs/inventory.json', name: 'Inventory & Auth Service (Node.js)' },
      { url: '/api/docs/specs/vuln.json', name: 'Vuln Service (Python / FastAPI)' },
    ],
    persistAuthorization: true,
  },
}));

// ---------- authentication ----------
app.use('/api', (req, res, next) => {
  if (PUBLIC.some((p) => req.originalUrl.startsWith(p))) return next();
  const header = req.get('authorization') ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ detail: 'Sign in required' });
  try {
    const claims = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.headers['x-user-id'] = String(claims.sub);
    req.headers['x-org-id'] = String(claims.org);
    req.headers['x-user-role'] = claims.role;
    next();
  } catch {
    res.status(401).json({ detail: 'Session expired, please sign in again' });
  }
});

// ---------- routing ----------
for (const { prefixes, target } of ROUTES) {
  app.use(createProxyMiddleware({
    target,
    pathFilter: (p) => prefixes.some((pre) => p === pre || p.startsWith(`${pre}/`) || p.startsWith(`${pre}?`)),
    pathRewrite: { '^/api': '' },
    proxyTimeout: 60_000,
    on: {
      error: (_err, _req, res) => {
        if (!res.headersSent) res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Service temporarily unavailable' }));
      },
    },
  }));
}
app.use('/api', (_req, res) => res.status(404).json({ detail: 'Not found' }));

// ---------- web client (SPA) ----------
if (existsSync(WEB_DIST)) {
  app.use(express.static(WEB_DIST, { index: 'index.html', maxAge: '1h' }));
  app.get('*', (_req, res) => res.sendFile(path.join(WEB_DIST, 'index.html')));
} else {
  console.warn(`web client not found at ${WEB_DIST}; run "npm run build" in /web`);
}

app.listen(PORT, () => console.log(`API gateway listening on :${PORT}`));
