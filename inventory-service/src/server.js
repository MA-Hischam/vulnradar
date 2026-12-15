// VulnRadar Inventory & Auth Service (Node.js + Express).
// Owns users, organisations, assets, installed software and findings (PostgreSQL schema `inventory`).
// Requests arrive through the API Gateway, which validates the JWT and forwards
// the caller's identity as X-User-Id / X-Org-Id / X-User-Role headers.
import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import yaml from 'js-yaml';
import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { config } from './config.js';
import { pool, initDb } from './db.js';
import { refreshFindings, refreshAllOrganisations } from './findings.js';
import { PRIORITY_ORDER } from './risk.js';

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false })); // OAuth2 token requests are form-encoded

const openapi = yaml.load(readFileSync(new URL('../openapi.yaml', import.meta.url), 'utf8'));
app.get('/openapi.json', (_req, res) => res.json(openapi));
app.get('/health', async (_req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok' });
});

// ---------- helpers ----------
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const normalise = (s) => s.trim().toLowerCase().replace(/\s+/g, '_');

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function validate(schema, data) {
  const parsed = schema.safeParse(data);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new HttpError(400, `${issue.path.join('.') || 'body'}: ${issue.message}`);
  }
  return parsed.data;
}

function issueToken(user) {
  return jwt.sign({ sub: String(user.id), org: user.org_id, role: user.role, email: user.email }, config.jwtSecret, {
    expiresIn: config.jwtExpiresIn,
  });
}

function requireUser(req, _res, next) {
  const userId = Number(req.get('x-user-id'));
  const orgId = Number(req.get('x-org-id'));
  if (!userId || !orgId) return next(new HttpError(401, 'Not signed in'));
  req.user = { id: userId, orgId, role: req.get('x-user-role') ?? 'member' };
  next();
}

async function assetOfOrg(assetId, orgId) {
  const { rows } = await pool.query('SELECT * FROM inventory.asset WHERE id = $1 AND org_id = $2', [assetId, orgId]);
  if (!rows[0]) throw new HttpError(404, 'Asset not found');
  return rows[0];
}

// Fire-and-forget re-match after inventory changes; errors are logged only.
const refreshLater = (orgId) => refreshFindings(orgId).catch((e) => console.warn('refresh failed:', e.message));

// ---------- auth ----------
const registerSchema = z.object({
  organization: z.string().trim().min(2).max(100),
  email: z.string().trim().toLowerCase().email(),
  password: z.string().min(8).max(200),
});

app.post('/auth/register', wrap(async (req, res) => {
  const body = validate(registerSchema, req.body);
  const hash = await bcrypt.hash(body.password, 10);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const org = await client.query('INSERT INTO inventory.organization (name) VALUES ($1) RETURNING id', [body.organization]);
    const user = await client.query(
      `INSERT INTO inventory.app_user (org_id, email, password_hash, role) VALUES ($1, $2, $3, 'admin')
       RETURNING id, org_id, email, role`,
      [org.rows[0].id, body.email, hash],
    );
    await client.query('COMMIT');
    res.status(201).json({ access_token: issueToken(user.rows[0]), token_type: 'bearer' });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') throw new HttpError(409, 'An account with this e-mail already exists');
    throw err;
  } finally {
    client.release();
  }
}));

// OAuth2 "password" grant: username + password -> bearer token
app.post('/auth/token', wrap(async (req, res) => {
  const { username, password } = validate(
    z.object({ username: z.string().trim().toLowerCase(), password: z.string() }),
    req.body,
  );
  const { rows } = await pool.query('SELECT * FROM inventory.app_user WHERE email = $1', [username]);
  const user = rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    throw new HttpError(401, 'E-mail or password is wrong');
  }
  res.json({ access_token: issueToken(user), token_type: 'bearer' });
}));

app.get('/me', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT u.id, u.email, u.role, o.id AS org_id, o.name AS organization
       FROM inventory.app_user u JOIN inventory.organization o ON o.id = u.org_id WHERE u.id = $1`,
    [req.user.id],
  );
  if (!rows[0]) throw new HttpError(404, 'User not found');
  res.json(rows[0]);
}));

// ---------- assets ----------
const assetSchema = z.object({
  hostname: z.string().trim().min(1).max(120),
  type: z.enum(['server', 'workstation', 'network', 'medical', 'other']).default('workstation'),
  criticality: z.coerce.number().int().min(1).max(5).default(3),
  location: z.string().trim().max(120).default(''),
});

app.get('/assets', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT a.*,
            (SELECT count(*)::int FROM inventory.software_item s WHERE s.asset_id = a.id) AS software_count,
            (SELECT count(*)::int FROM inventory.finding f JOIN inventory.software_item s ON s.id = f.software_id
              WHERE s.asset_id = a.id AND f.status IN ('open', 'in_progress')) AS open_findings,
            (SELECT max(f.risk_score) FROM inventory.finding f JOIN inventory.software_item s ON s.id = f.software_id
              WHERE s.asset_id = a.id AND f.status IN ('open', 'in_progress')) AS max_risk
       FROM inventory.asset a WHERE a.org_id = $1 ORDER BY max_risk DESC NULLS LAST, a.hostname`,
    [req.user.orgId],
  );
  res.json(rows);
}));

app.post('/assets', requireUser, wrap(async (req, res) => {
  const a = validate(assetSchema, req.body);
  try {
    const { rows } = await pool.query(
      `INSERT INTO inventory.asset (org_id, hostname, type, criticality, location)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [req.user.orgId, a.hostname, a.type, a.criticality, a.location],
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    if (err.code === '23505') throw new HttpError(409, `An asset named ${a.hostname} already exists`);
    throw err;
  }
}));

app.get('/assets/:id', requireUser, wrap(async (req, res) => {
  const asset = await assetOfOrg(req.params.id, req.user.orgId);
  const { rows: software } = await pool.query(
    `SELECT s.*,
            (SELECT count(*)::int FROM inventory.finding f WHERE f.software_id = s.id AND f.status IN ('open','in_progress')) AS open_findings
       FROM inventory.software_item s WHERE s.asset_id = $1 ORDER BY s.vendor, s.product`,
    [asset.id],
  );
  res.json({ ...asset, software });
}));

app.put('/assets/:id', requireUser, wrap(async (req, res) => {
  await assetOfOrg(req.params.id, req.user.orgId);
  const a = validate(assetSchema, req.body);
  const { rows } = await pool.query(
    `UPDATE inventory.asset SET hostname = $1, type = $2, criticality = $3, location = $4
      WHERE id = $5 RETURNING *`,
    [a.hostname, a.type, a.criticality, a.location, req.params.id],
  );
  refreshLater(req.user.orgId); // criticality changes the risk score
  res.json(rows[0]);
}));

app.delete('/assets/:id', requireUser, wrap(async (req, res) => {
  await assetOfOrg(req.params.id, req.user.orgId);
  await pool.query('DELETE FROM inventory.asset WHERE id = $1', [req.params.id]);
  res.status(204).end();
}));

// ---------- software ----------
const softwareSchema = z.object({
  vendor: z.string().trim().min(1).max(100).transform(normalise),
  product: z.string().trim().min(1).max(100).transform(normalise),
  version: z.string().trim().min(1).max(60),
});

app.post('/assets/:id/software', requireUser, wrap(async (req, res) => {
  const asset = await assetOfOrg(req.params.id, req.user.orgId);
  const s = validate(softwareSchema, req.body);
  const { rows } = await pool.query(
    `INSERT INTO inventory.software_item (asset_id, vendor, product, version) VALUES ($1, $2, $3, $4) RETURNING *`,
    [asset.id, s.vendor, s.product, s.version],
  );
  refreshLater(req.user.orgId);
  res.status(201).json(rows[0]);
}));

app.put('/software/:id', requireUser, wrap(async (req, res) => {
  const { version } = validate(z.object({ version: z.string().trim().min(1).max(60) }), req.body);
  const { rows } = await pool.query(
    `UPDATE inventory.software_item s SET version = $1
       FROM inventory.asset a WHERE s.asset_id = a.id AND s.id = $2 AND a.org_id = $3 RETURNING s.*`,
    [version, req.params.id, req.user.orgId],
  );
  if (!rows[0]) throw new HttpError(404, 'Software not found');
  refreshLater(req.user.orgId);
  res.json(rows[0]);
}));

app.delete('/software/:id', requireUser, wrap(async (req, res) => {
  const { rowCount } = await pool.query(
    `DELETE FROM inventory.software_item s USING inventory.asset a
      WHERE s.asset_id = a.id AND s.id = $1 AND a.org_id = $2`,
    [req.params.id, req.user.orgId],
  );
  if (!rowCount) throw new HttpError(404, 'Software not found');
  res.status(204).end();
}));

// ---------- findings ----------
const FINDING_SELECT = `
  SELECT f.id, f.cve_id, f.cvss_score::float AS cvss_score, f.in_kev, f.kev_due, f.summary, f.risk_score,
         f.priority, f.status, f.first_seen, f.fixed_at, f.updated_at,
         s.id AS software_id, s.vendor, s.product, s.version,
         a.id AS asset_id, a.hostname, a.criticality
    FROM inventory.finding f
    JOIN inventory.software_item s ON s.id = f.software_id
    JOIN inventory.asset a ON a.id = s.asset_id`;

app.get('/findings', requireUser, wrap(async (req, res) => {
  const q = validate(z.object({
    status: z.enum(['open', 'in_progress', 'fixed', 'accepted', 'active']).optional(),
    priority: z.enum(['critical', 'high', 'medium', 'low']).optional(),
    assetId: z.coerce.number().int().optional(),
    cveId: z.string().optional(),
    limit: z.coerce.number().int().min(1).max(1000).default(500),
  }), req.query);
  const where = ['a.org_id = $1'];
  const params = [req.user.orgId];
  if (q.status === 'active') where.push(`f.status IN ('open', 'in_progress')`);
  else if (q.status) { params.push(q.status); where.push(`f.status = $${params.length}`); }
  if (q.priority) { params.push(q.priority); where.push(`f.priority = $${params.length}`); }
  if (q.assetId) { params.push(q.assetId); where.push(`a.id = $${params.length}`); }
  if (q.cveId) { params.push(q.cveId.toUpperCase()); where.push(`f.cve_id = $${params.length}`); }
  params.push(q.limit);
  const { rows } = await pool.query(
    `${FINDING_SELECT} WHERE ${where.join(' AND ')}
     ORDER BY ${PRIORITY_ORDER}, f.in_kev DESC, f.risk_score DESC, f.cve_id LIMIT $${params.length}`,
    params,
  );
  res.json(rows);
}));

app.patch('/findings/:id', requireUser, wrap(async (req, res) => {
  const { status } = validate(z.object({ status: z.enum(['open', 'in_progress', 'fixed', 'accepted']) }), req.body);
  const { rows } = await pool.query(
    `UPDATE inventory.finding f SET status = $1, updated_at = now(),
            fixed_at = CASE WHEN $1 = 'fixed' THEN now() ELSE NULL END
       FROM inventory.software_item s, inventory.asset a
      WHERE f.software_id = s.id AND s.asset_id = a.id AND f.id = $2 AND a.org_id = $3
      RETURNING f.id, f.status`,
    [status, req.params.id, req.user.orgId],
  );
  if (!rows[0]) throw new HttpError(404, 'Finding not found');
  res.json(rows[0]);
}));

app.post('/findings/refresh', requireUser, wrap(async (req, res) => {
  try {
    res.json(await refreshFindings(req.user.orgId));
  } catch (err) {
    throw new HttpError(502, `Could not reach the Vuln Service: ${err.message}`);
  }
}));

// ---------- dashboard ----------
app.get('/dashboard', requireUser, wrap(async (req, res) => {
  const org = req.user.orgId;
  const { rows: [kpi] } = await pool.query(
    `SELECT
       count(*) FILTER (WHERE f.status IN ('open','in_progress') AND f.priority = 'critical')::int AS critical_open,
       count(*) FILTER (WHERE f.status IN ('open','in_progress') AND f.in_kev)::int AS kev_open,
       count(*) FILTER (WHERE f.status IN ('open','in_progress'))::int AS open_total,
       round(avg(EXTRACT(EPOCH FROM (f.fixed_at - f.first_seen)) / 86400)
             FILTER (WHERE f.status = 'fixed' AND f.fixed_at IS NOT NULL)::numeric, 1)::float AS mean_days_to_fix
     FROM inventory.finding f
     JOIN inventory.software_item s ON s.id = f.software_id
     JOIN inventory.asset a ON a.id = s.asset_id
     WHERE a.org_id = $1`,
    [org],
  );
  const { rows: [counts] } = await pool.query(
    `SELECT (SELECT count(*)::int FROM inventory.asset WHERE org_id = $1) AS assets,
            (SELECT count(*)::int FROM inventory.software_item s JOIN inventory.asset a ON a.id = s.asset_id
              WHERE a.org_id = $1) AS software`,
    [org],
  );
  const { rows: byPriority } = await pool.query(
    `SELECT f.priority, count(*)::int AS count FROM inventory.finding f
       JOIN inventory.software_item s ON s.id = f.software_id JOIN inventory.asset a ON a.id = s.asset_id
      WHERE a.org_id = $1 AND f.status IN ('open','in_progress') GROUP BY f.priority`,
    [org],
  );
  const { rows: top } = await pool.query(
    `${FINDING_SELECT} WHERE a.org_id = $1 AND f.status IN ('open','in_progress')
     ORDER BY ${PRIORITY_ORDER}, f.in_kev DESC, f.risk_score DESC LIMIT 8`,
    [org],
  );
  res.json({
    ...kpi,
    ...counts,
    by_priority: Object.fromEntries(['critical', 'high', 'medium', 'low'].map((p) => [p, byPriority.find((r) => r.priority === p)?.count ?? 0])),
    top_findings: top,
  });
}));

// ---------- errors ----------
app.use((_req, _res, next) => next(new HttpError(404, 'Not found')));
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  const status = err.status ?? 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ detail: status >= 500 && !err.status ? 'Internal server error' : err.message });
});

await initDb();
app.listen(config.port, () => console.log(`inventory service listening on :${config.port}`));
setInterval(refreshAllOrganisations, config.refreshIntervalMin * 60_000);
