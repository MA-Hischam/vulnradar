// Keeps inventory.finding in sync with what the Vuln Service reports for an organisation's software.
import { pool } from './db.js';
import { config } from './config.js';
import { riskScore, priority } from './risk.js';

async function callMatch(items) {
  const res = await fetch(`${config.vulnUrl}/internal/match`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-internal-token': config.internalToken },
    body: JSON.stringify({ items }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`Vuln Service answered ${res.status}`);
  return res.json();
}

/**
 * Re-match all software of one organisation.
 * New matches become open findings, existing ones get fresh scores (the status the user set is kept),
 * and open findings that no longer match (e.g. software was updated) are marked fixed.
 */
export async function refreshFindings(orgId) {
  const { rows: software } = await pool.query(
    `SELECT s.id, s.vendor, s.product, s.version, a.criticality
       FROM inventory.software_item s JOIN inventory.asset a ON a.id = s.asset_id
      WHERE a.org_id = $1`,
    [orgId],
  );
  if (software.length === 0) return { matched: 0, pending: [] };

  const result = await callMatch(
    software.map((s) => ({ ref: String(s.id), vendor: s.vendor, product: s.product, version: s.version })),
  );
  const bySoftware = new Map(software.map((s) => [String(s.id), s]));
  const pendingProducts = new Set(result.pending.map((p) => `${p.vendor}:${p.product}`));

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const seen = [];
    for (const m of result.matches) {
      const sw = bySoftware.get(m.ref);
      if (!sw) continue;
      const score = riskScore(m.cvss_score, sw.criticality);
      await client.query(
        `INSERT INTO inventory.finding (software_id, cve_id, cvss_score, in_kev, kev_due, summary, risk_score, priority)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (software_id, cve_id) DO UPDATE SET
           cvss_score = EXCLUDED.cvss_score, in_kev = EXCLUDED.in_kev, kev_due = EXCLUDED.kev_due,
           summary = EXCLUDED.summary, risk_score = EXCLUDED.risk_score, priority = EXCLUDED.priority,
           updated_at = now()`,
        [sw.id, m.cve_id, m.cvss_score, m.in_kev, m.kev_due, m.summary, score, priority(score, m.in_kev)],
      );
      seen.push(`${sw.id}|${m.cve_id}`);
    }
    // Software whose CVE data is still downloading must not lose its findings.
    const settledIds = software
      .filter((s) => !pendingProducts.has(`${s.vendor}:${s.product}`))
      .map((s) => s.id);
    await client.query(
      `UPDATE inventory.finding SET status = 'fixed', fixed_at = now(), updated_at = now()
        WHERE software_id = ANY($1::int[]) AND status IN ('open', 'in_progress')
          AND NOT (software_id::text || '|' || cve_id = ANY($2::text[]))`,
      [settledIds, seen],
    );
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
  return { matched: result.matches.length, pending: result.pending };
}

export async function refreshAllOrganisations() {
  const { rows } = await pool.query('SELECT id FROM inventory.organization');
  for (const { id } of rows) {
    try {
      await refreshFindings(id);
    } catch (err) {
      console.warn(`refresh of organisation ${id} failed: ${err.message}`);
    }
  }
}
