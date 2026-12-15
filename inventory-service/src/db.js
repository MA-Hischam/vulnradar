// PostgreSQL access. The Inventory Service owns the `inventory` schema and nothing else.
import pg from 'pg';
import { config } from './config.js';

export const pool = new pg.Pool({ connectionString: config.databaseUrl, max: 10 });

const SCHEMA = `
CREATE SCHEMA IF NOT EXISTS inventory;

CREATE TABLE IF NOT EXISTS inventory.organization (
  id         SERIAL PRIMARY KEY,
  name       TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS inventory.app_user (
  id            SERIAL PRIMARY KEY,
  org_id        INT NOT NULL REFERENCES inventory.organization(id) ON DELETE CASCADE,
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'member')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS inventory.asset (
  id          SERIAL PRIMARY KEY,
  org_id      INT NOT NULL REFERENCES inventory.organization(id) ON DELETE CASCADE,
  hostname    TEXT NOT NULL,
  type        TEXT NOT NULL DEFAULT 'workstation'
              CHECK (type IN ('server', 'workstation', 'network', 'medical', 'other')),
  criticality INT NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
  location    TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, hostname)
);

CREATE TABLE IF NOT EXISTS inventory.software_item (
  id         SERIAL PRIMARY KEY,
  asset_id   INT NOT NULL REFERENCES inventory.asset(id) ON DELETE CASCADE,
  vendor     TEXT NOT NULL,
  product    TEXT NOT NULL,
  version    TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- cve_id points to vuln.cve, owned by the Vuln Service (no FK across service boundaries).
-- cvss_score, in_kev and summary are a snapshot taken at match time for fast listing.
CREATE TABLE IF NOT EXISTS inventory.finding (
  id          SERIAL PRIMARY KEY,
  software_id INT NOT NULL REFERENCES inventory.software_item(id) ON DELETE CASCADE,
  cve_id      TEXT NOT NULL,
  cvss_score  NUMERIC(3,1),
  in_kev      BOOLEAN NOT NULL DEFAULT FALSE,
  kev_due     DATE,
  summary     TEXT NOT NULL DEFAULT '',
  risk_score  INT NOT NULL,
  priority    TEXT NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'fixed', 'accepted')),
  assignee_id INT REFERENCES inventory.app_user(id) ON DELETE SET NULL,
  first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  fixed_at    TIMESTAMPTZ,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (software_id, cve_id)
);
`;

export async function initDb() {
  for (let attempt = 1; attempt <= 30; attempt++) {
    try {
      await pool.query(SCHEMA);
      console.log('database ready');
      return;
    } catch (err) {
      console.warn(`database not ready (${err.message}), retrying`);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  throw new Error('database not reachable');
}
