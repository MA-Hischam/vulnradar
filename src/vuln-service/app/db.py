"""PostgreSQL access. The Vuln Service owns the `vuln` schema and nothing else."""
import asyncio
import logging

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from .config import settings

log = logging.getLogger("vuln.db")

pool = AsyncConnectionPool(settings.database_url, min_size=1, max_size=10, open=False,
                           kwargs={"row_factory": dict_row})

SCHEMA = """
CREATE SCHEMA IF NOT EXISTS vuln;

CREATE TABLE IF NOT EXISTS vuln.cve (
    cve_id         TEXT PRIMARY KEY,
    description    TEXT NOT NULL DEFAULT '',
    cvss_score     NUMERIC(3,1),
    cvss_version   TEXT,
    severity       TEXT,
    published      TIMESTAMPTZ,
    last_modified  TIMESTAMPTZ,
    refs           JSONB NOT NULL DEFAULT '[]',
    in_kev         BOOLEAN NOT NULL DEFAULT FALSE,
    kev_date_added DATE,
    kev_due        DATE,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- one row per affected product / version range of a CVE
CREATE TABLE IF NOT EXISTS vuln.cve_product (
    id            BIGSERIAL PRIMARY KEY,
    cve_id        TEXT NOT NULL REFERENCES vuln.cve(cve_id) ON DELETE CASCADE,
    vendor        TEXT NOT NULL,
    product       TEXT NOT NULL,
    version_exact TEXT,
    start_incl    TEXT,
    start_excl    TEXT,
    end_incl      TEXT,
    end_excl      TEXT
);
CREATE INDEX IF NOT EXISTS cve_product_vp ON vuln.cve_product (vendor, product);

-- products that appear in at least one inventory; only these are fetched from NVD
CREATE TABLE IF NOT EXISTS vuln.tracked_product (
    vendor      TEXT NOT NULL,
    product     TEXT NOT NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_synced TIMESTAMPTZ,
    last_error  TEXT,
    PRIMARY KEY (vendor, product)
);

CREATE TABLE IF NOT EXISTS vuln.kev (
    cve_id     TEXT PRIMARY KEY,
    date_added DATE,
    due_date   DATE,
    name       TEXT
);

CREATE TABLE IF NOT EXISTS vuln.sync_run (
    id          BIGSERIAL PRIMARY KEY,
    kind        TEXT NOT NULL,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'running',
    detail      TEXT
);
"""


async def init_db() -> None:
    await pool.open(wait=False)
    for _ in range(30):
        try:
            async with pool.connection(timeout=5) as conn:
                await conn.execute(SCHEMA)
            log.info("database ready")
            return
        except Exception as exc:  # database container may still be starting
            log.warning("database not ready (%s), retrying", exc)
            await asyncio.sleep(2)
    raise RuntimeError("database not reachable")
