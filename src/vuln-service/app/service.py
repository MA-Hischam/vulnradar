"""Import of external data into the `vuln` schema and matching of software against it."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import sources
from .db import pool
from .versions import is_affected

log = logging.getLogger("vuln.service")

_queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue()
_queued: set[tuple[str, str]] = set()
_full_sync_lock = asyncio.Lock()


# ---------------- run log ----------------
async def _start_run(kind: str) -> int:
    async with pool.connection() as conn:
        row = await (await conn.execute("INSERT INTO vuln.sync_run (kind) VALUES (%s) RETURNING id", (kind,))).fetchone()
        return row["id"]


async def _finish_run(run_id: int, status: str, detail: str) -> None:
    async with pool.connection() as conn:
        await conn.execute(
            "UPDATE vuln.sync_run SET finished_at = now(), status = %s, detail = %s WHERE id = %s",
            (status, detail[:2000], run_id))


# ---------------- CVE storage ----------------
async def _upsert_cve(conn, cve: dict) -> None:
    await conn.execute(
        """
        INSERT INTO vuln.cve (cve_id, description, cvss_score, cvss_version, severity, published,
                              last_modified, refs, in_kev, kev_date_added, kev_due, updated_at)
        SELECT %(cve_id)s, %(description)s, %(cvss_score)s, %(cvss_version)s, %(severity)s, %(published)s,
               %(last_modified)s, %(refs)s, k.cve_id IS NOT NULL, k.date_added, k.due_date, now()
        FROM (SELECT 1) AS one LEFT JOIN vuln.kev k ON k.cve_id = %(cve_id)s
        ON CONFLICT (cve_id) DO UPDATE SET
            description = EXCLUDED.description, cvss_score = EXCLUDED.cvss_score,
            cvss_version = EXCLUDED.cvss_version, severity = EXCLUDED.severity,
            published = EXCLUDED.published, last_modified = EXCLUDED.last_modified,
            refs = EXCLUDED.refs, in_kev = EXCLUDED.in_kev, kev_date_added = EXCLUDED.kev_date_added,
            kev_due = EXCLUDED.kev_due, updated_at = now()
        """,
        {**cve, "refs": Jsonb(cve["references"])},
    )
    await conn.execute("DELETE FROM vuln.cve_product WHERE cve_id = %s", (cve["cve_id"],))
    if cve["products"]:
        async with conn.cursor() as cur:
            await cur.executemany(
                """INSERT INTO vuln.cve_product (cve_id, vendor, product, version_exact,
                       start_incl, start_excl, end_incl, end_excl)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                [(cve["cve_id"], p["vendor"], p["product"], p["version_exact"], p["start_incl"],
                  p["start_excl"], p["end_incl"], p["end_excl"]) for p in cve["products"]],
            )


async def sync_product(vendor: str, product: str) -> int:
    """Fetch (new or changed) CVEs for one product from NVD. Returns the number stored."""
    async with pool.connection() as conn:
        row = await (await conn.execute(
            "SELECT last_synced FROM vuln.tracked_product WHERE vendor = %s AND product = %s",
            (vendor, product))).fetchone()
    since = row["last_synced"] if row else None
    started = datetime.now(timezone.utc)
    count = 0
    try:
        async for cve in sources.fetch_cves_for_product(vendor, product, since):
            async with pool.connection() as conn:
                async with conn.transaction():
                    await _upsert_cve(conn, cve)
            count += 1
        async with pool.connection() as conn:
            await conn.execute(
                "UPDATE vuln.tracked_product SET last_synced = %s, last_error = NULL WHERE vendor = %s AND product = %s",
                (started, vendor, product))
        log.info("synced %s:%s (%d CVEs)", vendor, product, count)
    except Exception as exc:
        log.exception("sync of %s:%s failed", vendor, product)
        async with pool.connection() as conn:
            await conn.execute(
                "UPDATE vuln.tracked_product SET last_error = %s WHERE vendor = %s AND product = %s",
                (str(exc)[:500], vendor, product))
        raise
    return count


async def sync_kev() -> int:
    run = await _start_run("kev")
    try:
        entries = await sources.fetch_kev()
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("DELETE FROM vuln.kev")
                async with conn.cursor() as cur:
                    await cur.executemany(
                        "INSERT INTO vuln.kev (cve_id, date_added, due_date, name) VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                        [(e["cve_id"], e["date_added"], e["due_date"], e["name"]) for e in entries])
                await conn.execute(
                    "UPDATE vuln.cve SET in_kev = FALSE, kev_date_added = NULL, kev_due = NULL WHERE in_kev")
                await conn.execute("""
                    UPDATE vuln.cve c SET in_kev = TRUE, kev_date_added = k.date_added, kev_due = k.due_date
                    FROM vuln.kev k WHERE k.cve_id = c.cve_id""")
        await _finish_run(run, "ok", f"{len(entries)} KEV entries")
        return len(entries)
    except Exception as exc:
        await _finish_run(run, "error", str(exc))
        raise


async def sync_all() -> None:
    """Nightly job: KEV catalogue first, then every tracked product."""
    if _full_sync_lock.locked():
        log.info("full sync already running, skipped")
        return
    async with _full_sync_lock:
        try:
            await sync_kev()
        except Exception:
            log.exception("KEV sync failed")
        run = await _start_run("nvd")
        async with pool.connection() as conn:
            products = await (await conn.execute("SELECT vendor, product FROM vuln.tracked_product")).fetchall()
        ok, failed, total = 0, 0, 0
        for p in products:
            try:
                total += await sync_product(p["vendor"], p["product"])
                ok += 1
            except Exception:
                failed += 1
        await _finish_run(run, "ok" if not failed else "partial",
                          f"{ok} products synced, {failed} failed, {total} CVEs stored or updated")


# ---------------- background worker for newly added products ----------------
def enqueue(vendor: str, product: str) -> None:
    key = (vendor, product)
    if key not in _queued:
        _queued.add(key)
        _queue.put_nowait(key)


async def worker() -> None:
    while True:
        vendor, product = await _queue.get()
        try:
            await sync_product(vendor, product)
        except Exception:
            pass  # already logged and stored in last_error
        finally:
            _queued.discard((vendor, product))
            _queue.task_done()


async def enqueue_unsynced() -> None:
    async with pool.connection() as conn:
        rows = await (await conn.execute(
            "SELECT vendor, product FROM vuln.tracked_product WHERE last_synced IS NULL")).fetchall()
    for r in rows:
        enqueue(r["vendor"], r["product"])


# ---------------- matching ----------------
async def match(items: list[dict]) -> dict:
    """items: [{ref, vendor, product, version}] -> CVEs affecting each item."""
    wanted: dict[tuple[str, str], list[dict]] = {}
    for it in items:
        key = (sources.normalise(it["vendor"]), sources.normalise(it["product"]))
        wanted.setdefault(key, []).append(it)

    matches: list[dict] = []
    pending: list[dict] = []
    async with pool.connection() as conn:
        for (vendor, product), its in wanted.items():
            await conn.execute(
                "INSERT INTO vuln.tracked_product (vendor, product) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (vendor, product))
            tp = await (await conn.execute(
                "SELECT last_synced, last_error FROM vuln.tracked_product WHERE vendor = %s AND product = %s",
                (vendor, product))).fetchone()
            if tp["last_synced"] is None:
                enqueue(vendor, product)
                pending.append({"vendor": vendor, "product": product, "error": tp["last_error"]})
            rows = await (await conn.execute(
                """SELECT p.*, c.cvss_score, c.severity, c.in_kev, c.kev_due, c.description
                   FROM vuln.cve_product p JOIN vuln.cve c USING (cve_id)
                   WHERE p.vendor = %s AND p.product = %s""",
                (vendor, product))).fetchall()
            for it in its:
                seen: set[str] = set()
                for r in rows:
                    if r["cve_id"] in seen:
                        continue
                    if is_affected(it["version"], r["version_exact"], r["start_incl"], r["start_excl"],
                                   r["end_incl"], r["end_excl"]):
                        seen.add(r["cve_id"])
                        matches.append({
                            "ref": it["ref"],
                            "cve_id": r["cve_id"],
                            "cvss_score": float(r["cvss_score"]) if r["cvss_score"] is not None else None,
                            "severity": r["severity"],
                            "in_kev": r["in_kev"],
                            "kev_due": r["kev_due"].isoformat() if r["kev_due"] else None,
                            "summary": (r["description"] or "")[:300],
                        })
    return {"matches": matches, "pending": pending}


async def get_cve(cve_id: str) -> dict | None:
    async with pool.connection() as conn:
        cve = await (await conn.execute("SELECT * FROM vuln.cve WHERE cve_id = %s", (cve_id.upper(),))).fetchone()
        if not cve:
            return None
        products = await (await conn.execute(
            """SELECT vendor, product, version_exact, start_incl, start_excl, end_incl, end_excl
               FROM vuln.cve_product WHERE cve_id = %s ORDER BY vendor, product""", (cve["cve_id"],))).fetchall()
    cve["cvss_score"] = float(cve["cvss_score"]) if cve["cvss_score"] is not None else None
    cve["references"] = cve.pop("refs")
    cve["affected"] = products
    return cve
