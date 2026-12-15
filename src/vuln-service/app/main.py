"""VulnRadar Vuln Service (Python + FastAPI).

Owns all vulnerability data: imports CVEs from NIST NVD and the CISA KEV catalogue,
stores them in the PostgreSQL schema `vuln`, and matches installed software against them.
Public routes are reached through the API Gateway, which has already validated the JWT
and forwards the caller's identity in X-User-* headers.
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import date, datetime

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field

from . import service, sources
from .config import settings
from .db import init_db, pool

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("vuln")

scheduler = AsyncIOScheduler()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    worker = asyncio.create_task(service.worker())
    scheduler.add_job(service.sync_all, CronTrigger(hour=settings.sync_hour, minute=0), id="nightly-sync")
    scheduler.start()
    if settings.sync_on_startup:
        async def initial():
            try:
                await service.sync_kev()
            except Exception:
                log.exception("initial KEV sync failed")
            await service.enqueue_unsynced()
        asyncio.create_task(initial())
    yield
    scheduler.shutdown(wait=False)
    worker.cancel()
    await pool.close()


app = FastAPI(
    title="VulnRadar Vuln Service",
    version="1.0.0",
    description="CVE data from NIST NVD and CISA KEV, and matching of installed software against it.",
    lifespan=lifespan,
    servers=[{"url": "/api", "description": "via API Gateway"}],
)

# Only used so Swagger UI shows the "Authorize" button; the gateway verifies the token.
oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/token", auto_error=False)


# ---------------- models ----------------
class AffectedRange(BaseModel):
    vendor: str
    product: str
    version_exact: str | None
    start_incl: str | None
    start_excl: str | None
    end_incl: str | None
    end_excl: str | None


class Cve(BaseModel):
    cve_id: str
    description: str
    cvss_score: float | None
    cvss_version: str | None
    severity: str | None
    published: datetime | None
    last_modified: datetime | None
    in_kev: bool
    kev_date_added: date | None
    kev_due: date | None
    references: list[str]
    affected: list[AffectedRange]


class ProductSuggestion(BaseModel):
    vendor: str
    product: str
    example: str = Field(description="Title of one CPE entry, e.g. 'Google Chrome 120.0'")
    versions: int = Field(description="Number of versions NVD knows for this product (in the search result)")


class MatchItem(BaseModel):
    ref: str = Field(description="Caller's reference, e.g. a software item id")
    vendor: str
    product: str
    version: str


class MatchRequest(BaseModel):
    items: list[MatchItem]


class Match(BaseModel):
    ref: str
    cve_id: str
    cvss_score: float | None
    severity: str | None
    in_kev: bool
    kev_due: str | None
    summary: str


class PendingProduct(BaseModel):
    vendor: str
    product: str
    error: str | None = None


class MatchResponse(BaseModel):
    matches: list[Match]
    pending: list[PendingProduct] = Field(description="Products whose CVEs are still being downloaded")


class SyncRun(BaseModel):
    id: int
    kind: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    detail: str | None


class SyncStatus(BaseModel):
    runs: list[SyncRun]
    tracked_products: int
    cves: int
    kev_entries: int


# ---------------- routes ----------------
@app.get("/health", include_in_schema=False)
async def health():
    async with pool.connection() as conn:
        await conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/cves/{cve_id}", response_model=Cve, tags=["CVEs"], summary="Get one CVE with CVSS, KEV status and affected versions")
async def read_cve(cve_id: str, _token: str | None = Depends(oauth2)):
    cve = await service.get_cve(cve_id)
    if not cve:
        raise HTTPException(404, f"{cve_id} is not in the local database yet")
    return cve


@app.get("/products/suggest", response_model=list[ProductSuggestion], tags=["Products"],
         summary="Find the vendor/product names NVD uses (CPE dictionary search)")
async def suggest(q: str = Query(min_length=2, max_length=60), _token: str | None = Depends(oauth2)):
    try:
        return await sources.suggest_products(q)
    except Exception as exc:
        raise HTTPException(502, f"NVD product search failed: {exc}")


def require_admin(x_user_role: str | None = Header(default=None)) -> None:
    if x_user_role != "admin":
        raise HTTPException(403, "Only administrators can start a sync")


@app.post("/sync", status_code=202, tags=["Sync"], summary="Start a full import (KEV + all tracked products) in the background")
async def start_sync(background: BackgroundTasks, _a: None = Depends(require_admin), _token: str | None = Depends(oauth2)):
    background.add_task(service.sync_all)
    return {"status": "started"}


@app.get("/sync/status", response_model=SyncStatus, tags=["Sync"], summary="Recent import runs and database size")
async def sync_status(_token: str | None = Depends(oauth2)):
    async with pool.connection() as conn:
        runs = await (await conn.execute("SELECT * FROM vuln.sync_run ORDER BY id DESC LIMIT 10")).fetchall()
        counts = await (await conn.execute("""
            SELECT (SELECT count(*) FROM vuln.tracked_product) AS tracked_products,
                   (SELECT count(*) FROM vuln.cve) AS cves,
                   (SELECT count(*) FROM vuln.kev) AS kev_entries""")).fetchone()
    return {"runs": runs, **counts}


@app.post("/internal/match", response_model=MatchResponse, tags=["Internal"],
          summary="Service-to-service: which CVEs affect these software items? (not exposed by the gateway)")
async def internal_match(body: MatchRequest, x_internal_token: str | None = Header(default=None)):
    if x_internal_token != settings.internal_token:
        raise HTTPException(401, "internal token missing or wrong")
    return await service.match([i.model_dump() for i in body.items])
