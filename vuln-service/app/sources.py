"""Clients for the external data sources: NIST NVD (CVE + CPE APIs) and CISA KEV."""
from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator

import httpx

from .config import settings

log = logging.getLogger("vuln.sources")

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_UNESCAPED_COLON = re.compile(r"(?<!\\):")


# ---------- CPE helpers ----------
def normalise(name: str) -> str:
    """User input -> NVD style name: lower case, spaces become underscores."""
    return re.sub(r"\s+", "_", name.strip().lower())


def cpe_escape(value: str) -> str:
    """Escape characters that CPE 2.3 formatted strings require to be quoted (e.g. notepad++)."""
    return re.sub(r"([^a-z0-9_\-.])", r"\\\1", value)


def cpe_unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def parse_cpe(cpe: str) -> dict[str, str] | None:
    parts = _UNESCAPED_COLON.split(cpe)
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    return {
        "part": parts[2],
        "vendor": cpe_unescape(parts[3]).lower(),
        "product": cpe_unescape(parts[4]).lower(),
        "version": cpe_unescape(parts[5]),
    }


# ---------- rate limiting (NVD: 5 req / 30 s without key, 50 with key) ----------
class _RateLimiter:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def wait(self) -> None:
        interval = 0.7 if settings.nvd_api_key else 6.5
        async with self._lock:
            delay = self._last + interval - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            self._last = time.monotonic()


_limiter = _RateLimiter()


async def _nvd_get(client: httpx.AsyncClient, url: str, params: dict[str, Any]) -> dict:
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    for attempt in range(4):
        await _limiter.wait()
        resp = await client.get(url, params=params, headers=headers, timeout=60)
        if resp.status_code == 200:
            return resp.json()
        if resp.status_code in (403, 429, 500, 502, 503):
            log.warning("NVD returned %s, retrying (%s)", resp.status_code, attempt + 1)
            await asyncio.sleep(10 * (attempt + 1))
            continue
        resp.raise_for_status()
    raise RuntimeError("NVD API not reachable after several retries")


# ---------- CVE parsing ----------
def _cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData", {})
        severity = data.get("baseSeverity") or primary.get("baseSeverity")
        return data.get("baseScore"), ver, severity
    return None, None, None


def parse_cve(item: dict) -> dict:
    cve = item["cve"]
    description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, version, severity = _cvss(cve.get("metrics", {}))
    products: list[dict] = []
    seen: set[tuple] = set()
    for config in cve.get("configurations", []):
        combined = config.get("operator") == "AND"
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                cpe = parse_cpe(m.get("criteria", ""))
                if not cpe:
                    continue
                exact = cpe["version"] if cpe["version"] not in ("*", "-") else None
                unbounded = exact is None and not any(
                    m.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                       "versionEndIncluding", "versionEndExcluding"))
                # "product (any version) running on platform X" – usually a vendor-specific
                # package (e.g. a Linux distribution build), too vague to match on its own
                if unbounded and combined:
                    continue
                row = (
                    cpe["vendor"], cpe["product"], exact,
                    m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                    m.get("versionEndIncluding"), m.get("versionEndExcluding"),
                )
                if row not in seen:
                    seen.add(row)
                    products.append(dict(zip(
                        ("vendor", "product", "version_exact", "start_incl", "start_excl", "end_incl", "end_excl"), row)))
    return {
        "cve_id": cve["id"],
        "description": description,
        "cvss_score": score,
        "cvss_version": version,
        "severity": (severity or "").upper() or None,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "references": [r["url"] for r in cve.get("references", [])][:15],
        "products": products,
    }


async def fetch_cves_for_product(vendor: str, product: str, since: datetime | None) -> AsyncIterator[dict]:
    """Yield parsed CVEs that NVD lists for vendor/product (all versions).

    With `since` (and at most 119 days ago, an NVD API limit) only CVEs modified since then are fetched.
    """
    params: dict[str, Any] = {
        "virtualMatchString": f"cpe:2.3:*:{cpe_escape(vendor)}:{cpe_escape(product)}",
        "resultsPerPage": 2000,
    }
    now = datetime.now(timezone.utc)
    if since and now - since < timedelta(days=119):
        params["lastModStartDate"] = since.isoformat(timespec="seconds").replace("+00:00", "Z")
        params["lastModEndDate"] = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    start = 0
    async with httpx.AsyncClient() as client:
        while True:
            data = await _nvd_get(client, NVD_CVE_URL, {**params, "startIndex": start})
            for item in data.get("vulnerabilities", []):
                yield parse_cve(item)
            start += data.get("resultsPerPage", 0)
            if start >= data.get("totalResults", 0) or data.get("resultsPerPage", 0) == 0:
                break


async def suggest_products(query: str, limit: int = 8) -> list[dict]:
    """Search the NVD CPE dictionary so users can pick the exact vendor/product names NVD uses."""
    async with httpx.AsyncClient() as client:
        data = await _nvd_get(client, NVD_CPE_URL, {"keywordSearch": query, "resultsPerPage": 300})
    found: dict[tuple, dict] = {}
    for p in data.get("products", []):
        cpe = parse_cpe(p["cpe"]["cpeName"])
        if not cpe or cpe["part"] != "a":
            continue
        key = (cpe["vendor"], cpe["product"])
        if key not in found:
            title = next((t["title"] for t in p["cpe"].get("titles", []) if t.get("lang") == "en"), "")
            found[key] = {"vendor": key[0], "product": key[1], "example": title, "versions": 0}
        found[key]["versions"] += 1
    return sorted(found.values(), key=lambda r: -r["versions"])[:limit]


async def fetch_kev() -> list[dict]:
    async with httpx.AsyncClient() as client:
        resp = await client.get(KEV_URL, timeout=60)
        resp.raise_for_status()
        data = resp.json()
    return [
        {"cve_id": v["cveID"], "date_added": v.get("dateAdded"), "due_date": v.get("dueDate"),
         "name": v.get("vulnerabilityName")}
        for v in data.get("vulnerabilities", [])
    ]
