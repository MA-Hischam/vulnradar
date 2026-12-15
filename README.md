# VulnRadar

Vulnerability tracking for small IT teams. Administrators record their assets and the software installed on them;
VulnRadar matches that software against the public CVE data of **NIST NVD**, flags anything listed in the
**CISA Known Exploited Vulnerabilities (KEV)** catalogue, and ranks every finding by risk.

Personal project – final prototype (web application with a microservices architecture).

## Architecture

```
                 Browser (SPA, HTML5 + TypeScript)
                              │  HTTPS · REST/JSON · fetch()
                              ▼
        ┌──────────────── API Gateway  :8080 ────────────────┐   Node.js + Express
        │ JWT check · routing · rate limiting · /api/docs    │   (only public port)
        └──────────┬───────────────────────────┬─────────────┘
          REST/JSON│                           │REST/JSON
                   ▼                           ▼
   Inventory & Auth Service :3001   ──►   Vuln Service :8000          NIST NVD CVE + CPE API
   Node.js + Express           POST /internal/match   Python + FastAPI  ◄──  CISA KEV JSON feed
                   │                           │
                   └──────────┬────────────────┘
                              ▼
                 PostgreSQL  (schema inventory | schema vuln)
```

| Component | Technology | Responsibility |
|---|---|---|
| `web/` | TypeScript, Vite, ES modules, HTML5 | Single Page Application with hash routing |
| `gateway/` | Node.js, Express, http-proxy-middleware | Main entry point; verifies JWT, forwards identity as `X-User-*` headers, routes `/api/*`, rate limits, combined Swagger UI, serves the SPA |
| `inventory-service/` | Node.js, Express, pg, zod | Users, organisations, assets, software, findings; issues JWTs (OAuth2 password flow); computes risk score |
| `vuln-service/` | Python, FastAPI, httpx, psycopg, APScheduler | Imports CVEs from NVD and the KEV catalogue, stores them, matches software versions against affected version ranges |
| `db` | PostgreSQL 16 | One database, one schema per service (each service only touches its own schema) |

The gateway removes any `X-User-*` / `X-Internal-Token` header sent by a client, so identities can only come from a
verified token. `/internal/*` routes are not routed by the gateway at all and also require a shared internal token.

## Running it

Requirements: Docker with Docker Compose.

```bash
cp .env.example .env          # change the secrets; add a free NVD API key if you have one
docker compose up --build
```

Open <http://localhost:8080>, create an account and add assets and software.
API documentation (OpenAPI 3.1, both services): <http://localhost:8080/api/docs>.

Demo data (organisation "Clinic Demo" with a firewall, a PACS server and two PCs):

```bash
./scripts/seed-demo.sh          # sign in as demo@vulnradar.test / demo-password
```

The first time a product is added, its CVEs are downloaded from NVD in the background. Without an API key NVD allows
5 requests per 30 seconds, so each new product takes about 7 seconds (large products such as Firefox take a few minutes).
Use **Check for new matches** on the overview page afterwards.

### Running without Docker (development)

```bash
# PostgreSQL must be running with a database/user "vulnradar" (password "vulnradar")
cd vuln-service      && pip install -r requirements.txt && INTERNAL_TOKEN=dev uvicorn app.main:app --port 8000
cd inventory-service && npm install && JWT_SECRET=dev INTERNAL_TOKEN=dev npm start
cd gateway           && npm install && JWT_SECRET=dev npm start
cd web               && npm install && npm run dev      # http://localhost:5173, proxies /api to :8080
```

### Tests

```bash
cd vuln-service && python -m pytest        # version comparison, CPE parsing, NVD config parsing
cd inventory-service && npm test           # risk score and priority
```

## How findings are produced

1. **Track** – adding software calls `POST /internal/match` on the Vuln Service. Unknown vendor/product pairs are
   added to `vuln.tracked_product` and downloaded from NVD in the background
   (`virtualMatchString=cpe:2.3:*:<vendor>:<product>`).
2. **Store** – each CVE goes into `vuln.cve`; every affected product/version range into `vuln.cve_product`.
   The KEV catalogue is stored in `vuln.kev` and sets `in_kev` on the CVEs.
3. **Match** – the installed version is compared with NVD's exact versions and ranges
   (`versionStartIncluding/Excluding`, `versionEndIncluding/Excluding`), see `vuln-service/app/versions.py`.
4. **Prioritise** – the Inventory Service writes `inventory.finding` with
   `risk = CVSS × 7 + asset criticality (1–5) × 6` (0–100). KEV entries are always *critical*; otherwise
   ≥ 80 critical, ≥ 60 high, ≥ 40 medium, else low.
5. **Keep current** – the Vuln Service re-imports every night (`SYNC_HOUR`, only CVEs modified since the last run);
   the Inventory Service re-matches all organisations every 30 minutes. If a version is updated and a CVE no longer
   applies, its open finding is marked *fixed* automatically.

Vendor and product must use NVD's names (e.g. `google` / `chrome`, `don_ho` / `notepad++`). The software form
has a search box that queries the NVD CPE dictionary (`GET /api/products/suggest`) to fill them in.

## REST API (through the gateway, prefix `/api`)

| Method | Path | Service | Purpose |
|---|---|---|---|
| POST | `/auth/register` | Inventory | Create organisation + admin, returns JWT |
| POST | `/auth/token` | Inventory | OAuth2 password flow (form-encoded) → JWT |
| GET | `/me` | Inventory | Signed-in user |
| GET, POST | `/assets` | Inventory | List / create assets |
| GET, PUT, DELETE | `/assets/{id}` | Inventory | One asset incl. software |
| POST | `/assets/{id}/software` | Inventory | Add installed software |
| PUT, DELETE | `/software/{id}` | Inventory | Change version / remove |
| GET | `/findings?status=&priority=&assetId=&cveId=` | Inventory | Findings by priority and risk |
| PATCH | `/findings/{id}` | Inventory | Set status: open, in_progress, fixed, accepted |
| POST | `/findings/refresh` | Inventory | Re-match now |
| GET | `/dashboard` | Inventory | Key figures and top findings |
| GET | `/cves/{cveId}` | Vuln | CVE with CVSS, KEV status, affected versions |
| GET | `/products/suggest?q=` | Vuln | Search NVD product names |
| POST | `/sync` | Vuln | Admin: start full import |
| GET | `/sync/status` | Vuln | Recent import runs |

## Data model

**Schema `inventory`** (Inventory Service): `organization` 1–N `app_user`, `organization` 1–N `asset`,
`asset` 1–N `software_item`, `software_item` 1–N `finding`. `finding.cve_id` refers to `vuln.cve` by value only –
there is no foreign key across service boundaries. CVSS, KEV flag and summary are copied into the finding when
matching so lists load without calling the other service.

**Schema `vuln`** (Vuln Service): `cve` 1–N `cve_product` (affected version ranges), `kev`, `tracked_product`,
`sync_run`.

Compared with the first submission, `cve_product` was added because one CVE usually affects several products and
version ranges, which does not fit into a single column of `cve`.

## Known limitations of the prototype

- Matching uses NVD's CPE names; software must be entered with those names (the search helps).
- NVD configurations of the form "product X, any version, running on platform Y" are ignored, because they usually
  describe vendor-specific packages and would otherwise flag every version.
- Version comparison is token-based and handles common schemes (`1.2.3`, `23.01`, `1.0rc2`), not every vendor's
  custom format.
- One role (admin) per organisation; no user invitations yet.
