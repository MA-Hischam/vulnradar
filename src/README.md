# VulnRadar – source code

Vulnerability tracking for small IT teams. Administrators record their assets and the software installed on them;
VulnRadar matches that software against the public CVE data of **NIST NVD**, flags everything listed in the
**CISA Known Exploited Vulnerabilities (KEV)** catalogue, and ranks every finding by risk.

All commands below are run from this `src/` folder.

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

| Folder | Technology | Responsibility |
|---|---|---|
| `web/` | TypeScript, Vite, ES modules, HTML5 | Single Page Application with hash routing |
| `gateway/` | Node.js, Express | Main entry point: verifies JWT, routes `/api/*`, rate limiting, combined Swagger UI, serves the SPA |
| `inventory-service/` | Node.js, Express, PostgreSQL | Users, organisations, assets, software, findings; issues JWTs (OAuth2 password flow); risk score |
| `vuln-service/` | Python, FastAPI, PostgreSQL | Imports CVEs from NVD and the KEV catalogue, matches installed versions against affected version ranges |
| `scripts/` | bash | Demo data |

## 1. Required software

**Option A – Docker (recommended):** Docker Desktop (Windows/macOS) or Docker Engine with the Compose plugin (Linux).
Nothing else is needed.

**Option B – without Docker:** Node.js 20 or newer, Python 3.11 or newer, PostgreSQL 14 or newer.

## 2. Services that must be started

| Service | Port | Public? |
|---|---|---|
| PostgreSQL | 5432 | no |
| Vuln Service (Python/FastAPI) | 8000 | no |
| Inventory & Auth Service (Node.js) | 3001 | no |
| API Gateway (Node.js) – also serves the web client | **8080** | **yes** |

Docker Compose starts all four in the right order.

## 3. Dependencies

Docker installs them automatically while building. Without Docker:

```bash
cd vuln-service      && pip install -r requirements.txt && cd ..
cd inventory-service && npm install && cd ..
cd gateway           && npm install && cd ..
cd web               && npm install && npm run build && cd ..
```

## 4. Starting the backend services

### Option A – Docker Compose

```bash
cp .env.example .env            # Windows PowerShell: Copy-Item .env.example .env
docker compose up --build
```

The system is ready when the log shows `API gateway listening on :8080`. Stop with `Ctrl+C`;
`docker compose down -v` also deletes the database.

### Option B – manually (four terminals)

Create a PostgreSQL user and database, both named `vulnradar`, password `vulnradar`, then:

```bash
cd vuln-service      && INTERNAL_TOKEN=dev uvicorn app.main:app --port 8000
cd inventory-service && JWT_SECRET=dev INTERNAL_TOKEN=dev npm start
cd gateway           && JWT_SECRET=dev npm start
```

The services create their database tables on start-up. `JWT_SECRET` must be the same for the Inventory Service and
the gateway, `INTERNAL_TOKEN` the same for both backend services.

## 5. Web client

Open **http://localhost:8080**, create an account (this creates an organisation) and add assets and software.
The gateway serves the built SPA from `web/dist`. For frontend development with hot reload:
`cd web && npm run dev` → http://localhost:5173 (API calls are proxied to the gateway).

Demo data (organisation "Clinic Demo", sign in as `demo@vulnradar.test` / `demo-password`):

```bash
./scripts/seed-demo.sh          # Linux/macOS, or Git Bash on Windows (needs python3)
```

The first time a product is added, its CVEs are downloaded from NVD in the background (about 7 seconds per product
without an API key, a few minutes for very large products such as Firefox). Then press **Check for new matches** on
the overview page. A quick manual test: add `7-zip` / `7-zip` / version `22.01` to an asset; after a few seconds it
shows 18 findings, including CVE-2025-0411, which is actively exploited.

## 6. Accessing and testing the APIs

- **Swagger UI (OpenAPI 3.1) for both services:** http://localhost:8080/api/docs – click *Authorize* and sign in
  with e-mail and password to try the protected endpoints.
- **Health:** `GET http://localhost:8080/api/health`
- **With curl:**

```bash
curl -X POST localhost:8080/api/auth/register -H "content-type: application/json" \
     -d '{"organization":"Test","email":"me@test.local","password":"password123"}'
TOKEN=$(curl -s -X POST localhost:8080/api/auth/token -d "username=me@test.local&password=password123" \
        | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
curl localhost:8080/api/dashboard -H "authorization: Bearer $TOKEN"
```

| Method | Path | Service | Purpose |
|---|---|---|---|
| POST | `/api/auth/register` | Inventory | Create organisation + admin, returns JWT |
| POST | `/api/auth/token` | Inventory | OAuth2 password flow (form-encoded) → JWT |
| GET | `/api/me` | Inventory | Signed-in user |
| GET, POST | `/api/assets` | Inventory | List / create assets |
| GET, PUT, DELETE | `/api/assets/{id}` | Inventory | One asset incl. software |
| POST | `/api/assets/{id}/software` | Inventory | Add installed software |
| PUT, DELETE | `/api/software/{id}` | Inventory | Change version / remove |
| GET | `/api/findings?status=&priority=&assetId=&cveId=` | Inventory | Findings by priority and risk |
| PATCH | `/api/findings/{id}` | Inventory | Status: open, in_progress, fixed, accepted |
| POST | `/api/findings/refresh` | Inventory | Re-match now |
| GET | `/api/dashboard` | Inventory | Key figures and top findings |
| GET | `/api/cves/{cveId}` | Vuln | CVE with CVSS, KEV status, affected versions |
| GET | `/api/products/suggest?q=` | Vuln | Search NVD product names (CPE dictionary) |
| POST | `/api/sync` | Vuln | Admin: start full import |
| GET | `/api/sync/status` | Vuln | Recent import runs |

`POST /internal/match` (Inventory → Vuln) is deliberately not reachable through the gateway.

**Automated tests:**

```bash
cd vuln-service && python -m pytest       # version comparison, CPE and NVD parsing
cd inventory-service && npm test          # risk score and priority
```

## 7. Environment variables and external services

Set in `.env` (template: `.env.example`, used by Docker Compose):

| Variable | Used by | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | db, services | Database password |
| `JWT_SECRET` | gateway, inventory | Key for signing and checking JWTs – change it |
| `INTERNAL_TOKEN` | inventory, vuln | Shared secret for service-to-service calls – change it |
| `NVD_API_KEY` | vuln | Optional. Free key from https://nvd.nist.gov/developers/request-an-api-key raises the NVD limit from 5 to 50 requests / 30 s |
| `SYNC_HOUR` | vuln | Hour (UTC) of the nightly CVE re-import, default 2 |

Without Docker, the services also read `DATABASE_URL`, `VULN_URL`, `INVENTORY_URL` and `PORT` (defaults point to
`localhost`).

External services (internet access required, no account needed):
- **NIST NVD CVE API 2.0 and CPE API** – https://services.nvd.nist.gov/rest/json/
- **CISA KEV catalogue** – https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

## How findings are produced

1. **Track** – adding software calls `POST /internal/match`. Unknown vendor/product pairs are recorded and their CVEs
   are downloaded from NVD in the background.
2. **Store** – CVEs go into `vuln.cve`, every affected product/version range into `vuln.cve_product`; the KEV
   catalogue sets `in_kev`.
3. **Match** – the installed version is compared with NVD's exact versions and version ranges (`app/versions.py`).
4. **Prioritise** – `risk = CVSS × 7 + asset criticality (1–5) × 6`. KEV entries are always *critical*; otherwise
   ≥ 80 critical, ≥ 60 high, ≥ 40 medium, else low.
5. **Keep current** – nightly re-import of changed CVEs, re-matching every 30 minutes. When software is updated and a
   CVE no longer applies, its finding is set to *fixed* automatically.

## Data model

- **Schema `inventory`** (Inventory Service): `organization` 1–N `app_user`, `organization` 1–N `asset`,
  `asset` 1–N `software_item`, `software_item` 1–N `finding`. `finding.cve_id` refers to `vuln.cve` by value only,
  without a foreign key across the service boundary.
- **Schema `vuln`** (Vuln Service): `cve` 1–N `cve_product`, plus `kev`, `tracked_product`, `sync_run`.

## Known limitations

- Software must be entered with NVD's CPE names; the search box helps.
- NVD entries of the form "product, any version, on platform X" are ignored because they usually describe
  vendor-specific packages.
- Version comparison is token-based and covers common schemes (`1.2.3`, `23.01`, `1.0rc2`), not every format.
- One role per organisation; no user invitations yet.
