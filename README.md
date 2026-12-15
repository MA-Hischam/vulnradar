# VulnRadar

Vulnerability tracking for small IT teams: a microservices web application that matches the software installed on an
organisation's machines against NIST NVD and the CISA Known Exploited Vulnerabilities catalogue, and ranks every
finding by risk.

| Folder | Content |
|---|---|
| [`src/`](src/) | Full source code. **Installation and start-up: [`src/README.md`](src/README.md)** |
| [`presentation/`](presentation/) | Final presentation (PowerPoint and PDF) |

Quick start (Docker):

```bash
cd src
cp .env.example .env
docker compose up --build
# open http://localhost:8080 – API docs at http://localhost:8080/api/docs
```

Stack: Python/FastAPI · Node.js/Express · TypeScript SPA · PostgreSQL · OAuth2/JWT · OpenAPI 3.1 · Docker Compose.
