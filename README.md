# VexGate

**AI-powered contextual vulnerability triage and OpenVEX automation.**

VexGate correlates CVEs reported by [Wazuh](https://wazuh.com) with the actual state of your infrastructure described in IaC (Terraform, Ansible, Helm, ArgoCD) to produce **traceable, evidence-backed OpenVEX verdicts** — and suppress false positives at the source.

> Free, open-source, 100 % self-hosted. Deployable in minutes via Docker Compose.

---

## The Problem

Wazuh reports thousands of CVEs based on installed package versions — without knowing whether the vulnerable code path is actually reachable:

- Port 9200 open in Elasticsearch? → **CVE reported**. But if a SecurityGroup or NetworkPolicy blocks it from the Internet, it's a false positive.
- Vulnerable kernel module present? → **CVE reported**. But if Ansible blacklists it via `/etc/modprobe.d`, it cannot load.
- Outdated `libssl` on a container? → **CVE reported**. But if `readOnlyRootFilesystem: true` and no network egress exists, exploitability is near zero.

**VexGate reads your IaC and decides.** It only surfaces real, exploitable vulnerabilities.

---

## Architecture

### Standalone mode (single team / single Wazuh)

```
┌──────────────────────────────────────────────────────────────────────────┐
│                        VexGate Web UI  (React + Vite)                    │
│   Dashboard  │  Vulnerabilities  │  VEX Verdicts  │  Tenants  │  Config  │
└───────────────────────────────┬──────────────────────────────────────────┘
                                │ HTTPS / REST
┌───────────────────────────────▼──────────────────────────────────────────┐
│                     FastAPI Backend  /api/v1                              │
│   Auth: JWT + RBAC        OpenAPI auto-docs at /api/docs                 │
│   Routers: vulns · vex · tenants · jobs · config                        │
└──────┬──────────────────────────────────────────┬────────────────────────┘
       │ ARQ enqueue                              │ SQLModel async
┌──────▼──────────┐                   ┌──────────▼──────────────┐
│   ARQ Worker    │                   │  SQLite (dev)           │
│  ┌────────────┐ │                   │  PostgreSQL (prod)      │
│  │sync_wazuh  │ │                   └─────────────────────────┘
│  │triage_vuln │ │
│  │drift_check │ │
│  └──────┬─────┘ │
└─────────┼───────┘
          │
┌─────────▼──────────────────────────────────────────────────────────────┐
│                   Triage Pipeline  (PydanticAI)                        │
│                                                                        │
│  Step 1 ──► Deterministic Enrichment                                  │
│             EPSS score + CISA KEV check (no LLM)                      │
│             Skip if EPSS < threshold AND not in KEV                   │
│                                                                        │
│  Step 2 ──► Deterministic Shortcuts (no LLM)                          │
│             • Kernel module blacklisted by Ansible  → not_affected    │
│             • All relevant ports blocked in IaC     → not_affected    │
│             • Package state=absent in manifest       → not_affected   │
│             • CVE in CISA KEV                        → affected        │
│                                                                        │
│  Step 3 ──► LLM Agent (only when shortcuts are inconclusive)          │
│             PydanticAI structured output · LiteLLM provider           │
│             Anti-hallucination guard:                                  │
│             if status=not_affected AND no IaC evidence found          │
│             → force under_investigation (confidence=0.3)              │
│                                                                        │
│  Step 4 ──► OpenVEX Statement                                         │
│             affected | not_affected | under_investigation | fixed      │
│             with file path · line range · commit SHA as proof         │
└──────┬───────────────────┬──────────────────────────────────────────┘
       │                   │
  ┌────▼─────┐   ┌─────────▼──────────────────────┐   ┌────────────────┐
  │MCP Wazuh │   │     MCP Git/IaC                │   │MCP ThreatIntel │
  │          │   │                                │   │                │
  │list_agent│   │ Parsers:                       │   │EPSS API        │
  │get_vulns │   │  • Terraform / OpenTofu (HCL)  │   │  (api.first.org│
  │cdb_write │   │  • Ansible (YAML playbooks)    │   │  24 h cache)   │
  └────┬─────┘   │  • Helm charts (templates)     │   │                │
       │         │  • ArgoCD Applications          │   │CISA KEV Feed   │
  ┌────▼──────┐  │                                │   │  (6 h cache)   │
  │  Wazuh    │  │ DriftDetector (GitPython)       │   └───────┬────────┘
  │  Manager  │  │ Invalidates verdicts when IaC  │           │
  │  :55000   │  │ commit SHA changes             │        HTTPS
  └───────────┘  └───────────┬────────────────────┘    api.first.org
                              │                         cisa.gov
                         ┌────▼─────┐
                         │ Git Repos│
                         │ GitHub / │
                         │ GitLab / │
                         │ Gitea    │
                         └──────────┘
```

### Federated mode (multi-org / isolated networks)

```
┌──────────────────────────────────────────────────┐
│          Control-Plane  (hosted or on-prem)      │
│                                                  │
│  ┌──────────┐  ┌──────────┐  ┌────────────────┐ │
│  │ FastAPI  │  │  Worker  │  │  Web UI        │ │
│  │ Backend  │  │  (ARQ)   │  │  (React)       │ │
│  └────┬─────┘  └────┬─────┘  └────────────────┘ │
│       │             │                            │
│  ┌────▼─────────────▼──────┐                    │
│  │  PostgreSQL  +  Redis   │                    │
│  └─────────────────────────┘                    │
└───────────────┬──────────────────────────────────┘
                │ HTTPS  (inbound only)
       ┌────────┴────────────────────────────┐
       │                                     │
┌──────▼────────────────┐    ┌───────────────▼──────────────┐
│  Client A             │    │  Client B  (isolated DC)     │
│                       │    │                              │
│  VexGate Collector    │    │  VexGate Collector           │
│  (outbound HTTPS only)│    │  (outbound HTTPS only)       │
│      │        │       │    │      │         │             │
│  Wazuh A  Git Repos A │    │  Wazuh B   Git Repos B       │
└───────────────────────┘    └──────────────────────────────┘
```

---

## Stack Technique

| Couche | Choix | Justification |
|--------|-------|---------------|
| **Orchestration agent** | PydanticAI | Type-safe, structured outputs stricts, DI native pour les outils MCP, intégration Pydantic v2 parfaite. LangGraph serait préféré pour des DAGs complexes multi-agents — pas nécessaire ici. |
| **Abstraction LLM** | LiteLLM | Interface unique pour 100+ providers : Ollama, vLLM, OpenAI, Anthropic, Gemini, tout endpoint OpenAI-compatible. Zéro vendor lock-in. |
| **Task queue** | ARQ (Redis) | Asyncio-natif. Celery serait over-engineered pour une codebase FastAPI async-first. |
| **Backend API** | FastAPI + SQLModel | Performance, typage strict end-to-end, OpenAPI auto-généré, async natif. |
| **Base de données** | SQLite (dev) / PostgreSQL (prod) | SQLModel abstrait les deux via async SQLAlchemy. Pas de migration douloureuse. |
| **MCP servers** | Python MCP SDK officiel | Protocole standard pour exposer chaque connecteur (Wazuh, Git, ThreatIntel) comme un outil isolé, typé et sandboxé. |
| **Frontend** | React + Vite + Tailwind + shadcn | Dark theme professionnel, composants accessibles, build rapide. |
| **Packaging** | uv workspace (monorepo) | 10–100× plus rapide que pip, lockfile reproductible, Python 3.12 managé automatiquement. |

---

## Structure du dépôt

```
vexgate/
│
├── packages/                       # Packages Python (uv workspace)
│   ├── core/                       # Modèles, config, DB
│   │   └── vexgate_core/
│   │       ├── models/
│   │       │   ├── vex.py          # OpenVEX 0.2.0 (Statement, Status, Justification)
│   │       │   ├── vuln.py         # Modèles Wazuh Vulnerability Detector
│   │       │   ├── iac.py          # IaCContext, IaCEvidence, NetworkExposure
│   │       │   └── tenant.py       # Tenant, WazuhConfig, GitRepoConfig, Permissions
│   │       ├── config/
│   │       │   ├── schema.py       # VexGateConfig (Pydantic v2, YAML)
│   │       │   └── loader.py       # Chargeur YAML + expansion ${ENV_VAR}
│   │       └── db/
│   │           ├── models.py       # SQLModel tables (VulnRow, VexStatementRow…)
│   │           └── session.py      # Async session factory
│   │
│   ├── agent/                      # Pipeline de triage PydanticAI
│   │   └── vexgate_agent/
│   │       ├── pipeline.py         # TriagePipeline (5 étapes, mock_mode)
│   │       ├── agent.py            # Agent PydanticAI + garde anti-hallucination
│   │       └── tools.py            # Outils PydanticAI (get_iac_context, get_threat_intel…)
│   │
│   ├── mcp_wazuh/                  # MCP server — connecteur Wazuh
│   │   └── vexgate_mcp_wazuh/
│   │       ├── client.py           # Client async Wazuh API (tenacity retries)
│   │       └── server.py           # 6 outils MCP exposés
│   │
│   ├── mcp_gitiac/                 # MCP server — parseurs IaC
│   │   └── vexgate_mcp_gitiac/
│   │       ├── parsers/
│   │       │   ├── terraform.py    # HCL2 → SecurityGroup, NetworkPolicy, securityContext
│   │       │   ├── ansible.py      # YAML → KernelModuleDeny, FirewallRule, Blacklist
│   │       │   ├── helm.py         # charts/ → securityContext, NetworkPolicy, Service type
│   │       │   └── argocd.py       # Application manifests → sync/health/drift status
│   │       ├── drift.py            # DriftDetector (GitPython, compare commits)
│   │       └── server.py           # 6 outils MCP exposés
│   │
│   ├── mcp_threatintel/            # MCP server — threat intelligence
│   │   └── vexgate_mcp_threatintel/
│   │       ├── epss.py             # EPSS API (batch, diskcache 24 h)
│   │       ├── kev.py              # CISA KEV feed (diskcache 6 h, O(1) lookup)
│   │       └── server.py           # 4 outils MCP exposés
│   │
│   └── worker/                     # ARQ background tasks
│       └── vexgate_worker/
│           ├── tasks.py            # sync_wazuh_vulns, triage_vuln, check_iac_drift
│           └── settings.py         # ARQ/Redis settings
│
├── services/
│   ├── api/                        # Backend FastAPI
│   │   └── vexgate_api/
│   │       ├── main.py             # App factory + lifespan
│   │       ├── deps.py             # JWT auth, RBAC, DB session deps
│   │       └── routers/
│   │           ├── health.py       # GET /health, /health/ready
│   │           ├── vulns.py        # CRUD vulnérabilités + trigger sync
│   │           ├── vex.py          # CRUD verdicts + approve/invalidate/export
│   │           ├── tenants.py      # Lecture des tenants configurés
│   │           ├── jobs.py         # Statut des jobs ARQ
│   │           └── config.py       # Introspection config chargée
│   │
│   ├── ui/                         # Frontend React + Vite
│   │   └── src/
│   │       ├── pages/
│   │       │   ├── DashboardPage   # KPIs + charts (Recharts)
│   │       │   ├── VulnsPage       # Tableau CVE avec filtres
│   │       │   ├── VexPage         # Verdicts + approve/invalidate
│   │       │   ├── VexDetailPage   # Détail complet + IaC evidence viewer
│   │       │   ├── TenantsPage     # Vue des tenants
│   │       │   └── ConfigPage      # Config chargée (lecture seule)
│   │       └── lib/
│   │           ├── api.ts          # Client fetch typé
│   │           └── utils.ts        # Helpers
│   │
│   └── collector/                  # Collecteur fédéré
│       └── vexgate_collector/
│           └── main.py             # Boucle collection + push vers control-plane
│
├── deploy/                         # Conteneurs et reverse proxy
│   ├── Dockerfile.api              # Image FastAPI (python:3.12-slim + uv)
│   ├── Dockerfile.worker           # Image ARQ worker (+ git)
│   ├── Dockerfile.collector        # Image collecteur fédéré (+ git)
│   ├── Dockerfile.ui               # Build React → nginx:alpine
│   └── nginx.conf                  # Reverse proxy UI + /api/ → backend
│
├── config/
│   └── example.config.yaml         # Config de référence commentée (multi-tenant)
│
├── docs/
│   ├── architecture.md
│   └── diagrams/
│       ├── architecture.mmd        # Diagramme Mermaid — mode standalone
│       └── federation.mmd          # Diagramme Mermaid — mode fédéré
│
├── tests/
│   ├── unit/
│   │   ├── test_vex_models.py      # Tests modèles OpenVEX (invalidation, export)
│   │   ├── test_config.py          # Tests chargement et validation config
│   │   └── test_pipeline_mock.py   # Tests pipeline en mock_mode (sans LLM)
│   └── integration/
│       └── test_api.py             # Tests endpoints FastAPI (ASGI TestClient)
│
├── docker-compose.yml              # Profil prod (PostgreSQL + toutes services)
├── docker-compose.dev.yml          # Profil dev (SQLite + hot-reload)
├── pyproject.toml                  # Racine uv workspace + ruff + mypy + pytest
├── .python-version                 # 3.12
├── .env.example                    # Variables d'environnement documentées
└── uv.lock                         # Lockfile reproductible
```

---

## Démarrage rapide

### Prérequis

- Docker ≥ 24 et Docker Compose v2
- (Optionnel) [Ollama](https://ollama.com) pour le LLM local — `ollama pull llama3.1:8b`

### 1. Cloner et configurer

```bash
git clone https://github.com/your-org/vexgate.git
cd vexgate

# Variables d'environnement
cp .env.example .env

# Configuration principale
cp config/example.config.yaml config/config.yaml
# Éditer config/config.yaml : URL Wazuh, API key, dépôts Git, provider LLM
```

### 2. Lancer en mode dev (SQLite + hot-reload)

```bash
docker compose -f docker-compose.dev.yml up -d

# API  → http://localhost:8000
# Docs → http://localhost:8000/api/docs
# UI   → http://localhost:5173
```

### 3. Lancer en mode prod (PostgreSQL)

```bash
# Renseigner DATABASE_URL=postgresql+asyncpg://... dans .env
docker compose up -d

# UI   → http://localhost:3000
# API  → http://localhost:8000
```

### 4. Premier triage

```bash
# Déclencher une synchronisation Wazuh
curl -X POST "http://localhost:8000/api/v1/vulns/sync?tenant_id=production&wazuh_instance_id=wazuh-prod"

# Déclencher un triage sur une CVE spécifique
curl -X POST "http://localhost:8000/api/v1/vex/triage?tenant_id=production&cve=CVE-2023-1234&agent_id=001"

# Exporter tous les verdicts valides au format OpenVEX
curl "http://localhost:8000/api/v1/vex/export/openvex" -o vex-export.json
```

---

## Configuration déclarative

Le fichier `config/config.yaml` est le point central de VexGate. Toutes les valeurs `${VAR}` sont résolues depuis les variables d'environnement au démarrage.

```yaml
version: "1"
organization_id: acme-corp

tenants:
  - id: production
    name: Production

    # ── Instances Wazuh ───────────────────────────────────────────────
    wazuh_instances:
      - id: wazuh-prod
        url: "https://wazuh.prod.example.com:55000"
        api_key: "${WAZUH_PROD_API_KEY}"
        permissions:
          read: true
          write_cdb_lists: true      # VexGate gère la liste CDB des faux positifs
          write_rules: false          # on ne touche jamais aux règles natives
        sync_interval_seconds: 300

    # ── Dépôts Git IaC ────────────────────────────────────────────────
    git_repos:
      - id: infra-terraform
        url: "https://github.com/acme/infra.git"
        token: "${GH_TOKEN}"
        branch: main
        iac_types: [terraform, ansible]
        permissions:
          read: true
          propose_pr: true           # peut ouvrir des PRs de remédiation
        secret_exclusions:
          - pattern: "**/*.tfvars"
          - pattern: "**/*secret*"
          - pattern: "**/*.key"
          - pattern: "**/.env"

      - id: k8s-configs
        url: "https://github.com/acme/k8s.git"
        token: "${GH_TOKEN}"
        iac_types: [helm, argocd]

# ── Providers LLM ─────────────────────────────────────────────────────
llm:
  - id: ollama                       # 100% local, zéro fuite de données
    provider: ollama
    model: "llama3.1:70b"
    base_url: "http://ollama:11434"
    data_minimization: false

  - id: openai                       # Provider externe — data_minimization=true
    provider: openai
    model: "gpt-4o"
    api_key: "${OPENAI_API_KEY}"
    data_minimization: true          # anonymise les hostnames/IP avant envoi

default_llm_provider_id: ollama

# ── Moteur de corrélation ─────────────────────────────────────────────
correlation:
  confidence_threshold: 0.6
  epss_threshold: 0.05               # ignore les CVE avec EPSS < 5%
  cisa_kev_always_affected: true     # les CVE KEV sont toujours escaladées
  invalidation_on_drift: true        # invalide les verdicts si l'IaC change

# ── Écriture Wazuh ───────────────────────────────────────────────────
output:
  wazuh_integration:
    enabled: true
    strategy: cdb_lists              # gère une CDB list "vexgate_not_affected"
    cdb_list_name: vexgate_not_affected

# ── RBAC ─────────────────────────────────────────────────────────────
rbac:
  roles:
    - name: viewer
      permissions: [verdicts:read, vulns:read]
    - name: analyst
      permissions: [verdicts:read, verdicts:update, vulns:read, vulns:sync, iac:read]
    - name: admin
      permissions: ["*"]
  users:
    - email: alice@acme.com
      role: analyst
      tenants: [production]
    - email: bob@acme.com
      role: admin
      tenants: ["*"]
```

---

## Pipeline OpenVEX

Chaque verdict produit est un **OpenVEX Statement** conforme à la spec [OpenVEX 0.2.0](https://openvex.dev) :

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://vexgate.dev/vex/stmt/550e8400-e29b...",
  "vulnerability": {
    "name": "CVE-2023-44487",
    "description": "HTTP/2 Rapid Reset Attack"
  },
  "products": [{ "@id": "wazuh://agent/042", "name": "web-server-prod-01" }],
  "status": "not_affected",
  "justification": "protected_at_perimeter",
  "impact_statement": "Port 443 is restricted to internal CIDR 10.0.0.0/8 by [SecurityGroup] modules/network/main.tf:42-55 @ a1b2c3d. No public ingress rule exists for this port.",
  "vexgate:confidence": 0.95,
  "vexgate:evidences": [{
    "repo": "https://github.com/acme/infra",
    "file": "modules/network/main.tf",
    "lines": "42-55",
    "commit": "a1b2c3d",
    "control": "SecurityGroup"
  }]
}
```

Les **verdicts sont automatiquement invalidés** (`under_investigation`) lorsqu'un commit modifie les fichiers référencés comme preuves.

---

## Intégration Wazuh — stratégie d'écriture

VexGate utilise la stratégie **CDB Lists** pour refléter les faux positifs dans Wazuh sans toucher aux règles natives :

| Stratégie | Avantage | Limitation |
|-----------|----------|------------|
| **CDB Lists** ✅ | Résiste aux mises à jour Wazuh, API stable, granularité CVE×agent | Nécessite une règle custom légère pour lire la liste |
| Saved Queries (OpenSearch) | UI-visible directement | Effacées lors des mises à jour du dashboard |
| Custom rules | Contrôle total | Fragiles aux updates, risque de casser le moteur |

La liste CDB `vexgate_not_affected` est gérée automatiquement avec des entrées du type :
```
CVE-2023-44487::web-server-prod-01:not_affected
```

---

## Développement local

```bash
# Installer Python 3.12 et toutes les dépendances
uv sync

# Tests unitaires (11 tests, ~2 s, sans LLM ni réseau)
uv run pytest tests/unit/ -v

# Tests d'intégration API
uv run pytest tests/integration/ -v

# Linter
uv run ruff check packages/ services/api/

# Type checker
uv run mypy packages/core/vexgate_core/ packages/agent/vexgate_agent/

# API en mode dev (hot-reload)
uv run uvicorn vexgate_api.main:app --reload --port 8000

# Worker ARQ
uv run arq vexgate_worker.tasks.WorkerSettings

# UI dev server
cd services/ui && npm install && npm run dev
```

---

## Dockerfiles

| Fichier | Service | Base image |
|---------|---------|-----------|
| `deploy/Dockerfile.api` | Backend FastAPI | `python:3.12-slim` + uv |
| `deploy/Dockerfile.worker` | ARQ worker + git | `python:3.12-slim` + git |
| `deploy/Dockerfile.collector` | Collecteur fédéré | `python:3.12-slim` + git |
| `deploy/Dockerfile.ui` | Frontend React → nginx | Build: `node:20-alpine` → `nginx:alpine` |

Construction manuelle :
```bash
docker build -f deploy/Dockerfile.api -t vexgate-api .
docker build -f deploy/Dockerfile.worker -t vexgate-worker .
docker build -f deploy/Dockerfile.ui -t vexgate-ui .
```

---

## Roadmap

```
Phase 0 — MVP (v0.1) ✅
  ├── Core models OpenVEX + Wazuh + IaC (Pydantic v2)
  ├── MCP servers : Wazuh, Git/IaC (Terraform+Ansible+Helm+ArgoCD), ThreatIntel
  ├── Pipeline PydanticAI : enrichissement, raccourcis déterministes, LLM, garde
  ├── Backend FastAPI + RBAC + export OpenVEX
  ├── Frontend React (Dashboard, Vulns, VEX, Tenants, Config)
  ├── Docker Compose dev + prod
  └── 11/11 tests unitaires ✅

Phase 1 — v0.2 (Q1 2026)
  ├── Drift detection complète (GitPython, invalidation automatique)
  ├── EPSS + KEV enrichissement actif dans le pipeline
  ├── Écriture CDB list Wazuh (write-back)
  ├── Propositions de PR Git automatiques (remédiation)
  └── Couverture tests ≥ 70 %

Phase 2 — v1.0 (Q2 2026)
  ├── Anonymisation données avant envoi LLM externe
  ├── Audit log complet (AuditLogRow)
  ├── Alembic migrations PostgreSQL
  ├── Authentification SSO (OIDC / SAML)
  ├── Notifications (Slack, webhook, email)
  └── Couverture tests ≥ 85 %

Phase 3 — Fédération (v1.1, Q3 2026)
  ├── Control-plane + collecteurs (outbound HTTPS uniquement)
  ├── Authentification collecteur par JWT
  ├── Multi-organisation isolée
  └── Dashboard agrégé multi-tenants
```

---

## Licence

[Apache 2.0](LICENSE) — contributions bienvenues.
