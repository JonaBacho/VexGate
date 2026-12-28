# VexGate Architecture

## Stack technique

| Composant | Technologie | Justification |
|-----------|-------------|---------------|
| Orchestration agent | **PydanticAI** | Type-safe, structured outputs stricts, DI native pour MCP tools, intégration Pydantic v2 |
| Abstraction LLM | **LiteLLM** | Supporte 100+ providers (Ollama, OpenAI, Anthropic, vLLM) via interface unifiée |
| Task queue | **ARQ** (Redis) | Asyncio-natif, plus léger que Celery pour une codebase FastAPI async-first |
| Backend API | **FastAPI** + SQLModel | Performance, typage strict, OpenAPI auto-généré |
| Base de données | **SQLite** (dev) / **PostgreSQL** (prod) | SQLModel abstrait les deux via async SQLAlchemy |
| MCP | **mcp Python SDK** | Protocole standard pour exposer les connecteurs comme outils isolés |
| Frontend | **React + Vite + shadcn/ui** | Rapide à dev, dark theme pro, composants accessibles |
| Packaging | **uv workspace** (monorepo) | Performances > pip, lockfile reproductible, Python 3.12 managé |

### PydanticAI vs LangGraph

- **PydanticAI choisi** : pipeline relativement linéaire (ingest → enrich → correlate → judge), structured outputs critiques (OpenVEX), dependency injection propre pour injecter les clients MCP, moins de complexité que les graphes LangGraph.
- **LangGraph** aurait été préféré si : workflow multi-agent complexe, DAG avec branches et cycles, state machine avancée. À envisager en v2 pour la fédération.

---

## Schéma mode standalone
