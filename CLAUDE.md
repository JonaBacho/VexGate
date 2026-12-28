Tu es un architecte logiciel senior spécialisé en DevSecOps, systèmes distribués, sécurité offensive/défensive et conception d'agents IA en Python.

Je veux concevoir et développer un outil **open-source, 100 % gratuit et déployable via Docker / Docker Compose** : un **agent IA de triage contextuel de vulnérabilités et d'automatisation VEX** qui corrèle les vulnérabilités remontées par **Wazuh** avec la réalité de nos infrastructures décrites en **GitOps / IaC**.

### 1. Objectif principal
Wazuh remonte de nombreuses vulnérabilités brutes (basées sur les versions de paquets) qui ne sont pas toujours exploitables ou critiques au regard de l'architecture réelle (ex. : port non exposé dans Terraform/OpenTofu, librairie/module noyau blacklisté via Ansible, `securityContext` ou `NetworkPolicy` restrictif dans Helm/ArgoCD).

L'outil doit :
1. Ingérer les vulnérabilités depuis une ou plusieurs instances **Wazuh**.
2. Inspecter les dépôts **Git IaC** (**Terraform/OpenTofu, Ansible, Helm charts, ArgoCD**) pour comprendre la topologie, l'exposition réseau et les contrôles compensatoires (mitigations déjà en place).
3. Évaluer l'exploitabilité réelle et produire des verdicts traçables au standard **OpenVEX** (`affected`, `not_affected`, `under_investigation`, `fixed`) avec justification, score de confiance et **preuves exactes** (chemin du fichier, lignes, **commit SHA**).
4. Mémoriser et invalider automatiquement un verdict dès qu'un commit modifie les fichiers cités comme preuves (gestion du drift et du vieillissement des exceptions).
5. Réduire le bruit en ne faisant remonter que les **vraies vulnérabilités exploitables**, avec deux modes de restitution selon les droits accordés :
   - Affichage, exploration et validation humaine dans l'**interface Web (UI)** de l'outil.
   - Si les permissions d'écriture sont activées sur Wazuh : création/gestion automatisée de **filtres, règles/listes CDB, labels ou vues/requêtes sauvegardées via les API Wazuh** (selon les meilleures pratiques actuelles de Wazuh, sans casser les règles natives).

### 2. Exigences d'architecture et contraintes techniques
- **Langage & écosystème Python moderne** : Python 3.12+, gestionnaire `uv`, typage strict (`pydantic` v2, `mypy`/`pyright`), linting/formatting (`ruff`), tests (`pytest`).
- **État de l'art Agentic AI** :
  - Architecture modulaire basée sur **MCP (Model Context Protocol)** pour exposer chaque connecteur (Wazuh, Git, parsers IaC, Threat Intel) comme des outils isolés, typés et sécurisés.
  - Orchestration agentique déterministe d'abord, LLM ensuite (ex. **LangGraph** ou **PydanticAI** — justifie ton choix).
  - **LLM-agnostic** : support natif via interface unifiée (ex. **LiteLLM** ou adaptateurs dédiés) pour fonctionner avec Ollama, vLLM, OpenAI, Anthropic, Gemini ou tout endpoint OpenAI-compatible.
  - **Sorties structurées strictes** et garde-fous anti-hallucination (toute mitigation non prouvée par un extrait exact de code IaC force le statut `under_investigation`).
  - **Enrichissement déterministe** avant d'invoquer le LLM (EPSS, CISA KEV, mapping déterministe asset Wazuh <-> module IaC via labels/groupes).
- **Contrôle d'accès granulaire & ajustable par connecteur (RBAC / Policies)** :
  - Chaque point de connexion (chaque instance Wazuh, chaque dépôt Git, chaque LLM) possède ses propres droits configurables (`read_only`, `write_filters`, `propose_pr`, etc.).
  - Filtrage strict des données sensibles avant lecture/envoi au LLM : allowlist de chemins, exclusions par défaut (`*.tfvars`, `*secret*`, `*vault*`, `*.key`, `*.pem`, `.env`).
  - Aucune écriture directe non supervisée sur les branches Git principales (proposition via PR/MR uniquement si autorisé).
  - Minimisation des données si le LLM configuré est externe (anonymisation / option de désactivation).
- **Double pilotage (Config-as-Code + Web UI)** :
  - **100 % pilotable par fichiers de configuration** (YAML/TOML versionnables en GitOps) : tenants, connecteurs, policies de droits, routing LLM, règles de corrélation, modes de sortie.
  - **Interface Web (UI)** complète et ergonomique pour configurer/visualiser les connexions, ajuster les droits, explorer la topologie IaC détectée, auditer les preuves/verdicts OpenVEX, valider/corriger les analyses et suivre les synchronisations Wazuh.
- **Mode Fédération / Multi-tenant natif** :
  - Gestion de plusieurs **organisations / entreprises**, plusieurs **projets / environnements**, plusieurs **instances Wazuh** et plusieurs **infrastructures / dépôts Git** isolés logiquement.
  - Exécution distribuée optionnelle (un contrôle-plane central + des agents/collecteurs déportés chez chaque client/réseau privé ne nécessitant que des connexions sortantes).
- **Déploiement** : 100 % open-source (licence permissive), packagé avec **Docker** et **Docker Compose** (profils dev/prod, base de données PostgreSQL/SQLite selon la taille, file de tâches asynchrone si nécessaire).

### 3. Ce que j'attends de toi dans ta réponse
Produis un document d'architecture complet et actionnable comprenant :
1. **stack technique exacte justifiée** (orchestrateur agent, couche MCP, abstraction LLM, backend API, frontend UI, base de données, queue/scheduler, parsers IaC : `helm template`, AST/HCL Terraform, Ansible, ArgoCD).
2. **Schéma d'architecture global** (en **PlantUML** ou **Mermaid**) montrant le mode standalone et le mode fédéré (control-plane + workers/collecteurs, serveurs MCP, flux de données, frontières de sécurité).
3. **Conception détaillée du pipeline de corrélation** :
   - Ingestion & déduplication Wazuh (Indexer + Server API).
   - Mapping déterministe Asset Wazuh -> Code IaC (Terraform / Ansible / Helm / ArgoCD) + gestion du drift (ex. ArgoCD `OutOfSync`).
   - Outils MCP exposés au LLM (signatures, paramètres, limites de sécurité).
   - Schéma JSON / OpenVEX strict de sortie et mécanisme d'invalidation par `commit_sha`.
4. **Modèle de droits ajustables & format de configuration déclarative** : un exemple complet de fichier `config.yaml` couvrant le multi-tenant, les connecteurs, les scopes RBAC et les règles d'exclusion de secrets.
5. **Intégration écriture côté Wazuh** : la meilleure stratégie technique actuelle (API Wazuh / Indexer / Saved Objects / CDB Lists / règles custom) pour refléter les vraies CVE critiques et masquer/annoter les faux positifs sans casser les mises à jour Wazuh.
6. **Arborescence complète du dépôt Git** (monorepo propre prêt pour l'open source).
7. **Roadmap de développement par phases (MVP -> v1 -> Fédération)** avec les critères de validation de chaque étape.

Sois concret, évite les généralités, et appuie-toi sur les meilleures pratiques et standards open-source actuels. Si un choix comporte des compromis (ex. LangGraph vs PydanticAI, règles Wazuh vs OpenSearch Dashboards Saved Objects), expose-les brièvement avant de trancher.

---

### 4. Guidelines de contribution (Claude)

**Avant chaque commit, toujours exécuter :**
```bash
uv run ruff check --fix packages/ services/
uv run ruff format packages/ services/
uv run pytest tests/ -q
```
S'assurer que `ruff check` retourne "All checks passed!" et que tous les tests passent avant de créer un commit.

**Ne jamais ajouter de ligne `Co-Authored-By` dans les messages de commit.**