# SDIFR — Surveillance et Détection Intelligente des Dérives de Firewall

Version 2 : backend **FastAPI** + frontend **React** (dashboard temps réel),
appliquant les pistes d'amélioration du rapport `ameliorations_projet_sdifr.pdf`.

```
sdifr/
├── backend/     API FastAPI + logique métier F1-F5 + ML + tests
├── frontend/    Dashboard React (Vite + Tailwind), SSE temps réel
└── docker-compose.yml
```

## Architecture (flux F1 → F5)

```mermaid
flowchart LR
    subgraph F1["F1 · Acquisition"]
        A1[connecteur_api.py /\ndemo_connector.py]
    end
    subgraph F2["F2 · Digital Twin"]
        A2[simulateur_twin.py]
    end
    subgraph F3a["F3a · Comparaison"]
        A3[moteur_comparaison.py]
    end
    subgraph F3b["F3b · Scoring ML"]
        A4[scoring_ml.py\nRandomForest]
    end
    subgraph F4["F4 · Alerte"]
        A5[gestionnaire_alertes.py]
    end
    subgraph F5["F5 · Remédiation"]
        A6[auto_remediation.py\ngarde-fous]
    end

    FW[(Firewall PAN-OS\nou mode démo)] --> A1
    A1 --> A3
    A1 -. snapshot .-> A2
    A2 -. what-if .-> A3
    A3 --> A4 --> A5
    A5 -->|CRITIQUE + règle ajoutée| A6
    A5 --> API[api_server.py\nFastAPI REST + SSE]
    API --> UI[Frontend React\nDashboard temps réel]
```

## Démarrage rapide

### Avec Docker (recommandé pour une démo)

```bash
cp backend/.env.example backend/.env   # SDIFR_DEMO_MODE=true par défaut
docker compose up --build
```

- Backend : http://localhost:8765
- Frontend : http://localhost:4173

### En local (développement)

```bash
# Backend
cd backend
pip install -r requirements.txt
python generer_dataset.py          # génère le dataset d'entraînement
python entrainer_modele.py         # entraîne le modèle ML (k-fold CV)
cp .env.example .env               # ajuste SDIFR_DEMO_MODE / PA_HOST / etc.
uvicorn api_server:app --reload --port 8765

# Frontend (autre terminal)
cd frontend
npm install
cp .env.example .env
npm run dev                        # http://localhost:5173
```

**Mode démo** (aucun firewall PAN-OS requis, pour une soutenance) : mets
`SDIFR_DEMO_MODE=true` dans `backend/.env`, ou clique "Lancer le mode démo"
sur l'écran d'accueil du frontend. Une dérive (accès RDP externe non
autorisé) apparaît après quelques secondes pour illustrer la détection.

## Tests

```bash
cd backend
pytest tests/ -v
```

87 tests couvrent désormais tous les modules F1-F5, y compris un test
d'intégration bout-en-bout (`test_integration_e2e.py`) qui rejoue le
flux complet acquisition → comparaison → scoring → alerte via l'API
réelle en mode démo.

Un pipeline CI (`.github/workflows/ci.yml`) lance cette suite + le build
du frontend à chaque push/PR.

## Ce qui a changé par rapport à la v1 (voir le PDF de pistes d'amélioration)

| # | Piste | Statut |
|---|-------|--------|
| §1 | Faille XSS du dashboard fait main | Résolue par construction : le rendu HTML côté serveur a disparu, le frontend React échappe nativement tout contenu dynamique |
| §1 | Renouvellement automatique de la clé API | `connecteur_api.py` détecte une clé expirée et se réauthentifie seule (1 retry) |
| §1 | Contrôle d'accès au dashboard | `security.py` : session par clé d'application (`SDIFR_API_KEY`), désactivée par défaut (outil local) |
| §2 | Circularité du ground truth | Toujours documentée explicitement (page "Modèle ML" du frontend + code) |
| §2 | Validation croisée k-fold | `entrainer_modele.py --folds N` (StratifiedKFold, défaut 5) |
| §2 | Historique de métriques | `models/metrics_history.json`, visualisé page "Modèle ML" |
| §2 | Encodage one-hot en option | `entrainer_modele.py --encoding onehot`, `scoring_ml.py` s'adapte automatiquement |
| §3 | Couverture de tests | +5 fichiers de tests (connecteur, remédiation, threat intel, twin, sécurité) + intégration bout-en-bout |
| §3 | CI | `.github/workflows/ci.yml` |
| §4 | Logging structuré | `logging_config.py`, rotation de fichiers |
| §4 | requirements.txt | `backend/requirements.txt` |
| §4 | Serveur HTTP fait main | Remplacé par FastAPI/Uvicorn |
| §4 | Temps réel sans polling | Server-Sent Events (`/api/stream`), avec repli polling automatique |
| §4 | Conteneurisation | `Dockerfile` (backend + frontend) + `docker-compose.yml` |
| §5 | Frontend React propre | Dashboard complet (`frontend/`) |
| §5 | Visualisations | Graphiques de répartition, timeline, dérive du modèle (recharts) |
| §5 | Diff visuel du twin | Rendu rouge/vert façon diff Git (`RuleDiff.jsx`) |
| §5 | Design system | Badges de sévérité cohérents, palette unifiée |
| §6 | Schéma d'architecture | Diagramme Mermaid ci-dessus |
| §6 | Mode démo | `demo_connector.py`, activable en un clic |
| §6 | Pistes d'évolution | RBAC multi-utilisateurs, multi-vendeurs, SIEM/SOAR : non implémentées (hors périmètre de cette itération), mentionnées ici pour mémoire |

## Sécurité — limites assumées

Ce projet reste un outil de lab/démonstration : l'authentification par
clé partagée n'est pas un système multi-utilisateurs avec RBAC, et
l'auto-remédiation (F5) est désactivée par défaut et ne s'applique
qu'aux règles **ajoutées** (jamais modifiées/supprimées), en dry-run
sauf action explicite. Voir `backend/auto_remediation.py` pour le détail
des garde-fous.
