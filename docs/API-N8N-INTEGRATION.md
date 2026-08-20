# CYBERAS Intelligence — Rapport d'intégration : APIs exposées & rôle de n8n

Ce document décrit **toutes les terminaisons (endpoints) ouvertes par le backend Quarkus**, ce que **n8n doit faire** pour automatiser les processus d'audit, et **l'enchaînement logique** entre les deux.

Principe directeur : **Quarkus est la source de vérité métier**. n8n ne décide rien : il **lance**, **orchestre**, **transforme**, **enrichit** et **notifie**. Aucune cible n'est jamais fournie par le frontend ni par n8n — le backend la résout depuis le périmètre autorisé de la mission.

---

## 1. Architecture d'exécution

```text
React/Vite ──JWT──▶ Quarkus REST API ──HMAC──▶ n8n ──▶ Nmap / Nessus / Wazuh / ZAP
     ▲                    │   ▲                            │
     │ SSE                │   └──── callbacks HMAC ────────┘
     └────────────────────┘
                          ├── PostgreSQL (missions, périmètre, actifs, scans, findings, risques, contrôles, remédiations)
                          ├── Redis / Kafka (événements de scan)
                          └── Prometheus ──▶ Grafana (métriques cyberas_*)
```

Chaîne métier implémentée :

```text
MISSION → PÉRIMÈTRE → ACTIFS → PLAN DE SCAN → n8n → OUTILS → CALLBACKS
→ NORMALISATION → CVE/CVSS/EPSS/KEV → RISQUE → ISO/NIST → CONSTAT
→ RECOMMANDATION → REMÉDIATION → RETEST → RAPPORT
```

---

## 2. Sécurité des APIs

| Élément | Mise en œuvre |
|---|---|
| Authentification utilisateur | JWT `Authorization: Bearer <token>`, secret via `CYBERAS_JWT_SECRET` (≥ 32 caractères, jamais en dur) |
| Mots de passe | PBKDF2-HMAC-SHA256, format `pbkdf2$iterations$salt$hash` |
| RBAC | `ADMIN`, `RSSI`, `AUDITOR`, `AUDITEE`, `VIEWER` — annotation `@Secured({Role...})` + `AuthenticationFilter` |
| Authentification machine (n8n) | HMAC SHA-256 : header `X-Cyberas-Signature: sha256=<hex>` sur `"<timestamp>.<body>"` + `X-Cyberas-Timestamp` |
| Anti-rejeu | Fenêtre de 5 minutes + cache des signatures déjà vues (rejet `REPLAY_DETECTED`) |
| Périmètre | `ScopeValidator` : IP, CIDR, hostname, domaine (+ sous-domaines), URL. Toute cible hors périmètre est refusée (403) |
| Intégration absente | Statut explicite `INTEGRATION_UNAVAILABLE` — **jamais** de résultat simulé |
| Traçabilité | `AuditEvent` sur chaque action sensible (création scan, périmètre, remédiation, rapport…) |

Format d'erreur uniforme :

```json
{ "message": "Cible 10.0.0.5 hors du périmètre autorisé de la mission", "code": "FORBIDDEN" }
```

---

## 3. APIs ouvertes (côté utilisateur / frontend)

### 3.1 Authentification (existant, sécurisé)

| Méthode | Endpoint | Rôles | Description |
|---|---|---|---|
| POST | `/api/auth/signup` | public | Création de compte (code de vérification email) |
| POST | `/api/auth/verify` | public | Vérification du code, activation du compte |
| POST | `/api/auth/login` | public | Retourne le JWT + rôle |

### 3.2 Missions, périmètre, actifs

| Méthode | Endpoint | Rôles | Description |
|---|---|---|---|
| GET | `/api/missions` | tous authentifiés | Liste des missions |
| POST | `/api/missions` | ADMIN, RSSI | Création (statut initial `DRAFT`) |
| GET | `/api/missions/{id}` | tous | Détail mission |
| PUT | `/api/missions/{id}` | ADMIN, RSSI | Mise à jour (dont cycle de vie `DRAFT → … → CLOSED`) |
| GET | `/api/missions/{id}/scope` | tous | Périmètre autorisé |
| POST | `/api/missions/{id}/scope` | ADMIN, RSSI | Ajout d'une entrée (`IP`, `CIDR`, `HOSTNAME`, `DOMAIN`, `URL`) |
| DELETE | `/api/missions/{id}/scope/{entryId}` | ADMIN, RSSI | Retrait d'une entrée |
| GET | `/api/missions/{id}/assets` | tous | Actifs (déclarés + découverts par scan) |
| POST | `/api/missions/{id}/assets` | ADMIN, RSSI, AUDITOR | Déclaration d'un actif |

`POST /api/missions/{id}/scope` — exemple :

```json
{ "kind": "CIDR", "value": "10.10.0.0/24", "authorized": true, "note": "DMZ autorisée" }
```

### 3.3 Scans

| Méthode | Endpoint | Rôles | Description |
|---|---|---|---|
| GET | `/api/scans/tools` | tous | Catalogue outils + profils + **disponibilité réelle** de chaque intégration |
| POST | `/api/scans` | ADMIN, RSSI, AUDITOR | Création + dispatch vers n8n |
| GET | `/api/scans?missionId=&status=` | tous | Liste filtrable |
| GET | `/api/scans/{id}` | tous | Statut, progression, outil, cible, durée, nb de findings |
| GET | `/api/scans/{id}/findings` | tous | Constatations du scan (sévérité, CVE, CVSS, risque) |
| POST | `/api/scans/{id}/cancel` | ADMIN, RSSI, AUDITOR | Annulation |
| GET | `/api/scans/{id}/compare/{previousId}` | tous | Comparaison de deux scans (`NEW`/`PERSISTENT`/`RESOLVED`/`CHANGED`) |
| GET | `/api/scans/stream?token=<jwt>` | tous | **SSE** temps réel des événements de scan |

`GET /api/scans/tools` — réponse :

```json
[
  { "tool": "NMAP", "name": "Nmap",
    "profiles": ["discovery","quick","full","service-version"],
    "assetTypes": ["SERVER","NETWORK","..."],
    "available": true, "unavailableReason": null },
  { "tool": "NESSUS", "name": "Nessus",
    "profiles": ["basic-network","web-app","compliance"],
    "available": false,
    "unavailableReason": "Intégration Nessus non configurée (NESSUS_URL / NESSUS_ACCESS_KEY / NESSUS_SECRET_KEY)" }
]
```

`POST /api/scans` — la **cible n'est jamais envoyée par le client** :

```json
{ "missionId": 12, "assetId": 340, "tool": "NMAP", "profile": "quick" }
```

Sept validations obligatoires, dans cet ordre :

1. utilisateur authentifié (401) ;
2. mission existante (404) ;
3. rôle autorisé + mission non clôturée (403 / 400) ;
4. actif appartenant à la mission (404) ;
5. cible de l'actif **dans le périmètre autorisé** (403) ;
6. outil compatible avec le type d'actif (400) ;
7. profil valide pour l'outil (400).

Puis : si l'intégration n'est pas configurée → statut `INTEGRATION_UNAVAILABLE` + raison ; sinon dispatch n8n → `DISPATCHED`.

Cycle de vie d'un scan :

```text
QUEUED → DISPATCHED → RUNNING → COMPLETED
                 ↘ FAILED   ↘ CANCELLED
QUEUED → INTEGRATION_UNAVAILABLE (aucun outil joignable, aucune simulation)
```

Événement SSE (`GET /api/scans/stream`) :

```json
{ "scanId": 91, "missionId": 12, "tool": "NMAP", "status": "RUNNING", "progress": 60, "timestamp": 1787243716000 }
```

### 3.4 Vues agrégées mission (alimentent les dashboards)

| Méthode | Endpoint | Contenu |
|---|---|---|
| GET | `/api/missions/{id}/scan-summary` | totaux, répartition par statut, par outil, findings par sévérité, actifs découverts |
| GET | `/api/missions/{id}/findings` | findings enrichis : sévérité, CVE, CWE, CVSS, EPSS, KEV, risque, actif, **contrôles ISO/NIST** |
| GET | `/api/missions/{id}/risks` | likelihood, impact, riskScore, riskLevel, priorityScore (tri décroissant) |
| GET | `/api/missions/{id}/controls` | conformité par contrôle (ISO 27001/27002, NIST CSF) et findings associés |
| GET | `/api/missions/{id}/report` | rapport consolidé : mission, périmètre, actifs, findings, risques, contrôles, constats, remédiations |

### 3.5 Remédiations

| Méthode | Endpoint | Rôles | Description |
|---|---|---|---|
| GET | `/api/remediations?missionId=&status=` | tous | Plan de remédiation |
| POST | `/api/remediations` | ADMIN, RSSI, AUDITOR, AUDITEE | Création (rattachée à un finding) |
| PUT | `/api/remediations/{id}` | idem | Avancement, preuve, passage en re-test |

Cycle : `OPEN → ASSIGNED → IN_PROGRESS → READY_FOR_RETEST → RETEST → STILL_VULNERABLE | RESOLVED`.
`READY_FOR_RETEST` déclenche la notification `RETEST_READY` et bascule le finding en `RETEST_PENDING` ; `RESOLVED` le passe en `REMEDIATED`.

### 3.6 Observabilité

| Endpoint | Description |
|---|---|
| `/q/health` | liveness/readiness |
| `/q/metrics` | métriques Prometheus `cyberas_*` |
| `/api/openapi`, `/api/docs` | spécification OpenAPI + Swagger UI |

Métriques exposées pour Grafana : `cyberas_scans_total`, `cyberas_scans_failed`, `cyberas_scan_duration`, `cyberas_findings_total`, `cyberas_findings_critical`, `cyberas_findings_high`, `cyberas_assets_total`, `cyberas_assets_unauthorized`, `cyberas_risk_score`, `cyberas_remediations_open`, `cyberas_remediations_overdue`.
Grafana ne contient **aucune** logique métier : il ne lit que ces métriques.

---

## 4. APIs réservées à n8n (callbacks)

Base : `/api/n8n/scans/{scanId}` — signature HMAC obligatoire sur chaque appel.

| Méthode | Endpoint | Rôle |
|---|---|---|
| POST | `/api/n8n/scans/{id}/status` | progression / statut intermédiaire |
| POST | `/api/n8n/scans/{id}/findings` | lot de constatations normalisées + actifs découverts |
| POST | `/api/n8n/scans/{id}/complete` | fin d'exécution (succès ou échec) |

En-têtes requis :

```http
X-Cyberas-Timestamp: 1787243716
X-Cyberas-Signature: sha256=<HMAC_SHA256(secret, "<timestamp>.<body>")>
Content-Type: application/json
```

`POST …/status` :

```json
{ "status": "RUNNING", "progress": 40, "message": "Scan Nmap en cours", "externalExecutionId": "n8n-8421" }
```

`POST …/findings` :

```json
{
  "tool": "NESSUS",
  "findings": [
    { "title": "OpenSSH 7.4 obsolète", "severity": "HIGH", "cvssScore": 7.5,
      "cvssVector": "CVSS:3.1/AV:N/AC:L/...", "cve": "CVE-2018-15473", "cwe": "CWE-200",
      "evidence": "banner: OpenSSH_7.4", "solution": "Mettre à jour OpenSSH",
      "port": 22, "protocol": "tcp", "pluginId": "112345",
      "ip": "10.10.0.12", "hostname": "srv-app-01" }
  ],
  "discoveredAssets": [
    { "ip": "10.10.0.44", "hostname": "srv-db-02", "operatingSystem": "Debian 12",
      "type": "SERVER", "openPorts": [22, 5432] }
  ]
}
```

Traitement backend automatique pour chaque finding : normalisation multi-outils → enrichissement CVE/EPSS/KEV (si activé) → **fingerprint déterministe** (dédoublonnage inter-scans) → calcul de risque → mapping ISO/NIST → notification si critique.
Les actifs découverts sont créés avec `authorized = (cible dans le périmètre)` : un actif hors périmètre est enregistré mais **jamais scannable**.

Réponse : `{ "ok": true, "created": 12, "updated": 3, "newAssets": 1 }`

`POST …/complete` :

```json
{ "status": "COMPLETED", "tool": "NMAP", "findingsCount": 12, "error": null }
```

Un scan complété **ne crée jamais** de constat d'audit validé : un `AuditFinding` reste `DRAFT` jusqu'à validation humaine par l'auditeur.

---

## 5. Ce que n8n doit faire — workflows

n8n reçoit un webhook par outil : `POST {N8N_BASE_URL}/webhook/cyberas-{tool}-scan` (`cyberas-nmap-scan`, `cyberas-nessus-scan`, `cyberas-wazuh-scan`, `cyberas-zap-scan`).

Payload envoyé par Quarkus (signé HMAC — n8n **doit** vérifier la signature) :

```json
{
  "scanId": 91, "missionId": 12, "tool": "NMAP", "profile": "quick",
  "target": "10.10.0.12",
  "asset": { "id": 340, "type": "SERVER", "hostname": "srv-app-01", "ip": "10.10.0.12",
             "criticality": 4, "environment": "prod" },
  "callbackBaseUrl": "https://api.cyberas.local/api/n8n/scans/91",
  "issuedAt": 1787243716000
}
```

### 5.1 Squelette commun à tout workflow de scan

```text
Webhook (POST /webhook/cyberas-<tool>-scan)
  → Vérifier X-Cyberas-Signature (HMAC du corps) ; sinon 401
  → POST {callbackBaseUrl}/status  { status: "RUNNING", progress: 10 }
  → Exécuter l'outil sur {target} selon {profile}   (jamais sur une autre cible)
  → Parser la sortie native (XML/JSON) → tableau RawFinding normalisé
  → POST {callbackBaseUrl}/findings { tool, findings, discoveredAssets }
  → POST {callbackBaseUrl}/complete { status: "COMPLETED", findingsCount }
  → En cas d'erreur : POST {callbackBaseUrl}/complete { status: "FAILED", error }
```

### 5.2 Workflows attendus (`n8n/workflows/`)

| Fichier | Déclencheur | Ce que n8n fait | Endpoints appelés |
|---|---|---|---|
| `01-nmap-discovery.json` | Webhook `cyberas-nmap-scan` | `nmap` selon profil (`discovery` = `-sn`, `quick` = `-F`, `service-version` = `-sV`, `full` = `-p-`) sur la cible fournie ; parse XML ; ports ouverts → findings INFO/LOW ; hôtes vivants → `discoveredAssets` | `/status`, `/findings`, `/complete` |
| `02-nessus-vulnerability.json` | Webhook `cyberas-nessus-scan` | API Nessus : créer un scan sur la cible, lancer, **poller** l'état (progression relayée), récupérer le rapport, mapper plugins → findings (CVE, CVSS, solution, port) | `/status` (polling), `/findings`, `/complete` |
| `03-wazuh-security-monitoring.json` | Webhook `cyberas-wazuh-scan` | API Wazuh : santé des agents, alertes, `vulnerability-detector` de l'agent correspondant à la cible ; alertes → findings ; inventaire → `discoveredAssets` | `/status`, `/findings`, `/complete` |
| `04-zap-web-api.json` | Webhook `cyberas-zap-scan` | API OWASP ZAP : `passive` / `baseline` / `active-api` sur l'URL cible, polling, alertes → findings (CWE, WASC, URL, paramètre, evidence) | `/status`, `/findings`, `/complete` |
| `05-enrichment-cve.json` | Webhook ou cron | Pour les CVE sans métadonnées : NVD (CVSS/vecteur), EPSS (probabilité d'exploitation), CISA KEV (exploitation active) ; renvoi en lot | `/findings` (mise à jour par fingerprint) |
| `06-risk-mapping.json` | Cron / après scan | Ne calcule rien : déclenche la relecture des risques et contrôles, publie les écarts vers les canaux de reporting | `GET /api/missions/{id}/risks`, `GET /api/missions/{id}/controls` |
| `07-notification.json` | Webhook interne / cron | Route les événements (finding critique, scan échoué, nouvel actif, remédiation en retard) vers email / Slack / webhook ; Slack **optionnel** | `GET /api/missions/{id}/scan-summary` |
| `08-reporting.json` | Cron (fin de mission) | Récupère le rapport consolidé, génère le livrable (PDF/HTML) et le distribue | `GET /api/missions/{id}/report` |
| `09-scheduled-rescan.json` | Cron | Re-scan périodique / re-test après remédiation : ne choisit **pas** la cible, il crée un scan via l'API (validations backend appliquées) puis compare | `POST /api/scans`, `GET /api/scans/{id}/compare/{previousId}`, `PUT /api/remediations/{id}` |

Règles imposées à n8n :

1. **Ne jamais** scanner une cible absente du payload reçu de Quarkus.
2. **Toujours** vérifier la signature HMAC entrante et signer les callbacks sortants.
3. **Ne jamais** inventer de résultat : si l'outil est injoignable → `complete` avec `status: "FAILED"` et l'erreur réelle.
4. **Ne pas** écrire en base : uniquement via les callbacks.
5. Normaliser côté n8n uniquement la *forme* (RawFinding) ; la sémantique (sévérité finale, risque, conformité) reste calculée par Quarkus.

---

## 6. Enchaînement logique complet (flux nominal)

```text
1. RSSI crée la mission                POST /api/missions
2. RSSI déclare le périmètre           POST /api/missions/{id}/scope
3. Actifs déclarés (ou découverts)      POST /api/missions/{id}/assets
4. Auditeur consulte les outils         GET  /api/scans/tools
5. Auditeur lance un scan               POST /api/scans            (7 validations)
6. Quarkus dispatche vers n8n           POST {n8n}/webhook/cyberas-nmap-scan  (HMAC)
7. n8n exécute l'outil                  nmap/nessus/wazuh/zap
8. n8n renvoie la progression           POST /api/n8n/scans/{id}/status
   → frontend mis à jour en direct      GET  /api/scans/stream (SSE)
9. n8n renvoie les constatations        POST /api/n8n/scans/{id}/findings
   → normalisation + fingerprint
   → enrichissement CVE/EPSS/KEV
   → risque (likelihood × impact, priorityScore)
   → mapping ISO 27001/27002 + NIST CSF
10. n8n clôture l'exécution             POST /api/n8n/scans/{id}/complete
11. Auditeur qualifie le constat        AuditFinding: DRAFT → CONFIRMED/VALIDATED (humain)
12. Plan de remédiation                 POST /api/remediations
13. Audité met à jour / demande retest  PUT  /api/remediations/{id}  (READY_FOR_RETEST)
14. Re-scan et comparaison              POST /api/scans + GET /api/scans/{id}/compare/{previousId}
15. Rapport final                       GET  /api/missions/{id}/report
```

---

## 7. Variables d'environnement

| Variable | Effet si absente |
|---|---|
| `CYBERAS_JWT_SECRET` | démarrage refusé en production (aucun secret par défaut) |
| `CYBERAS_N8N_CALLBACK_SECRET` | callbacks n8n refusés (503 `CALLBACK_SECRET_MISSING`) |
| `DATABASE_URL`, `DATABASE_USERNAME`, `DATABASE_PASSWORD` | valeurs locales par défaut |
| `N8N_BASE_URL`, `N8N_API_KEY` | tous les outils passent en `INTEGRATION_UNAVAILABLE` |
| `CYBERAS_PUBLIC_URL` | `callbackBaseUrl` incorrect si le backend n'est pas sur `localhost:8080` |
| `NESSUS_URL`, `NESSUS_ACCESS_KEY`, `NESSUS_SECRET_KEY` | Nessus indisponible (raison explicite dans `/api/scans/tools`) |
| `WAZUH_URL`, `WAZUH_USERNAME`, `WAZUH_PASSWORD` | Wazuh indisponible |
| `ZAP_URL`, `ZAP_API_KEY` | ZAP indisponible |
| `CYBERAS_ENRICHMENT_ENABLED`, `NVD_API_KEY` | enrichissement CVE/EPSS/KEV désactivé (données outils conservées telles quelles) |
| `CYBERAS_EMAIL_*`, `SLACK_WEBHOOK_URL`, `CYBERAS_NOTIFY_WEBHOOK_URL` | notifications in-app uniquement |
| `GRAFANA_URL`, `GRAFANA_API_KEY` | dashboards non provisionnés (métriques toujours exposées) |

---

## 8. État d'avancement et limites assumées

Implémenté et compilé (backend) :
- modèle métier persistant complet (mission, périmètre, actifs, scans, findings, risques, contrôles, constats, remédiations, notifications, audit trail) ;
- sécurité JWT/RBAC/PBKDF2, HMAC + anti-rejeu ;
- endpoints des sections 3 et 4 ci-dessus ;
- normalisation, risque, mapping ISO/NIST (données de référence amorcées au démarrage), comparaison de scans, métriques Prometheus.

Non encore terminé (travail en cours sur la même PR) :
- fichiers JSON des 9 workflows n8n (spécification arrêtée dans la section 5) ;
- remplacement des données statiques du frontend par les APIs ci-dessus (`AgentsIaPage` sur `POST /api/scans` + SSE) ;
- `docker-compose.yml` étendu (n8n, Grafana) et `.env.example` ;
- tests automatisés backend/frontend.

Limites externes : Nessus (licence) et Wazuh (infrastructure) ne peuvent pas être exécutés dans cet environnement ; ils restent pilotés par API externe et signalés `unavailable` tant que non configurés — aucun résultat n'est simulé.
