# OSEye — Description du Projet

**Version:** 1.1<br>
**Date:** 2026-12-02<br>
**Classification:** Confidentiel — usage interne

---

## Vue d'ensemble

**OSEye** est une plateforme EDR (Endpoint Detection and Response) / SIEM (Security Information and Event Management) open-core conçue en priorité pour Linux, avec des agents Windows et macOS expérimentaux. Elle vise à égaler les solutions commerciales (CrowdStrike, SentinelOne, Wazuh) tout en restant légère, modulaire, extensible et accessible.

### Mission

Fournir une solution de détection, d'analyse comportementale et de réponse aux incidents qui :
- Collecte les événements système en temps réel à la source (kernel, logs, réseau)
- Détecte les menaces via des règles MITRE ATT&CK et du machine learning
- Corrèle les événements pour reconstruire les chaînes d'attaque
- Prend des décisions autonomes (alertes, blocages, isolement)
- Offre une interface web intuitive pour l'investigation forensique

### Statut actuel

**Version 0.3.0-alpha.2** — pré-release (19 août 2026) :
- Phases 1 à 10 complètes : ingestion, stockage, détection, ML, TI, corrélation, décisions, réponse, forensics, policy et plugins
- Agent Linux complet avec les 9 collecteurs, packaging `.deb` / `.rpm` et déploiement distribué
- Serveur Python avec API REST + gRPC, dashboard React et 12 profils de surveillance
- 791 tests Python collectés, 221 tests Go et 85 tests UI — CI Linux verte
- Communication agent↔serveur sécurisée (mTLS, signatures Ed25519, journal BLAKE3)

**État du support :** Linux est la plateforme supportée. Les agents Windows et macOS sont expérimentaux et leur finalisation est reportée, sans date planifiée pour le moment. Android, iOS et FreeBSD restent au stade de projet.

---

## Objectifs techniques

### Cibles de performance

| Métrique | Cible | Justification |
|----------|-------|---------------|
| **CPU agent** | < 2% | Ne pas impacter les applications métier |
| **Mémoire agent** | < 150 MB | Déployable sur VMs contraintes |
| **Latence détection** | < 500 ms | De l'événement kernel à l'alerte |
| **Débit** | > 100k events/s | Clusters haute charge (CI/CD, HPC) |
| **Faux positifs** | < 5% | Éviter la fatigue d'alerte des SOC |
| **Couverture tests** | > 80% | Fiabilité production |

### Compatibilité

- **Linux** : RHEL 8+, Ubuntu 20.04+, Debian 11+, SUSE SLES 15+ (kernel 5.10+ pour eBPF) — **supporté**
- **Windows** : Server 2019+, 10/11 — **expérimental, non supporté, finalisation reportée**
- **macOS** : 12 Monterey+ — **expérimental, EndpointSecurity encore au stade de stub, finalisation reportée**
- **Android / iOS / FreeBSD** : planifié, non implémenté
- **Architectures** : amd64, arm64 (builds Linux)

---

## Architecture fonctionnelle

### Composants principaux

```
┌─────────────────────────────────────────────────────────────┐
│                        OSEye Agent                          │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Platform Drivers (eBPF, auditd, ETW, EndpointSec)  │   │
│  └────────────────┬─────────────────────────────────────┘   │
│                   │ RawEvent                                │
│  ┌────────────────▼─────────────────────────────────────┐   │
│  │  Normalizer → UniversalEvent (Protobuf)             │   │
│  └────────────────┬─────────────────────────────────────┘   │
│                   │                                         │
│  ┌────────────────▼─────────────────────────────────────┐   │
│  │  Enricher (hash, size, user lookup, geo)            │   │
│  └────────────────┬─────────────────────────────────────┘   │
│                   │                                         │
│  ┌────────────────▼─────────────────────────────────────┐   │
│  │  Hash Chain + Tamper Detection                       │   │
│  └────────────────┬─────────────────────────────────────┘   │
│                   │ gRPC/mTLS                               │
└───────────────────┼─────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────┐
│                      OSEye Server                           │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  gRPC Ingestion Service (auth, rate limit)          │   │
│  └────────────────┬─────────────────────────────────────┘   │
│                   │                                         │
│  ┌────────────────▼─────────────────────────────────────┐   │
│  │  Event Bus (Redis Streams / Kafka)                  │   │
│  └────┬───────────┬───────────┬───────────┬─────────────┘   │
│       │           │           │           │                 │
│   ┌───▼────┐  ┌──▼─────┐ ┌───▼─────┐ ┌───▼──────┐          │
│   │  Rule  │  │   ML   │ │  Threat │ │Correlation│          │
│   │ Engine │  │ Engine │ │  Intel  │ │  Engine   │          │
│   └───┬────┘  └──┬─────┘ └───┬─────┘ └───┬──────┘          │
│       │          │           │           │                 │
│       └──────────┴───────────┴───────────┘                 │
│                   │                                         │
│  ┌────────────────▼─────────────────────────────────────┐   │
│  │  Decision Engine (8 décisions, matrice risque)      │   │
│  └────────────────┬─────────────────────────────────────┘   │
│                   │                                         │
│  ┌────────────────▼─────────────────────────────────────┐   │
│  │  Storage (ClickHouse + PostgreSQL)                  │   │
│  └──────────────────────────────────────────────────────┘   │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  FastAPI REST + WebSocket                           │   │
│  └────────────────┬─────────────────────────────────────┘   │
└───────────────────┼─────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────────────────────┐
│                        OSEye UI                             │
│  Dashboard · Timeline · Alerts · Cases · Reports · Plugins  │
└─────────────────────────────────────────────────────────────┘
```

### Collecteurs (9 sources Linux)

1. **eBPF** — Hooks kernel (syscalls, TCP, DNS) sans overhead
2. **auditd** — Audit framework Linux (syscalls, fichiers sensibles)
3. **fanotify** — Surveillance fichiers temps réel (accès, modification)
4. **inotify** — Surveillance répertoires (create, delete, move)
5. **procfs** — Snapshot processus (/proc scan périodique)
6. **netlink** — Événements kernel réseau (connexions, interfaces)
7. **journald** — Logs systemd centralisés
8. **udev** — Périphériques USB/HID branchés/débranchés
9. **syslog** — Logs applicatifs traditionnels

**Windows (expérimental)** : ETW via `Get-WinEvent` (polling), Event Log, Registry, toolhelp32, fswatch, winnetstat. Les providers noyau temps réel, Sysmon et WMI ne sont pas encore implémentés.

**macOS (expérimental)** : EndpointSecurity (stub sans événements), ps, kqueue, Unified Logging, darwinnet. L'intégration EndpointSecurity complète (CGO + entitlement Apple + notarisation) reste à faire.

---

## Moteurs de détection

### 1. Rule Engine (détection statique)

- **45 règles YAML** couvrant MITRE ATT&CK :
  - Credential Access (shadow file, hashdump, keychain)
  - Privilege Escalation (sudo abuse, SUID binaries)
  - Persistence (cron, systemd services, startup items)
  - Defense Evasion (log clearing, rootkits)
  - Lateral Movement (SSH brute-force, RDP)
- **Hot-reload** sans redémarrage
- **Timeframes** : détection de patterns temporels (5 failed SSH en 60s)
- **Sévérité** : LOW, MEDIUM, HIGH, CRITICAL
- **Actions** : LOG, ALERT, BLOCK, ISOLATE

### 2. ML Engine (détection comportementale)

- **Baseline comportemental par entité** :
  - Utilisateur (commandes habituelles, horaires, IPs sources)
  - Processus (parents normaux, fichiers accédés, réseau)
  - Hôte (charge CPU/réseau, processus démarrés)
- **Algorithmes** :
  - `IsolationForest` online (River) pour détection d'anomalies
  - Classifier MITRE ATT&CK (phases : Recon → Exploit → Lateral → Exfil)
- **Features** : 23 dimensions (CPU, network bytes, rare commands, rare IPs, time-of-day, ...)
- **Retraining** : incrémental toutes les 24h (pas de batch lourd)

### 3. Threat Intelligence

- **Enrichissement IP/domaine/hash** via APIs externes :
  - AbuseIPDB (réputation IP)
  - VirusTotal (hash fichiers)
  - MISP (IOCs partagés)
  - STIX/TAXII (standards CTI) — prévu, non implémenté
- **Cache local Redis** (TTL 7 jours) pour limiter les requêtes API
- **Score agrégé** : CLEAN, SUSPICIOUS, MALICIOUS

### 4. Correlation Engine

- **Reconstruction de chaînes d'attaque** :
  - Process tree (parent → enfant)
  - File access chain (qui a modifié quoi)
  - Network flow (IP source → dest, ports)
- **Graphes temporels** : timeline unifiée multi-events
- **Hypothèses d'incidents** : cluster d'événements anormaux groupés

---

## Decision Engine (nouveau dans v4)

### 8 types de décisions autonomes

| Décision | Description | Exemple |
|----------|-------------|---------|
| **LOG** | Enregistrer sans alerter | Commande shell standard |
| **ALERT** | Notifier SOC | SSH brute-force détecté |
| **BLOCK_PROCESS** | Kill le processus | Cryptominer lancé |
| **BLOCK_NETWORK** | Bloquer IP via iptables/nftables | C2 callback détecté |
| **ISOLATE_HOST** | Couper réseau (firewall) | Ransomware actif |
| **QUARANTINE_FILE** | Déplacer fichier en zone isolée | Malware téléchargé |
| **TRIGGER_FORENSIC** | Snapshot disque/mémoire | Incident critique |
| **INVOKE_PLUGIN** | Exécuter plugin custom | Remédiation automatique |

### Matrice de décision

Combinaison de :
- **Sévérité règle** : LOW/MEDIUM/HIGH/CRITICAL
- **Score TI** : CLEAN/SUSPICIOUS/MALICIOUS
- **Score ML** : anomalie_score [0-1]
- **Contexte** : criticité hôte (prod/dev), horaire (working hours), user privilege

**Exemple** :
```
IF severity=CRITICAL AND ti_score=MALICIOUS AND host_criticality=PROD
  THEN decision=ISOLATE_HOST + TRIGGER_FORENSIC
ELSE IF severity=HIGH AND ml_anomaly_score > 0.8
  THEN decision=ALERT + BLOCK_PROCESS
```

### Journal de décisions immutable

- **Hash chain** : chaque décision référence le hash de la précédente
- **Signatures Ed25519** : intégrité prouvée en cas d'audit légal
- **Exports** : PDF, MISP, TheHive

---

## Plugin SDK (extensibilité)

### Caractéristiques

- **Langage** : Python 3.12+ (sandboxé via `RestrictedPython`)
- **Cycle de vie** :
  1. Développement : template SDK fourni
  2. Signature : `ed25519` keypair (privée gardée secrète)
  3. Upload : UI OSEye ou API REST
  4. Validation : vérification signature avant exécution
  5. Activation : règles peuvent invoquer le plugin
- **API disponible** :
  - `context.event` : événement courant
  - `context.get_related_events(time_window)` : contexte temporel
  - `context.execute(command)` : remédiation (sandboxée)
  - `context.notify(channel, message)` : alertes Slack/email

### Cas d'usage

- **Auto-remediation** : kill processus + delete fichiers malveillants
- **Enrichissement custom** : lookup interne d'asset (CMDB)
- **Notification** : webhook vers SOAR (TheHive, Cortex)
- **Forensics** : dump mémoire processus suspect

---

## Forensics & Case Management

### Cas d'investigation

- **Création manuelle** ou **automatique** (règle → case)
- **Custody log** : toute action sur un cas est tracée (qui, quand, quoi)
- **Evidence attachée** :
  - Événements liés (filtres sauvegardés)
  - Fichiers récupérés (binaires suspects)
  - Dumps mémoire/disque
  - Logs externes

### Exports conformes

- **PDF** : rapport exécutif avec timeline, IOCs, décisions
- **MISP** : publication d'IOCs vers communauté
- **TheHive/Cortex** : intégration SOAR
- **STIX 2.1** : standard CTI interopérable — ingestion prévue, non implémentée

---

## Déploiement

### Modes supportés

| Mode | Cible | Déploiement |
|------|-------|-------------|
| **Dev/test** | Laptop, VM | SQLite + Redis in-memory |
| **Standalone** | Serveur unique | PostgreSQL + Redis Streams |
| **Clustered** | 3-5 nœuds | PostgreSQL HA + Kafka |
| **Scale-out** | > 100 agents | ClickHouse + Kafka multi-brokers |
| **Kubernetes** | Cloud-native | Helm chart + StatefulSets |

### Packages disponibles

- **Linux** : `.deb` (Debian/Ubuntu), `.rpm` (RHEL/CentOS/Fedora), archives `.tar.gz`
- **Docker** : images agent, serveur et UI
- **Kubernetes** : déploiement via manifestes Helm fournis
- **Windows** : `.msi` / `.exe` — **non disponibles**, finalisation reportée
- **macOS** : `.pkg` / `.dmg` — **non disponibles**, finalisation reportée

### Automation

- **Ansible** : playbook fourni (`infra/ansible/`)
- **Terraform** : modules AWS/GCP/Azure (`infra/terraform/`)
- **Puppet/Chef** : manifests fournis

---

## Sécurité

### Principe "Secure by Design"

1. **Authentification mutuelle** : agent ↔ server via mTLS (certificats client)
2. **Chiffrement end-to-end** : gRPC/TLS 1.3, cipher suites modernes
3. **Intégrité événements** : hash chain BLAKE3 + signatures Ed25519
4. **Secrets management** : HashiCorp Vault en production
5. **RBAC** : 4 rôles (Admin, Analyst, Viewer, Plugin Developer)
6. **Audit log** : toute action admin tracée (immutable)
7. **Plugin sandbox** : `RestrictedPython`, pas d'accès filesystem/network direct

### Conformité

- **RGPD** : anonymisation PII possible (regex sur champs sensibles)
- **ISO 27001** : logs d'audit centralisés, custody chain
- **SOC 2 Type II** : métriques SLA, disponibilité >99.5%

---

## Observabilité (plateforme elle-même)

### Métriques exposées

- **Prometheus** : `/metrics` endpoint sur server
  - `oseye_events_ingested_total` (counter)
  - `oseye_rules_evaluated_duration_seconds` (histogram)
  - `oseye_alerts_generated_total` (counter par severity)
  - `oseye_decisions_taken_total` (counter par type)
- **Grafana** : dashboards pré-configurés fournis

### Logs structurés

- **Format** : JSON avec champs standard (timestamp, level, service, event_id, ...)
- **Sortie** : stdout (capturé par systemd/Docker), ou syslog, ou fichier
- **Niveaux** : DEBUG (dev), INFO (prod), WARN, ERROR, CRITICAL

### Tracing distribué (roadmap Phase 11)

- **OpenTelemetry** : span par événement (agent → server → engines → storage)
- **Jaeger** : visualisation latence end-to-end

---

## Modèle économique (open-core)

### Open Source (Apache 2.0)

- **Core engine** : collecteurs, rule engine, API, storage, UI basique
- **Règles MITRE** : 45 règles baseline
- **Documentation** : complète, publique
- **Communauté** : GitHub, Discord, forums

### Enterprise (licence commerciale)

- **ML avancé** : deep learning (transformers pour NLP sur logs)
- **TI premium** : feeds commerciaux supplémentaires
- **Plugin marketplace** : plugins certifiés payants
- **Support SLA** : 24/7, hotline, onboarding
- **Formations** : certifications SOC analyst, threat hunter
- **Features** : multi-tenancy, SAML/SSO, audit report generator

---

## Roadmap

### Réalisé (2026)

- **Phases 1 à 10** : pipeline complet, détection, ML, TI, corrélation, décisions, réponse, forensics, policy et plugins
- **0.3.0-alpha.2** : architecture distribuée, agents multi-plateformes expérimentaux, packaging Linux et refonte UI
- **CI self-hosted** : 6 jobs verts sur Linux (Go, Python, TypeScript, builds amd64/arm64)

### Priorités immédiates

- Stabilisation et durcissement du cœur Linux
- Réduction de la dette documentaire et des écarts roadmap/code
- Fiabilisation de la chaîne de release
- Corrections de bugs et qualité des tests

### Reporté / non planifié pour le moment

- **Windows / macOS** : agents expérimentaux, finalisation reportée sans date
- **EndpointSecurity macOS** : implémentation complète CGO + entitlement + notarisation
- **ETW temps réel Windows** : providers Kernel-Process / Kernel-Network
- **CI cross-platform** : runners Windows/macOS dédiés
- **STIX/TAXII** : ingestion de feeds et bundles
- **Packaging Windows/macOS** : MSI, NSIS, PKG, DMG
- **Android / iOS / FreeBSD** : support plateforme

### 2027+ (vision)

- **Cloud SaaS** : OSEye Cloud (agents → cloud-hosted server)
- **Managed agents** : agent as a service (pas d'install local)
- **AI Threat Hunter** : LLM pour investigation automatique (GPT-4 fine-tuned)
- **Deception tech** : honeypots intégrés
- **Zero-trust integration** : push verdicts vers firewalls (Palo Alto, Fortinet)

---

## Références

| Document | Description |
|----------|-------------|
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | Guide de déploiement production — Docker, PKI, secrets, scaling |
| [`AGENT_CLI.md`](AGENT_CLI.md) | Guide CLI agent — enrollment, configuration |
| [`SERVER_CLI.md`](SERVER_CLI.md) | Guide CLI serveur — init, setup, validation |
| [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) | Dépannage — problèmes courants et solutions |
| [`SECURITY.md`](../SECURITY.md) | Politique de sécurité |
| [`CHANGELOG.md`](../CHANGELOG.md) | Historique des versions |

---

**Auteur :** @virus-one<br>
**Dernière mise à jour :** 2026-12-02<br>
**Statut :** Vivant — mis à jour à chaque phase
