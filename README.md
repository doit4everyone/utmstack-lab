# 🛡️ UTMStack Lab : guide et procédures de déploiement

**UTMStack v11.4.11 Community Edition**  
*Environnement de lab, consultant IT indépendant, Suisse 🇨🇭*

[![GitHub Pages](https://img.shields.io/badge/GitHub%20Pages-Disponible-brightgreen)](https://doit4everyone.github.io/utmstack-lab/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 📖 Documentation en ligne

👉 **[Accéder à la documentation complète](https://doit4everyone.github.io/utmstack-lab/)**

🇬🇧 *English version: coming soon*

> ⚠️ **État de la documentation (27 décembre 2026).** Le lab tourne en **v11.4.11** depuis le 22 décembre 2026, avec des mises à jour appliquées à la main ([chapitre 01, section 12](docs/01-installation.md#12-mettre-à-jour-utmstack-à-la-main)). La v11.3.0 a remplacé les champs `log.*` par `event.*` : les règles de corrélation écrites pour v11.2 ne se déclenchent plus. La [bibliothèque de règles](rules/) et le [chapitre 11](docs/11-correlations-yaml.md) sont migrés. Les chapitres 01 à 05, 07, 11 et 12 décrivent l'état actuel ; les chapitres 06 (SOC AI), 08 et 10 contiennent encore des constats faits en v11.2, signalés comme tels. L'état complet pour v11.2 reste dans la release [`v11.2-final`](https://github.com/doit4everyone/utmstack-lab/releases/tag/v11.2-final).

---

## 🗂️ Contenu

| Guide | Description |
|-------|-------------|
| [00 : À qui s'adresse ce lab](docs/00-public.md) | Publics visés, et ce que ce lab n'est pas |
| [01 : Installation et architecture](docs/01-installation.md) | Installation VMware, bug DHCP critique, optimisations lab, mise à jour manuelle d'UTMStack |
| [02 : Intégration Suricata](docs/02-suricata.md) | Pipeline OPNsense → UTMStack port 7019, syslog-ng, cartes VMXNET3 et mémoire pour le mode IPS, clé abuse.ch |
| [03 : Intégration CrowdSec](docs/03-crowdsec.md) | Décisions CrowdSec → UTMStack, whitelist Azure/Cloudflare + réseaux internes |
| [04 : Dashboards](docs/04-dashboards.md) | Visualisations Suricata & CrowdSec dans UTMStack |
| [05 : SOAR et automatisation](docs/05-soar.md) | Réponse automatique aux incidents via playbooks UTMStack, bannissement prolongé des récidivistes, liste d'exclusion du renseignement sur les menaces |
| [06 : SOC AI](docs/06-soc-ai.md) | Analyse automatique des alertes : architecture backend, limites du prompt natif |
| [07 : Règles Suricata avancées](docs/07-custom-rules.md) | suricata-update, NF Rules networkforensic.dk, IPS drop mode, CINS, règle custom DVR/IoT, redémarrage nocturne unique et chien de garde |
| [08 : Audit NTLM et migration Kerberos](docs/08-ntlm-audit.md) | WEF, GPO, Intune, dashboard SIEM, roadmap Phase 1→3, Server 2025 |
| [09 : Pipeline SOC augmenté par IA locale](docs/09-pipeline-llm.md) | Ollama + n8n, tri déterministe, threat intelligence, comparatif LLM, [guide de déploiement](docs/09-pipeline-llm-deploiement.md) |
| [10 : Intégrations agents et sources de logs](docs/10-integrations-agents.md) | Agents Windows/Linux, M365, Azure Event Hub, SOC AI natif |
| [10b : Sysmon, déploiement et configuration](docs/10-sysmon.md) | Sysmon v15.21, méthode registre ANSSI, WEF self-subscription → UTMStack |
| [11 : Règles de corrélation YAML](docs/11-correlations-yaml.md) | Migration v11.3.0, 57 règles personnalisées (séries W, WD, S, L, M, A, règles du SOAR et clones de règles natives), 39 techniques MITRE ATT&CK |
| [12 : Scanners Internet](docs/12-scanners-internet.md) | Couverture des règles NF mesurée, règles locales Modat, BinaryEdge, Censys et Group-IB, blocage au pare-feu, tableau de bord « Scanners Internet » |
| [13 : Et pour une PME à petit budget ?](docs/13-pme-petit-budget.md) | Blocage des scanners sur six pare-feu propriétaires, priorités concrètes pour une PME sans SIEM |
| [14 : Q-Feeds](docs/14-qfeeds.md) | Plugin Q-Feeds sur OPNsense, blocage des connexions du LAN vers les adresses malveillantes connues, journal du pare-feu dans UTMStack, règle de corrélation et test sans risque |

| Annexe | Description |
|--------|-------------|
| [Checklist Migration OPNsense 26.1](docs/06-migration-checklist.md) | Points de vigilance après la migration OPNsense 25.7 → 26.1 |
| [Réduction du bruit : règles de corrélation](docs/correlation-rules-tuning.md) | Alert fatigue, diagnostic OpenSearch/PostgreSQL, automatisation post-restart |
| [Bibliothèque de règles personnalisées](rules/) | 57 règles YAML pour v11.3.0 et suivantes, avec leur statut de validation, et les règles retirées |
| [Scripts](scripts/) | SOAR, redémarrage nocturne de Suricata, chien de garde, règles NF, Modat et BinaryEdge, redémarrage du backend : rôle, machine et planification de chacun |
| [Configurations OPNsense](configs/opnsense/) | Hook de démarrage `98-soar-ban`, tâches cron |
| [Workflows Pipeline IA](scripts/) | JSON n8n, scripts heartbeat systemd (le Modelfile est dans le guide de déploiement du chapitre 09) |
| [Scripts WEF NTLM](scripts/) | Deploy-WEF-NTLM-GPO.ps1, Intune, Detect, ntlm-subscription.xml |
| [Configurations Sysmon](configs/sysmon/) | sysmon-workstation.xml, sysmon-dc.xml, sysmon-wef-subscription.xml, schéma 4.91 |

---

## 🎯 Règles de corrélation YAML custom

57 règles pour UTMStack v11.3.0 et suivantes, organisées par source de logs. 37 sont validées par un test ou un cas réel, 3 en passif ; 5 ne sont pas testables dans le lab ; les 12 règles Azure sont réécrites mais pas encore revalidées. Le statut de chaque règle est dans le [README de la bibliothèque](rules/README.md).

| Série | Dossier | Règles | Techniques MITRE |
|-------|---------|--------|-----------------|
| W : Windows natif | [rules/windows/](rules/windows/) | W1, W3→W7, S5b, clone PowerShell | Verrouillage, Pass-the-Hash, Kerberoasting, tâches planifiées, services suspects, clés Run, PowerShell suspect |
| WD : Windows Defender | [rules/windows-defender/](rules/windows-defender/) | WD1→WD5 | Détection malware, tamper protection, exclusions |
| S : Sysmon via WEF | [rules/sysmon/](rules/sysmon/) | S1→S5 | LOLBAS, accès LSASS, named pipes C2, NTDS, Run keys |
| L : Linux auditd | [rules/linux/](rules/linux/) | L1→L2 | Brute force SSH, sudo |
| M : Microsoft 365/Entra ID | [rules/microsoft-365/](rules/microsoft-365/) | Brute Force, Password Spray, Impossible Travel, Mailbox Activity, M2, M6→M8, M10, M12, M14 | Force brute, pays inhabituel, vol de session, consentement OAuth, audit, étiquetage Purview, accès conditionnel |
| A : Azure Activity Log | [rules/azure/](rules/azure/) | A1→A11 (non revalidées) | Attribution de rôle, Key Vault, verrous de ressources, destruction bloquée |
| Suricata et SOAR | [rules/suricata/](rules/suricata/), [rules/soar/](rules/soar/), [rules/opnsense/](rules/opnsense/) | Clones 875, 876, 525 et 530, déclencheurs des flows 5001 et 5002, connexions sortantes, SOC Watchdog, SOAR en échec, Q-Feeds | Attaques entrantes, scans, tunnels, poste interne vers une adresse signalée, service de sécurité arrêté |
| Supervision | [rules/pipeline/](rules/pipeline/) | Heartbeat | Supervision du pipeline SOC |

→ [README détaillé de la bibliothèque](rules/README.md)

---

## 🖥️ Environnement de lab

| Composant | Détail |
|-----------|--------|
| **SIEM** | UTMStack v11.4.11 Community Edition |
| **Hôte** | HP Elite Tower 800 G9, i7-14700, 64 GB RAM |
| **Hyperviseur** | VMware Workstation |
| **Firewall / IDS** | OPNsense 26.7.11 + Suricata 8.0.9 |
| **OS SIEM** | Ubuntu 24.04 LTS (10.100.1.150) |
| **Active Directory** | Windows Server 2025, topologie multi-sites (2 DC, 2 sites AD) |
| **Agents Windows** | DC01-MAIN-SITE, DC01-RM, gest-srv, un poste géré par Intune (Win 11 24H2), WIN11-AD-TESTS (Win 11 24H2) |
| **Agent Linux** | docker-services (Ubuntu 26.04) : n8n, Qdrant, Open WebUI, SearXNG |
| **Microsoft 365** | Entra ID P1, MDE Plan 1 |
| **Azure** | Event Hub et Event Grid : Activity Log et Resource Events (intégration désactivée pour raison de coût) |

---

## 🔩 Stack technique

- **IDS** : Suricata 8.0.9 sur OPNsense, Emerging Threats Open, NF Rules et règles custom
- **HIDS** : CrowdSec et bouncer OPNsense, blocage en temps réel, whitelist étendue
- **SOAR** : UTMStack Incident Response + SSH → CrowdSec, bannissement de 24 h, 7 jours pour les récidivistes
- **Chien de garde** : Suricata et CrowdSec relancés automatiquement, alerte dans UTMStack
- **WEF** : Windows Event Forwarding, self-subscription locale : NTLM et Sysmon → ForwardedEvents → UTMStack
- **M365** : API O365 Management : Entra ID, Exchange, SharePoint, événements MDE
- **Azure** : Event Hub (Activity Log + Event Grid) → index `v11-log-azure-*`
- **SOC AI** : module natif UTMStack + pipeline n8n custom (Ollama local)
- **Pipeline IA** : Ollama (Qwen 2.5 14B) et n8n, rapport écrit par le code, conclusion par le modèle, enrichissement AbuseIPDB/GreyNoise/OTX/ThreatFox
- **Sysmon** : v15.21, schéma 4.91, méthode registre ANSSI, collecte WEF → UTMStack
- **Règles personnalisées** : 57 règles YAML pour v11.3.0 et suivantes, 39 techniques MITRE ATT&CK

---

## ☕ Soutenir le projet

Ces guides représentent des centaines d'heures de tests en environnements réels.

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/R5R31YHNIB)

---

ℹ️ *Références et aide à la rédaction assistées par IA, avec validation humaine finale.*
