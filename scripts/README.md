# Scripts du lab

Chaque script indique en tête son rôle et son emplacement. Les adresses (`10.100.1.x`, `192.168.1.203`) et les noms (`ms.lab.local`) sont ceux du lab : ils sont à adapter avant usage. Aucun script ne contient d'identifiant.

## OPNsense : SOAR, Suricata, CrowdSec

Sur OPNsense, `/conf/` est le dossier qui survit aux mises à jour : la copie de référence s'y trouve toujours. Le hook de démarrage [`98-soar-ban`](../configs/opnsense/98-soar-ban) et le fichier cron [`suricata-drop-fix`](../configs/opnsense/suricata-drop-fix) sont dans `configs/opnsense/`.

| Script | Emplacement | Planification | Rôle | Chapitre |
|---|---|---|---|---|
| [`soar_ban.sh`](soar_ban.sh) | `/usr/local/bin/` | appelé par le SOAR | Contrôle une adresse, puis la bannit dans CrowdSec | [05](../docs/05-soar.md) |
| [`suricata-nightly-fix.sh`](suricata-nightly-fix.sh) | `/conf/` | chaque jour 0 h 30, lundi 5 h | Règles NF et locales restaurées, Spamhaus et CINS en blocage, un seul redémarrage de Suricata | [07](../docs/07-custom-rules.md) |
| [`soc-watchdog.sh`](soc-watchdog.sh) | `/conf/` | toutes les 5 minutes | Relance Suricata et CrowdSec, prévient UTMStack | [07](../docs/07-custom-rules.md) |
| [`update-suricata-rules.sh`](update-suricata-rules.sh) | `/usr/local/bin/` | lundi 3 h | Règles de suricata-update | [07](../docs/07-custom-rules.md) |
| [`update-nf-rules.sh`](update-nf-rules.sh) | `/usr/local/bin/` | lundi 4 h | Règles NF, converties pour Suricata 8 | [07](../docs/07-custom-rules.md) |
| [`modat-rule-update.sh`](modat-rule-update.sh) | `/usr/local/bin/` | lundi 4 h 30 | Règle locale des scanners Modat | [12](../docs/12-scanners-internet.md) |
| [`binaryedge-rule-update.sh`](binaryedge-rule-update.sh) | `/usr/local/bin/` | lundi 4 h 40 | Règles locales des scanners BinaryEdge | [12](../docs/12-scanners-internet.md) |
| [`custom-rules-fix.sh`](custom-rules-fix.sh) | `/usr/local/bin/` | appelé par les deux précédents | Copie les règles locales, sans recharger Suricata | [07](../docs/07-custom-rules.md) |

## Serveur UTMStack

Ces scripts lisent les identifiants OpenSearch dans `/root/.os.curl` (`chmod 600`), une seule ligne : `user = "admin:<mot de passe>"`.

| Script | Planification | Rôle | Chapitre |
|---|---|---|---|
| [`utmstack-close-alerts.sh`](utmstack-close-alerts.sh) | toutes les 5 minutes | Ferme les alertes traitées par un flow SOAR | [05](../docs/05-soar.md) |
| [`soar-health.sh`](soar-health.sh) | toutes les 5 minutes | Signale un SOAR qui ne réagit plus | [05](../docs/05-soar.md#surveiller-le-soar-lui-même--soar-healthsh) |
| [`utmstack-pre-restart.sh`](utmstack-pre-restart.sh) | à la main | Redémarre le backend sans rejeu du SOAR | [05](../docs/05-soar.md) |
| [`utmstack-syslog-pipeline.sh`](utmstack-syslog-pipeline.sh) | toutes les 5 minutes | Pipeline CrowdSec et répliques des index | [04](../docs/04-dashboards.md), [01](../docs/01-installation.md) |
| [`utmstack-soc-stats.py`](utmstack-soc-stats.py) | toutes les heures | Nombre d'adresses distinctes bloquées | [04](../docs/04-dashboards.md) |
| [`agentmanager-fix/`](agentmanager-fix/) | à la main, v11.4.11 seulement | Corrige la reconnexion des agents, qui arrête le SOAR en silence | [05](../docs/05-soar.md#quand-lagent-nobéit-plus--un-bug-de-reconnexion-de-la-v11) |
| [`scanners/`](scanners/) | à la main | Mesure de la couverture des scanners Internet | [12](../docs/12-scanners-internet.md) |

## Machines Windows

| Script | Rôle | Chapitre |
|---|---|---|
| [`soar_ban.bat`](soar_ban.bat) | Sur l'agent gest-srv : transmet l'ordre de bannissement à OPNsense par SSH | [05](../docs/05-soar.md) |
| [`Deploy-WEF-NTLM-GPO.ps1`](Deploy-WEF-NTLM-GPO.ps1), [`Deploy-WEF-NTLM-Intune.ps1`](Deploy-WEF-NTLM-Intune.ps1), [`Detect-WEF-NTLM.ps1`](Detect-WEF-NTLM.ps1), [`ntlm-subscription.xml`](ntlm-subscription.xml) | Collecte des événements NTLM par WEF | [08](../docs/08-ntlm-audit.md) |

## Pipeline d'analyse par IA locale

| Fichier | Rôle | Chapitre |
|---|---|---|
| [`utmstack-resume-quotidien-v13.json`](utmstack-resume-quotidien-v13.json) | Rapport quotidien en service (UTMStack v11.3 et suivantes) | [09](../docs/09-pipeline-llm.md) |
| autres `utmstack-resume-*.json` (UTMStack v11.2, historiques), [`utmstack-webhook-consultation.json`](utmstack-webhook-consultation.json) | Workflows n8n | [09](../docs/09-pipeline-llm-deploiement.md) |
| `soc-pipeline-heartbeat.*`, [`install-heartbeat.sh`](install-heartbeat.sh) | Supervision du pipeline (systemd) | [09](../docs/09-pipeline-llm-deploiement.md) |
