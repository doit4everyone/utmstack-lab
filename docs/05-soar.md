---
title: "SOAR & Automatisation : UTMStack Lab | DoIt4Everyone"
description: "SOAR UTMStack v11.4 : bannissement automatique par CrowdSec via SSH, récidivistes, exclusion des adresses internes et de l'adresse publique, contrôle de sécurité #2836, fermeture des alertes, redémarrage du backend sans rejeu, agent ONLINE qui ne reçoit plus les commandes."
lang: fr
---
<style>
  header, footer { display: none !important; }
  .wrapper {
    max-width: 900px !important;
    margin: 0 auto !important;
    float: none !important;
    position: relative !important;
    padding: 40px 20px !important;
    font-family: "Helvetica Neue", Helvetica, Arial, sans-serif !important;
    font-size: 1.1em !important;
  }
  section {
    width: 100% !important;
    float: none !important;
    margin: 0 !important;
  }
  h1, h2 { text-align: center; }
  table { width: 100%; display: table; margin: 20px 0; }
</style>

# SOAR & Automatisation

> [← Retour à l'index](../)

> ⚠️ **Ce chapitre décrit l'état du lab en UTMStack v11.4.11 (décembre 2026).** Les constats faits en v11.2.8 et toujours valables sont signalés comme tels. L'état complet pour la v11.2 reste dans la release [`v11.2-final`](https://github.com/doit4everyone/utmstack-lab/releases/tag/v11.2-final). Les tests Red Team / Kali seront ajoutés en V4.

---

## Architecture

```
UTMStack crée une alerte (réputation / anomalie Suricata / attaque entrante laissée passer)
    ↓
Flow SOAR 5000, 5001 ou 5002 → soar_ban.bat sur gest-srv (agent Windows)
    ↓
SSH synchrone → OPNsense (10.100.1.254) : ConnectTimeout=3s
    ↓
soar_ban.sh : exclusions (adresses internes, NAT, connexions sortantes, adresse publique du lab)
              + mémoire des récidives (7 jours) + contrôle du ban actif + cscli ban
    ↓
CrowdSec bannit l'adresse 24 h (7 jours en cas de récidive)
    ↓
logger syslog → CROWDSEC_BAN avec pays, ASN et position → UTMStack
    ↓
cron utmstack-close-alerts.sh (5 min) : ferme les alertes des flows SOAR + purge des exécutions en attente
```

> ℹ️ **Le pays et l'ASN** viennent des variables SOAR `$(adversary.geolocation.countryCode)` et `$(adversary.geolocation.asn)`. **La position** (latitude et longitude) est cherchée par `soar_ban.sh` dans la base GeoLite2-City de CrowdSec, parce que la v11.4 refuse de transmettre une longitude négative (voir [Le contrôle de sécurité de la v11.4](#le-contrôle-de-sécurité-de-la-v114-2836)).

### Les scripts

| Script | Machine | Emplacement |
|---|---|---|
| [`scripts/soar_ban.bat`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/soar_ban.bat) | gest-srv | `C:\Program Files\UTMStack\UTMStack Agent\` |
| [`scripts/soar_ban.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/soar_ban.sh) | OPNsense | `/usr/local/bin/`, copie de référence dans `/conf/` |
| [`scripts/utmstack-close-alerts.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/utmstack-close-alerts.sh) | serveur UTMStack | `/usr/local/bin/`, cron toutes les 5 minutes |
| [`scripts/utmstack-pre-restart.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/utmstack-pre-restart.sh) | serveur UTMStack | `/usr/local/bin/`, lancé à la main |

Les scripts complets sont dans le dépôt. Ce chapitre explique ce qu'ils font et pourquoi, sans les recopier.

---

## Étape 1 : Clé SSH pour le compte SYSTEM

L'agent UTMStack tourne sous `NT AUTHORITY\SYSTEM`. La clé SSH doit être accessible depuis ce contexte.

### Génération de la paire de clés

Sur **gest-srv** en PowerShell admin :

```powershell
ssh-keygen -t ed25519 -f C:\UTMStack\ssh\soar_key -N ""
```

### Dépôt de la clé dans le profil SYSTEM

```powershell
mkdir C:\Windows\System32\config\systemprofile\.ssh -ErrorAction SilentlyContinue

schtasks /create /tn "CopySOARKey" /tr "cmd /c copy /y C:\UTMStack\ssh\soar_key C:\Windows\System32\config\systemprofile\.ssh\soar_key" /sc once /st 00:00 /ru SYSTEM /f
schtasks /run /tn "CopySOARKey"
ping -n 8 127.0.0.1 > nul
schtasks /delete /tn "CopySOARKey" /f
```

### Autorisation de la clé sur OPNsense

```bash
# Afficher la clé publique (depuis gest-srv)
type C:\UTMStack\ssh\soar_key.pub

# Sur OPNsense
echo "ssh-ed25519 AAAA... utmstack-soar" > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
```

> ⚠️ **Persistance** : configurer la clé via **System → Access → Users → root → Authorized Keys** dans l'interface GUI OPNsense pour survivre aux reboots.

### Test depuis SYSTEM

```cmd
schtasks /create /tn "SOARTest" /tr "cmd /c C:\Windows\System32\OpenSSH\ssh.exe -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o BatchMode=yes -o ConnectTimeout=3 -i C:\Windows\System32\config\systemprofile\.ssh\soar_key root@10.100.1.254 echo ssh_ok >> C:\UTMStack\soar_debug.log 2>&1" /sc once /st 00:00 /ru SYSTEM /f
schtasks /run /tn "SOARTest"
ping -n 8 127.0.0.1 > nul
type C:\UTMStack\soar_debug.log
```

---

## Étape 2 : Script soar_ban.sh sur OPNsense

### Installation

Dans `sh` sur OPNsense :

```sh
fetch -o /conf/soar_ban.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/soar_ban.sh
vi /conf/soar_ban.sh
sh -n /conf/soar_ban.sh && cp /conf/soar_ban.sh /usr/local/bin/soar_ban.sh && chmod +x /usr/local/bin/soar_ban.sh
```

Deux valeurs sont à adapter avant l'installation :

| Variable | Rôle | Valeur publiée |
|---|---|---|
| `WAN_NAT_IP` | adresse de l'interface WAN d'OPNsense | `192.168.1.203` |
| `SELF_FQDN` | nom qui désigne l'adresse publique (DynDNS si elle change) | `ms.lab.local` |

### Ce que le script vérifie, dans l'ordre

| Étape | Contrôle | Résultat dans `/var/log/soar_ban.log` |
|---|---|---|
| Entrée | L'argument n'est pas une adresse IP | `ERROR: … is not an IP address` |
| 0 | L'adresse est privée (RFC 1918), locale ou de lien local | `SKIP: … is internal` |
| 0a | L'origine est l'adresse NAT du pare-feu : c'est la réponse à un flux entrant | `SKIP: origin … is the firewall NAT address` |
| 0b | L'origine est un poste interne : connexion **sortante**, pas de ban, message `SOAR_OUTBOUND` pour enquête | `OUTBOUND: … not banned` |
| 0c | L'adresse est l'adresse publique du lab | `SKIP: … is the lab public address` |
| 1 | L'événement a plus de 2 heures (inactif depuis la v11.4, voir plus bas) | `REPLAY` |
| 2 | L'adresse a déjà été bannie dans les 7 derniers jours | ban de 7 jours, `BAN RECIDIVE` |
| 2a | Position de l'adresse absente : recherche dans GeoLite2-City | `GEO: …` |
| 3 | Un ban est déjà actif dans CrowdSec | `SKIP: … already in CrowdSec`, sinon `BAN`, ou `ERROR` si CrowdSec refuse |

L'étape 4, la fermeture de l'alerte par l'API, est prête mais inutilisée : UTMStack n'expose pas l'identifiant de l'alerte aux flows.

### Ne pas se bannir soi-même

Le client OpenVPN du deuxième site peut se présenter avec l'adresse publique du lab lui-même. Cette adresse est dynamique : une valeur fixe dans le script serait fausse au premier changement. Depuis le 25 décembre 2026, l'étape 0c résout à chaque exécution le nom DynDNS du pare-feu, et l'adresse obtenue n'est jamais bannie.

> ⚠️ **La première version a banni l'adresse du lab pendant son propre test.** Elle utilisait les serveurs de `/etc/resolv.conf`, dont l'un ne répondait pas : après 15 secondes d'attente, le nom n'était pas résolu et le contrôle ne servait à rien. La version publiée interroge directement deux résolveurs publics (`9.9.9.9`, puis `1.1.1.1`, 3 secondes au plus chacun), ignore une réponse vide ou privée, et garde la dernière adresse connue dans `/conf/soar_self_ip.txt`. Un `WARN` dans le journal signale que cette adresse de secours a servi.

Test, à refaire après tout changement de fournisseur d'accès ou de nom DNS :

```sh
IP=$(drill @9.9.9.9 ms.lab.local A | awk '$1 !~ /^;/ && $4 == "A" {print $5; exit}')
/usr/local/bin/soar_ban.sh $IP CH 0 - $IP
# → OK: <adresse> (lab public address)
```

> ℹ️ **`PATH` défini dans le script** : lancé par SSH ou par cron, il ne reçoit pas le `PATH` d'une session interactive.

> ℹ️ **stdout aux points de sortie** : chaque `echo "OK: ..."` sans redirection vers `$LOG` est renvoyé par SSH à l'agent UTMStack et s'affiche dans la console interactive.

> ℹ️ **nohup ne fonctionne pas en csh** (shell par défaut d'OPNsense). Une exécution en arrière-plan par SSH doit utiliser `sh -c '... &'`.

### Persistance aux reboots OPNsense

Le hook de démarrage `98-soar-ban` recopie `/conf/soar_ban.sh` vers `/usr/local/bin/`. Il restaure aussi les règles et les crons de Suricata : son contenu complet et son installation sont au [chapitre 07](07-custom-rules.md#persistance-après-mises-à-jour-opnsense--mécanisme-syshook).

### Token UTMStack API (pour section 4)

```csh
# Stocker le token JWT de session browser (valide ~13 mois)
# Extraire depuis F12 → Network → Authorization: Bearer <token>
echo "<TOKEN>" > /conf/utmstack_token.txt
chmod 600 /conf/utmstack_token.txt
```

### Test

Toujours avec une adresse de documentation (RFC 5737), qui n'appartient à personne :

```bash
/usr/local/bin/soar_ban.sh 192.0.2.55 XX 0 - 192.0.2.55
# → OK: BAN 192.0.2.55 (XX / 0) 24h
/usr/local/bin/soar_ban.sh 192.0.2.55 XX 0 - 192.0.2.55
# → OK: 192.0.2.55 (exists)

# Récidive, en simulant l'expiration du ban
cscli decisions delete --ip 192.0.2.55
/usr/local/bin/soar_ban.sh 192.0.2.55 XX 0 - 192.0.2.55
# → OK: BAN RECIDIVE 192.0.2.55 (XX / 0) 168h

# Nettoyage
cscli decisions delete --ip 192.0.2.55
sed -i '' '/ 192\.0\.2\.55$/d' /conf/soar_recent_bans.txt
```

---

## Étape 3 : Script soar_ban.bat sur gest-srv

Déposer [`scripts/soar_ban.bat`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/soar_ban.bat) dans `C:\Program Files\UTMStack\UTMStack Agent\`. Il écrit chaque appel dans `logs\soar.log` (supprimé au-delà de 1 Mo), puis lance `soar_ban.sh` par SSH avec les mêmes arguments :

| Argument | Contenu | Valeur transmise en v11.4 |
|---|---|---|
| 1 | adresse à bannir | `$(adversary.ip)` |
| 2 | pays | `$(adversary.geolocation.countryCode)` |
| 3 | ASN | `$(adversary.geolocation.asn)` |
| 4 | horodatage de l'événement | `-` |
| 5 | adresse à l'origine de l'événement | `$(lastEvent.origin.ip)` |
| 6 et 7 | latitude et longitude | non transmises |

> ⚠️ **Encodage** : le fichier doit rester en ASCII. S'il est réécrit depuis PowerShell, utiliser impérativement `-Encoding ASCII` : un encodage UTF-16 rend le BAT silencieusement non fonctionnel.

> ℹ️ **SSH synchrone** avec `ConnectTimeout=3` : sur LAN la connexion prend < 1s. L'exécution synchrone permet à l'agent de capturer l'output de soar_ban.sh (`OK: BAN IP...`) et de le retourner à UTMStack.

> ℹ️ **exit 0 explicite** : garantit que l'agent Windows reçoit toujours un code de retour propre, indépendamment du résultat SSH.

> ℹ️ **État des exécutions** : en v11.2.8, UTMStack laissait les exécutions SOAR en `PENDING` même après un retour correct de l'agent, puis les relançait. Depuis la v11.3.0, elles sont marquées `EXECUTED`. La purge des `PENDING` reste dans `utmstack-close-alerts.sh` comme filet de sécurité.

---

## Étape 4 : Flows SOAR dans UTMStack

### Création des règles

Dans UTMStack → **SOAR → Automation Rules → New Rule** :

Trois flows, avec la même commande et le même agent (gest-srv) :

| Flow | Nom | Condition | Origine de l'alerte |
|---|---|---|---|
| 5000 | CrowdSec Ban Known Malicious IP | `name IS Known Malicious IP Detected` | moteur de réputation d'UTMStack, pas une règle de corrélation |
| 5001 | CrowdSec Ban Suricata Anomaly | `name IS Suricata Network Anomaly Detected` | règle [`rules/soar/suricata-network-anomaly.yml`](https://github.com/doit4everyone/utmstack-lab/blob/main/rules/soar/suricata-network-anomaly.yml) |
| 5002 | *(nom libre)* | `name IS Suricata - Inbound Attack Allowed on WAN (lab)` | règle [`rules/suricata/suricata-inbound-ban-lab.yml`](https://github.com/doit4everyone/utmstack-lab/blob/main/rules/suricata/suricata-inbound-ban-lab.yml) |

Commande :

```
soar_ban.bat $(adversary.ip) $(adversary.geolocation.countryCode) $(adversary.geolocation.asn) - $(lastEvent.origin.ip)
```

Le `-` tient la place de l'horodatage. Les règles des flows 5001 et 5002 sont décrites au [chapitre 11](11-correlations-yaml.html#règles-du-soar).

### Le contrôle de sécurité de la v11.4 (#2836)

Avant de construire la commande d'un flow, la v11.4 refuse toute valeur qui contient un caractère jugé dangereux pour le shell. L'alerte est alors ignorée, avec un simple avertissement dans le journal du backend :

```
skipping alert …; unsafe interpolated value (… refusing to interpolate alert field 'timestamp' …)
```

Sont concernés l'horodatage (`$(timestamp)`, à cause des `:`), une longitude négative (à cause du `-`) et, selon la même règle, les adresses IPv6. C'est pourquoi la commande ne transmet plus ni l'horodatage ni la position.

> ⚠️ **Le SOAR du lab est resté arrêté environ 21 heures, les 3 et 4 décembre 2026.** La v11.4 s'était installée automatiquement, et les flows transmettaient encore `$(timestamp)`. Rien ne le signalait dans l'interface, et `utmstack-close-alerts.sh` continuait à fermer les alertes comme si elles avaient été traitées. Depuis, les mises à jour automatiques sont désactivées (voir le [chapitre 01](01-installation.md#12-mettre-à-jour-utmstack-à-la-main)).

Contrôle après chaque mise à jour, sur le serveur UTMStack. Le résultat doit être `0` :

```bash
docker service logs --since 40m utmstack_backend 2>&1 | grep -ciE 'skipping alert|refusing to interpolate'
```

### ⚠️ Bug constaté en v11.2.8 : bouton Create Flow

Le bouton **Create Flow** est non fonctionnel dans tous les navigateurs sauf Edge. Même sous Edge, seul **Update Flow** est fiable. Dupliquer un flow existant comme contournement.

### Modification directe en base (recommandée)

Le SQL passe par un fichier, pour que le shell ne remplace pas les `$(…)` :

```bash
cat > /root/update-flows.sql <<'EOF'
UPDATE utm_alert_response_rule
SET rule_cmd = 'soar_ban.bat $(adversary.ip) $(adversary.geolocation.countryCode) $(adversary.geolocation.asn) - $(lastEvent.origin.ip)'
WHERE id IN (5000, 5001, 5002);
SELECT id, rule_active, rule_cmd FROM utm_alert_response_rule WHERE id IN (5000, 5001, 5002);
EOF
docker exec -i $(docker ps -q -f name=utmstack_postgres) psql -U postgres -d utmstack < /root/update-flows.sql
```

> ℹ️ Les modifications de `rule_cmd` dans PostgreSQL prennent effet **sans restart** du backend.

### Variables SOAR disponibles

Variables relevées en v11.2.8 dans le code source (`utm_alert_response_rule.sql` extrait de `utmstack.war`), complétées par les constats faits depuis :

| Variable | Description |
|---|---|
| `$(adversary.ip)` | IP de l'attaquant |
| `$(adversary.user)` | Utilisateur attaquant |
| `$(adversary.geolocation.countryCode)` | Pays |
| `$(adversary.geolocation.asn)` | ASN |
| `$(target.user)` | Utilisateur cible |
| `$(target.process)` | Processus cible |
| `$(target.file)` | Fichier cible |
| `$(origin.ip)` | IP d'origine (v11.2 ; renvoie `null` en v11.3.0, voir ci-dessous) |
| `$(timestamp)` | Horodatage de l'événement d'origine ; **refusé depuis la v11.4** (contrôle #2836) |
| `$(lastEvent.origin.ip)` | Adresse source de l'événement déclencheur (depuis la v11.3.0) |

> ⚠️ **Depuis la v11.3.0 :** les variables suivent la structure du document d'alerte. `$(origin.ip)` renvoie `null` ; l'adresse source de l'événement déclencheur s'obtient par `$(lastEvent.origin.ip)` (autres champs constatés dans l'alerte : `adversary.ip`, `target.ip`, `lastEvent.target.ip`). `$(adversary.geolocation.latitude)` et `$(adversary.geolocation.longitude)` se résolvaient en v11.3.0 ; la v11.4 bloque l'alerte dès que la longitude est négative. La variable v11.2 `$(log.message)` n'a pas d'équivalent vérifié en v11.3.0. Pour trouver le bon chemin d'une variable, lire le JSON d'une alerte réelle dans Threat Management.

> ⚠️ **L'alert ID n'est pas exposé comme variable SOAR**, ni `$(id)`, `$(alertId)`, `$(alert_id)`, ni `$(uuid)` ne fonctionnent. Confirmé par analyse bytecode Java (`utmstack.war`) et tests exhaustifs. Non documenté sur le GitHub UTMStack ni sur docs.utmstack.com.

---

## Étape 5 : Compatibilité Microsoft Defender for Endpoint

Si MDE est actif sur l'agent Windows, les règles ASR bloquent silencieusement l'exécution des commandes SOAR.

**Symptômes :**
- Timeout dans l'audit SOAR
- Log `soar.log` vide
- Console interactive UTMStack freeze sur gest-srv

**Cause :** La règle ASR `d1e49aac-8f56-4280-b9ba-993a6d77406c` bloque les processus enfants créés par le service agent UTMStack.

**Lab : Offboarder MDE :**
- M365 Defender portal → **Settings → Endpoints → Offboarding** → script local
- Supprimer les clés de registre résiduelles :

```powershell
Remove-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules" -Force
```

**Production : Indicator of Allow :**
- M365 Defender → **Settings → Endpoints → Indicators → Files → Add**
- Hash SHA1 de `utmstack_agent_service_windows_amd64.exe` → Action : **Allow**

---

## Étape 6 : Gestion automatique des alertes et PENDING

### Contexte : deux risques de rejeu

**1. Exécutions laissées en attente (constaté en v11.2.8).** Les exécutions restaient en `PENDING` et UTMStack les relançait toutes les 5 minutes, d'où des vagues de bans intempestifs. Depuis la v11.3.0, elles sont marquées `EXECUTED`. Pour vérifier :

```bash
docker exec -it $(docker ps -q -f name=utmstack_postgres) psql -U postgres -d utmstack -c \
"SELECT execution_status, COUNT(*) FROM utm_alert_response_rule_execution GROUP BY execution_status;"
```

**2. Rejeu au redémarrage du backend.** Au redémarrage, les alertes encore ouvertes **qui correspondent à un flow** sont rejouées : des milliers d'exécutions en quelques secondes si le stock est important. D'où la règle : **toujours utiliser `utmstack-pre-restart.sh` pour redémarrer le backend.**

---

### Script utmstack-close-alerts.sh : dynamique

Deux fonctions en un seul script :
1. Ferme les alertes gérées par le SOAR **après 15 minutes** : détection dynamique depuis PostgreSQL, zéro maintenance
2. Purge les PENDING SOAR de plus de 3 minutes

```bash
curl -fsSL -o /usr/local/bin/utmstack-close-alerts.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/utmstack-close-alerts.sh
chmod +x /usr/local/bin/utmstack-close-alerts.sh
```

Les identifiants OpenSearch ne sont pas dans le script : il les lit dans `/root/.os.curl`, un fichier lisible par root seul (`chmod 600`) qui contient une ligne, `user = "admin:<mot de passe>"`. Même méthode qu'au [chapitre 04](04-dashboards.html).

Les alertes des règles sans flow (« Port Scan Detection (lab) », force brute, PowerShell, etc.) ne sont jamais fermées par ce script : elles attendent leur examen.

> ⚠️ **Une alerte fermée par ce script ne prouve pas qu'un ban a eu lieu.** Il se fie au nom de l'alerte, pas au résultat du SOAR. Pour contrôler le SOAR, lire `/var/log/soar_ban.log` sur OPNsense.

> ℹ️ **15 minutes** : fenêtre d'investigation pour les alertes SOAR avant fermeture automatique. Le ban CrowdSec ayant déjà été appliqué par soar_ban.sh, le replay SOAR pendant cette fenêtre est inoffensif : le script constate que le ban est encore actif et n'agit pas (`SKIP: already in CrowdSec`).

> ℹ️ **Détection dynamique** : le script lit `utm_alert_response_rule WHERE rule_active = true` et extrait les noms d'alertes des conditions JSON. Tout nouveau flow SOAR activé est automatiquement inclus sans modifier ce script.

### Cron : toutes les 5 minutes

```bash
nano /etc/cron.d/utmstack-close-alerts
```

```
*/5 * * * * root /usr/local/bin/utmstack-close-alerts.sh >> /var/log/utmstack-close-alerts.log 2>&1
```

### Purge manuelle PENDING

```bash
docker exec -it $(docker ps -q -f name=utmstack_postgres) psql -U postgres -d utmstack -c \
"UPDATE utm_alert_response_rule_execution 
SET execution_status = 'COMPLETED', command_result = 'cleared-pending'
WHERE execution_status = 'PENDING';"
```

---

### Script utmstack-pre-restart.sh

> ⚠️ **Ce script remplace `docker service update --force utmstack_backend` dans toutes les procédures de maintenance.**

```bash
curl -fsSL -o /usr/local/bin/utmstack-pre-restart.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/utmstack-pre-restart.sh
chmod +x /usr/local/bin/utmstack-pre-restart.sh
```

Déroulement, environ 6 minutes :

1. lecture des noms d'alertes des trois flows ; sans résultat, le script s'arrête sans rien modifier ;
2. désactivation des flows et purge des exécutions en attente ;
3. fermeture des alertes ouvertes **de ces flows seulement** ;
4. redémarrage du backend, attente de 5 minutes, seconde fermeture ;
5. nouvelle purge, réactivation des flows et contrôle.

> ⚠️ **Correction du 6 décembre 2026.** Les premières versions fermaient **toutes** les alertes ouvertes : 12 753 le 1er décembre, dont des scans que personne n'avait examinés. Or seules les alertes d'un flow peuvent être rejouées. Vérifié le 6 décembre : 241 alertes ouvertes avant, 4 fermées, 237 restées ouvertes, et aucune rafale d'exécutions après la réactivation.

---

### Protections contre le replay et traitement des récidives

| Niveau | Mécanisme | Rôle |
|---|---|---|
| **1 : Purge PENDING** | Cron 5 min dans `utmstack-close-alerts.sh` | Empêche la relance en série des exécutions restées en attente (v11.2) |
| **2 : Timestamp event > 2 h** | `TZ=UTC date -j` dans `soar_ban.sh` | Bloque les bans si UTMStack rejoue un vieux log. Inactif depuis UTMStack v11.4 : les flows transmettent `-` à la place de l'horodatage (contrôle #2836) |
| **3 : Contrôle du ban actif** | `cscli decisions list --ip` | Une exécution en double, ou un retour de l'adresse pendant son ban, ne produit aucune nouvelle décision |
| **4 : Mémoire des récidives (7 jours)** | `/conf/soar_recent_bans.txt` | Une adresse déjà bannie dans les 7 derniers jours, revenue après l'expiration de son ban, est bannie pour 7 jours (`BAN RECIDIVE`) |

> ⚠️ **Incident du 9 décembre 2026 : les récidivistes n'étaient plus bannis.** Jusqu'à cette date, le niveau 4 était une « déduplication 7 jours » : toute adresse présente dans `/conf/soar_recent_bans.txt` était ignorée (`DEDUPE 7j: already processed, skipping`). Or le ban ne dure que 24 heures. Un scanner revenu entre le 2e et le 7e jour n'était donc plus jamais banni, alors que c'est précisément le profil le plus suspect. Constaté sur `64.23.241.213` (DigitalOcean) : bannie une première fois avant le 6 décembre, revenue le 8 avec une empreinte JA3 de client de minage, puis le 9 à 05h04 avec un scan lent qui a bien déclenché le flow 5002, sans aucun ban. La mémoire de 7 jours sert désormais à repérer la récidive au lieu de l'ignorer. Les doublons sont arrêtés par le niveau 3, qui existait déjà.

---

## Vérification end-to-end

Une adresse privée ne convient pas pour ce test : le script l'ignore. Depuis la console interactive d'UTMStack (agent gest-srv), avec une adresse de documentation :

```
soar_ban.bat 192.0.2.10 XX 0 - 192.0.2.10
→ OK: BAN 192.0.2.10 (XX / 0) 24h
```

**Sur OPNsense**, `/var/log/soar_ban.log` contient une ligne `START`, une ligne `BAN` et une ligne `END` pour cette adresse, et la décision apparaît dans `cscli decisions list`. Nettoyer ensuite :

```sh
cscli decisions delete --ip 192.0.2.10
sed -i '' '/ 192\.0\.2\.10$/d' /conf/soar_recent_bans.txt
```

**En conditions réelles**, une adresse publique produit régulièrement des lignes `START` suivies de `BAN`, `BAN RECIDIVE` ou `SKIP`. Leur absence prolongée doit faire soupçonner une panne : commencer par [vérifier que l'agent obéit](#quand-lagent-nobéit-plus--un-bug-de-reconnexion-de-la-v11).

---

## Réduction des faux positifs : règles built-in

Les règles de corrélation built-in (icône 🚫 dans l'UI) ne sont pas modifiables via l'interface. En v11.2, le lab leur ajoutait des exclusions directement en base, par exemple pour « PowerShell Empire Detection » :

```sql
-- v11.2 uniquement : méthode devenue inopérante en v11.3.0
UPDATE utm_correlation_rules
SET rule_definition_def = rule_definition_def ||
  E'\n&& !contains("log.data.Path", "Microsoft Azure AD Sync")'
WHERE rule_name = 'PowerShell Empire Detection'
AND rule_definition_def NOT LIKE '%Microsoft Azure AD Sync%';
```

> ⚠️ **UTMStack v11.3.0 :** cette méthode ne fonctionne plus, pour deux raisons. Le backend réécrit les règles natives depuis ses propres fichiers à chaque démarrage, en ne conservant que leur statut actif ou inactif : une exclusion ajoutée en base disparaît au redémarrage suivant. Et le champ `log.data.Path` est devenu `event.data.Path`. La méthode retenue est le **clone** : copier la règle native dans une règle utilisateur avec l'exclusion (`!(exists("event.data.Path") && contains("event.data.Path", "..."))`), puis désactiver la native par son nom. Voir le [chapitre 11, Corriger une règle native : la méthode du clone](11-correlations-yaml.html#corriger-une-règle-native--la-méthode-du-clone).

---

## Faux positifs du renseignement sur les menaces : la liste d'exclusion native (v11.4)

### Rappel : les connexions sortantes ne sont pas bannies

Quand l'alerte « Known Malicious IP » concerne une connexion **sortante** (origine dans une plage privée du lab), `soar_ban.sh` ne bannit pas l'adresse distante : une liste de réputation peut se tromper sur un grand fournisseur, et un ban couperait un service légitime. Le script écrit `OUTBOUND` dans `/var/log/soar_ban.log` et émet un message syslog `SOAR_OUTBOUND`, que la règle « SOAR - Outbound Connection to Known Malicious IP (lab) » (`rules/soar/soar-outbound-malicious-ip.yml`) transforme en alerte critique, laissée ouverte pour l'investigation du poste. Premier faux positif traité de cette façon, le 12 novembre 2026 : `150.171.22.17` (Microsoft), exclue dans la règle.

### Enquête du 7 au 10 décembre 2026 : le serveur UTMStack signalé par ses propres listes

Le 7 décembre à 18h32, une alerte `SOAR_OUTBOUND` désigne comme origine `10.100.1.150`, c'est-à-dire **le serveur UTMStack lui-même**, et comme destination `34.160.1.174` (AS396982, Google Cloud). Le SOAR s'est comporté comme prévu : pas de ban, et la copie du flux vue côté WAN (adresse NAT du pare-feu) ignorée. Restait à savoir quel programme du serveur contactait cette adresse.

**1. Les journaux de Suricata (OPNsense).** Les événements enregistrés pour l'adresse, et leur répartition par heure :

```sh
grep -h '34.160.1.174' /var/log/suricata/eve.json | jq -R -r 'fromjson? | select(.event_type=="dns" or .event_type=="tls" or .event_type=="http") | [.timestamp, .event_type, .src_ip, (.tls.sni // .http.hostname // .dns.queries[0].rrname // .dns.rrname // "")] | @tsv' | tail -20

zgrep -h '34.160.1.174' /var/log/suricata/eve.json* | jq -R -r 'fromjson? | select(.event_type=="tls" and .src_ip=="10.100.1.150") | .timestamp[0:13]' | sort | uniq -c
```

Résultat : des connexions TLS sur le port 443, **sans nom de domaine (SNI)** et sans résolution DNS préalable, par rafales de **20 connexions toutes les 12 heures**, depuis au moins le 16 novembre. L'heure des rafales se décale après chaque redémarrage du serveur : c'est une tâche périodique, pas une attaque.

**2. Le conteneur à l'origine (serveur UTMStack).** Les conteneurs Docker ont leurs propres adresses : `ss` sur l'hôte ne les voit pas. On capture les ouvertures de connexion pendant une rafale, ici programmée pour le lendemain matin :

{% raw %}
```bash
sudo tee /root/cap-34160.sh >/dev/null <<'EOS'
#!/bin/sh
timeout 3600 tcpdump -ni any -c 10 'host 34.160.1.174 and tcp[tcpflags] & tcp-syn != 0' > /root/cap-34160.txt 2>&1
docker network inspect docker_gwbridge bridge --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}' >> /root/cap-34160.txt
EOS
sudo chmod 700 /root/cap-34160.sh
sudo systemd-run --on-calendar='2026-12-08 06:00:00 Europe/Zurich' --unit=cap-34160 /root/cap-34160.sh
```
{% endraw %}

La capture montre le chemin d'un conteneur Docker Swarm : `172.18.0.3` sur une interface `veth`, puis `docker_gwbridge`, puis la carte réseau du serveur avec traduction en `10.100.1.150`. La connexion aboutit (réponse SYN-ACK en 12 ms). Dans `docker_gwbridge`, le nom `gateway_…` associé à `172.18.0.3` ne contient pas l'identifiant du conteneur, mais le début de son `SandboxID` (ici `6a5768fcaeb0`) :

{% raw %}
```bash
sudo docker ps -q | xargs sudo docker inspect --format '{{.Name}} {{.NetworkSettings.SandboxID}}' | grep 6a5768fcaeb0
```
{% endraw %}

Le conteneur est **`utmstack_event-processor-worker`**, le moteur d'analyse des événements.

**3. Le service contacté.** Le certificat présenté par l'adresse, lu depuis une machine hors du lab (une connexion depuis le serveur aurait déclenché une nouvelle alerte), en PowerShell :

```powershell
$tcp = New-Object Net.Sockets.TcpClient('34.160.1.174', 443)
$ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
$ssl.AuthenticateAsClient('34.160.1.174')
$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
$c.Subject; $c.Issuer
($c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }).Format($true)
$ssl.Dispose(); $tcp.Dispose()
```

Le certificat est émis pour `studio.threatexploit.ai` et plusieurs noms de `threatwinds.com` (`apis`, `cdn`, `intelligence`, `inference`, `galaxy`). **ThreatWinds est le fournisseur de renseignement sur les menaces d'UTMStack** : la page « Threat Intelligence » de l'interface y renvoie, et le code d'UTMStack utilise ses bibliothèques. L'explication la plus probable est le téléchargement des flux de renseignement toutes les 12 heures ; le code de ce module n'étant pas public, elle n'est pas prouvée.

Autrement dit, **une liste de réputation utilisée par UTMStack classe comme malveillante l'adresse de son propre fournisseur de renseignement.** C'était aussi l'origine des alertes « Known Malicious IP » visant `10.100.1.150`, relevées notamment le 4 décembre.

### Correction : le paramètre `utmstack.tw.allowlist`

UTMStack v11.4 ajoute une liste d'exclusion pour les flux de renseignement (migration `20261124002_add_threat_intel_allowlist_param.xml`). Les adresses IP, plages CIDR et domaines qu'elle contient ne produisent plus d'alerte. Les adresses privées et de bouclage en sont déjà exclues automatiquement.

Dans l'interface : **Application settings** (`/app-management/settings/application-config`), section **Threat Intelligence**, champ **Allowlist (IPs, CIDRs, Domains)**. Le champ prend une entrée à la fois (bouton **Add**), puis la section s'enregistre. Il accepte les jokers de domaine (`*.example.com`). Le lab y a placé :

| Entrée | Raison |
|---|---|
| `34.160.1.174` | ThreatWinds, appelée par le serveur UTMStack lui-même |
| `150.171.22.17` | Microsoft, faux positif du 12 novembre 2026 |

Contrôles après enregistrement, sur le serveur UTMStack :

```bash
sudo docker exec $(sudo docker ps -qf name=utmstack_postgres) psql -U postgres -d utmstack -c "SELECT conf_param_short, conf_param_value FROM utm_configuration_parameter WHERE conf_param_short IN ('utmstack.tw.enable','utmstack.tw.allowlist');"

sudo docker exec $(sudo docker ps -qf name=utmstack_event-processor-worker) cat /workdir/pipeline/system_plugins_feeds.yaml
```

La requête ne lit volontairement que ces deux paramètres : la même section contient la clé et le secret de l'API ThreatWinds. Le fichier `system_plugins_feeds.yaml`, lu par le moteur d'événements, doit contenir `enabled: true` et les entrées sous `allowlist`.

**Validé le 10 décembre 2026** : les deux rafales suivant l'ajout ont bien eu lieu (visibles dans `eve.json`), sans aucune nouvelle entrée pour `34.160.1.174` dans `/var/log/soar_ban.log`.

> ⚠️ **Limites.** La liste native exclut une adresse **pour toutes les origines**, pas seulement pour le serveur UTMStack : elle est moins fine qu'une exclusion dans la règle. L'exclusion de `150.171.22.17` reste donc aussi dans `soar-outbound-malicious-ip.yml`, comme filet de sécurité. Une adresse d'équilibreur de charge Google peut changer : si l'alerte revient avec une autre adresse de la plage 34.x, refaire la vérification du certificat. Enfin, **ne jamais exclure l'origine `10.100.1.150`** : un SIEM compromis qui communique avec l'extérieur est précisément ce que cette règle doit détecter.

---

## Angles morts corrigés en décembre 2026

L'analyse d'une attaque, le 25 décembre, a montré deux trous dans les règles qui déclenchent les flows. Des requêtes d'exploitation d'IIS (CVE-2026-142748 et CVE-2026-105519) venues de `172.105.78.5`, une adresse d'hébergeur public, avaient produit cinq alertes et **aucun bannissement**. L'attaque est restée sans effet : le reverse proxy a répondu 404 aux 108 requêtes, et le seul serveur IIS publié était éteint. Un troisième trou, du même type, a été trouvé le 29 décembre.

| Trou | Cause | Correction |
|---|---|---|
| Adresses publiques en `172.` ignorées par les flows 5001 et 5002 | Les règles écartaient tout ce qui commence par `172.`, alors que seule la plage 172.16.0.0/12 est privée | Seule la plage 172.16.0.0/12 est écartée, par une expression régulière |
| Tentatives d'exploitation explicites non bannies | Les signatures `ET EXPLOIT` ne figuraient pas dans la règle du flow 5002 | Ajoutées, mais seulement dans le sens `to_server`, pour ne pas bannir un serveur contacté par une machine du lab |
| Failles d'applications web non bannies (29 décembre) | La signature `ET WEB_SPECIFIC_APPS` de CVE-2024-4577 (PHP sous Windows) ne figurait pas non plus dans la règle | Signatures `ET WEB_SPECIFIC_APPS` ajoutées quand elles citent une CVE, dans le sens `to_server` |

Validé dans les heures suivantes : `139.162.182.135`, une adresse du même hébergeur qui tentait la même faille, a été bannie automatiquement le soir même (19:13), puis `172.105.78.27`, une adresse voisine de la première, dans la nuit (00:26). Les alertes portaient les signatures `ET EXPLOIT` de CVE-2026-142748 : les deux premières corrections fonctionnent.

Le troisième trou est apparu le 29 décembre : un scanner a envoyé 48 requêtes en quelques minutes, dont CVE-2024-4577 et des chemins propres à d'autres produits. Toutes ont été refusées (codes 400 et 404), mais l'adresse a dû être bannie à la main. Un premier ban automatique sur ces signatures reste à observer.

**La leçon :** une liste de signatures à bannir est toujours incomplète. Quand une alerte High arrive, vérifier aussi que son auteur a été banni.

---

## Quand la chaîne tombe : le chien de garde

Le SOAR dépend de services qui tournent sur OPNsense. Le 26 décembre 2026, Suricata, CrowdSec et son module de blocage ont été tués par manque de mémoire, et la panne est restée invisible pendant 19 heures. Deux protections ont été ajoutées :

- **`soc-watchdog.sh`** relance ces trois services s'ils sont arrêtés, toutes les 5 minutes, et envoie un message `SOC_WATCHDOG` à UTMStack ;
- la règle [« SOC Watchdog - Security Service Down on OPNsense (lab) »](11-correlations-yaml.html#règles-du-soar) en fait une alerte.

La cause et la correction sont décrites au [chapitre 07](07-custom-rules.md#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde).

> ⚠️ **Limite.** Le chien de garde passe par le même canal que le reste : il ne signale ni l'arrêt complet d'OPNsense, ni une coupure de la remontée des journaux. Une vérification hors d'UTMStack (absence d'événements Suricata depuis 30 minutes) reste à mettre en place.

---

## Quand l'agent n'obéit plus : un bug de reconnexion de la v11

Du 29 au 31 décembre 2026, le SOAR du lab n'a banni personne pendant **40 heures** : 85 exécutions en échec, et aucun voyant rouge. Les flows étaient actifs, les alertes arrivaient, l'agent était affiché `ONLINE` et son service Windows `Running`.

### Reconnaître la panne

Dans la console interactive, l'agent est `ONLINE`, mais toute commande répond :

```
NOT_FOUND: agent not found or is disconnected
```

La base garde la trace des échecs :

```bash
docker exec -i $(docker ps -qf name=utmstack_postgres) psql -U postgres -d utmstack -c \
"SELECT execution_status, count(*), min(execution_date), max(execution_date) FROM utm_alert_response_rule_execution WHERE execution_date > now() - interval '3 days' GROUP BY 1;"
```

**Remise en marche immédiate**, sur la machine de l'agent :

```powershell
Restart-Service UTMStackAgent
```

Les bannissements manqués ne sont pas rejoués.

### La cause

L'agent a deux liaisons avec le serveur : l'une signale sa présence, l'autre reçoit les commandes. Quand Windows coupe la connexion (ici, une mise à jour de VMware Tools qui a reconfiguré la carte réseau), l'agent revient au bout de 10 secondes. Le serveur garde encore l'ancienne liaison de commande et **refuse la nouvelle** (« stream already exists »). L'agent ne traite pas ce refus comme une coupure : il attend sans fin sur une liaison morte et n'écrit rien de plus dans son journal. La liaison de présence, elle, se rétablit, d'où le statut `ONLINE`.

Le défaut est dans le composant `agent-manager`. Le code est commun aux agents Windows et Linux : changer d'agent ne règle rien. Il est corrigé en v12, mais pas dans la v11.4.11, dernière version de la branche v11 à la date de rédaction. Le bug a été signalé à l'éditeur le 31 décembre 2026, avec le correctif proposé pour la v11 : [ticket n° 3370](https://github.com/utmstack/UTMStack/issues/3370).

### Le reproduire

Depuis une console de la machine virtuelle, car une session Bureau à distance se fige quelques secondes :

```powershell
Get-NetAdapter
Restart-NetAdapter -Name "Ethernet0"
```

Attendre 3 minutes **sans relancer l'agent**, puis tester une adresse de documentation dans la console SOAR : `soar_ban.bat 192.0.2.10`.

> ℹ️ Bloquer le port 9000 au pare-feu ne reproduit pas la panne : dans nos deux essais, le serveur a fermé l'ancienne liaison avant le retour de l'agent.

### Le correctif

Le dossier [`scripts/agentmanager-fix/`](https://github.com/doit4everyone/utmstack-lab/tree/main/scripts/agentmanager-fix) contient une adaptation du correctif de la v12 : la nouvelle liaison remplace l'ancienne au lieu d'être refusée. Le script télécharge le code officiel de la v11.4.11, applique le correctif, lance deux tests, puis fabrique une image locale. Seul le programme `agent-manager` est remplacé.

> ⚠️ **Modification non officielle, pour la v11.4.11 uniquement.** Prendre un snapshot de la VM avant. Le script s'arrête si la version est différente, ou s'il reste moins de 3 Go de mémoire ou 8 Go de disque.

Sur le serveur UTMStack, en root :

```bash
mkdir -p /root/agentmanager-fix && cd /root/agentmanager-fix
for f in Dockerfile agent-stream.patch construire.sh; do
  curl -fsSLO https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/agentmanager-fix/$f
done
bash construire.sh 2>&1 | tee construction.log
```

Attendu : deux lignes `--- PASS`, puis `Image prête`. Rien n'est encore déployé. Ensuite :

```bash
docker service update --no-resolve-image --image agent-manager-corrige:11.4.11 utmstack_agentmanager
docker service ps utmstack_agentmanager | head -3
```

Tous les agents se déconnectent un instant, puis reviennent. Relancer une fois l'agent s'il était déjà bloqué, puis refaire le test de la carte réseau. Retour en arrière : `docker service rollback utmstack_agentmanager`.

### Résultat

| Coupure de la carte réseau | Image | Retour de l'agent | Commande |
|---|---|---|---|
| 31 décembre, 14:00:13 | officielle | `ONLINE` | `NOT_FOUND` |
| 31 décembre, 14:57:36 | corrigée | 14:57:46 | ban appliqué |
| 31 décembre, 15:03:22 | corrigée | 15:03:33 | ban appliqué |

> ⚠️ **Une mise à jour d'UTMStack remet l'image officielle.** Après chaque mise à jour, refaire le test. Sans le correctif, relancer `UTMStackAgent` après chaque mise à jour de VMware Tools ou modification de la carte réseau.

---

## Surveiller le SOAR lui-même : soar-health.sh

Les pannes du SOAR se ressemblent : tout semble actif, et plus rien n'est banni. [`scripts/soar-health.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/soar-health.sh) tourne toutes les 5 minutes sur le serveur UTMStack et en cherche trois :

| Panne | Ce que le script voit | Remise en marche |
|---|---|---|
| L'agent n'obéit plus | des exécutions en échec, sans réussite depuis | relancer `UTMStackAgent` |
| Le backend ne crée plus d'exécutions | au moins 5 alertes en 3 heures, aucune exécution | `utmstack-pre-restart.sh` |
| Les flows sont restés désactivés | aucun flow actif | les réactiver |

Il ne répare rien et ne modifie rien dans UTMStack. Une panne de plus de 10 minutes produit une alerte High par la règle [« SOAR Flow Execution Failure (lab) »](11-correlations-yaml.html#soar-flow-execution-failure), rappelée toutes les 6 heures. Pour la première panne, il faut un nouvel échec après ce délai : un agent qui s'est rétabli entre-temps ne déclenche rien.

### Installation

Sur le serveur UTMStack, en root, avec le fichier `/root/.os.curl` déjà utilisé à l'étape 6 :

```bash
curl -fsSL -o /usr/local/bin/soar-health.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/soar-health.sh
chmod 755 /usr/local/bin/soar-health.sh
nano /usr/local/bin/soar-health.sh   # AGENT_SYSLOG_IP : adresse de l'agent qui reçoit le syslog
/usr/local/bin/soar-health.sh --etat
```

`--etat` affiche la situation sans envoyer d'alerte. Sortie du lab le 31 décembre 2026 :

```
flows=3 echecs_6h=0 executions_3h=6 alertes_3h=6
OK
dernier echec : 31.12.2026 13:47:28
```

Importer ensuite la règle, [vérifier qu'elle est active](11-correlations-yaml.html#après-un-import--vérifier-que-la-règle-est-active) et envoyer le message de test du chapitre 11. Quand l'alerte arrive, planifier le script :

```bash
echo '*/5 * * * * root /usr/local/bin/soar-health.sh' > /etc/cron.d/soar-health
```

Le journal `/var/log/soar-health.log` n'est créé qu'à la première panne.

> ℹ️ **« UNAVAILABLE: io exception » n'est pas un ban manqué.** Quand `agent-manager` redémarre, UTMStack passe en `FAILED` des exécutions déjà réussies. Constaté le 31 décembre 2026 : quatre exécutions vues en `EXECUTED` à 14 h étaient en `FAILED` après son remplacement. La référence reste `/var/log/soar_ban.log`, sur OPNsense.

> ⚠️ **Limite.** L'alerte passe par l'agent qui reçoit le syslog. Si cette machine est éteinte, seul le journal local garde la trace de la panne.

---

## Limitations connues : UTMStack v11 Community Edition

| Limitation | Description | Contournement |
|---|---|---|
| **PENDING permanent** (v11.2.8) | Exécutions jamais marquées terminées ; `EXECUTED` depuis la v11.3.0 | Purge conservée toutes les 5 min |
| **Valeurs refusées** (v11.4) | Horodatage, longitude négative et IPv6 bloqués par le contrôle #2836, sans alerte | Ne pas les transmettre, surveiller le journal du backend |
| **Agent `ONLINE` sans commandes** (v11.4.11) | Reconnexion refusée après une coupure réseau : tous les flows échouent en silence | Relancer l'agent, ou [corriger `agent-manager`](#quand-lagent-nobéit-plus--un-bug-de-reconnexion-de-la-v11) |
| **Alert ID non exposé** | `$(alertId)`, `$(id)`, `$(uuid)` retournent null dans les variables SOAR | Fermeture via cron (15 min) |
| **API Keys bloquées** | UI Enterprise : la table `api_keys` existe en base mais l'interface est verrouillée | Token JWT browser (13 mois) dans `/conf/utmstack_token.txt` |
| **Playbooks intégrés** (v11.2.8) | 17 règles prédéfinies Windows/Linux, toutes désactivées, aucune pour Suricata ou le réseau | Créer ses propres flows (5000 à 5002) |
| **Create Flow button** | Non fonctionnel sauf Edge (Update Flow seulement) | Modifier `rule_cmd` via PostgreSQL |

---

> ℹ️ *Chaîne SOAR vérifiée sur UTMStack v11.4.11 CE et OPNsense 26.7.11, décembre 2026. Première version du chapitre : UTMStack v11.2.8, OPNsense 26.1, CrowdSec 1.6.x.*

---

[← Dashboards](04-dashboards.md) | [Retour à l'index](../) | [SOC AI →](06-soc-ai.md)
