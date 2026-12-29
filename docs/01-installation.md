---
title: "Installation UTMStack v11 sous VMware Workstation | DoIt4Everyone"
description: "Guide complet installation UTMStack v11.2.8 Community Edition sous VMware Workstation. Configuration VM, bug DHCP, RAM minimum réelle pour l'auto-updater, optimisations post-install pour lab PME Suisse."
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

# Installation UTMStack v11.2.8 sous VMware Workstation

> [← Retour à l'index](../)

> ⚠️ **Mise à jour critique (29 juin 2026) :** un incident terrain a révélé que la RAM recommandée à l'étape 6.7 (10 GB) bloque silencieusement le service d'auto-mise à jour d'UTMStack, créant une boucle d'échec invisible pendant des semaines. Voir la nouvelle section [10. RAM minimum réelle](#10-ram-minimum-réelle--la-leçon-du-29-juin-2026) avant d'appliquer l'étape 6.7.

> ⚠️ **Mise à jour (21 novembre 2026) :** sur un nœud unique, OpenSearch finit par atteindre sa limite de 1000 shards et refuse alors de créer les index du jour, sans alerte visible. Voir la section [11. Limite de 1000 shards](#11-limite-de-1000-shards-sur-un-nœud-unique).

> ⚠️ **Mise à jour (décembre 2026) :** les mises à jour automatiques d'UTMStack ont arrêté la réponse automatique du lab pendant 21 heures. Elles sont désormais désactivées et appliquées à la main : voir la section [12. Mettre à jour UTMStack à la main](#12-mettre-à-jour-utmstack-à-la-main).

## 📋 Table des matières

1. [Paramètres de la machine virtuelle](#1-paramètres-de-la-machine-virtuelle)
2. [Bug critique : DHCP](#2-bug-critique--le-dhcp-fait-planter-linstallateur)
3. [Procédure d'installation](#3-procédure-dinstallation)
   - [3.1 Boot depuis l'ISO](#31-boot-depuis-liso)
   - [3.2 Configuration réseau](#32-configuration-réseau-dans-linstallateur)
   - [3.3 Reconnexion carte réseau](#33-reconnexion-de-la-carte-réseau-dans-vmware)
   - [3.4 Configuration du profil](#34-configuration-du-profil-utilisateur)
4. [Première connexion SSH](#4-première-connexion-ssh-avec-putty)
5. [Vérification de l'installation](#5-vérification-de-linstallation)
   - [5.1 Lancement manuel](#51-lancement-manuel-de-linstallateur-si-nécessaire)
6. [Optimisations post-installation](#6-optimisations-post-installation)
7. [Ports importants](#7-ports-importants)
8. [Snapshots recommandés](#8-snapshots-recommandés)
9. [Credentials](#9-credentials)
10. [RAM minimum réelle : la leçon du 29 juin 2026](#10-ram-minimum-réelle--la-leçon-du-29-juin-2026)
11. [Limite de 1000 shards sur un nœud unique](#11-limite-de-1000-shards-sur-un-nœud-unique)
12. [Mettre à jour UTMStack à la main](#12-mettre-à-jour-utmstack-à-la-main)

---

## 1. Paramètres de la machine virtuelle

Créer une nouvelle VM dans VMware Workstation avec les paramètres suivants :

| Paramètre | Valeur |
|-----------|--------|
| Système d'exploitation | Linux → Ubuntu 64-bit |
| RAM (installation) | 14336 MB : minimum requis par l'installateur |
| RAM (post-install) | 10240 MB : réduire après installation |
| vCPU | 1 socket × 4 cœurs |
| Disque | 150 GB SATA : thin provisioning |
| Firmware | UEFI |
| Réseau | Personnalisé (VMnet selon l'environnement) |
| Contrôleur I/O | LSI Logic (SCSI) |
| CD/DVD | SATA : pointer vers l'ISO UTMStack v11 |

> ⚠️ **État du périphérique : DÉCOCHER « Connecté » sur la carte réseau avant de démarrer la VM.**

---

## 2. Bug critique : le DHCP fait planter l'installateur

### Symptôme

- L'installateur ISO démarre
- Une barre orange avec `[Help]` apparaît en haut de l'écran
- L'écran reste noir indéfiniment : le disque n'est jamais écrit

### Cause

Quand la carte réseau est connectée au démarrage, le serveur DHCP du réseau répond avant que l'installateur puisse configurer son environnement réseau interne, causant un conflit fatal dans le processus cloud-init d'autoinstall.

### Solution

Démarrer avec la carte réseau **déconnectée**. L'installateur affiche alors l'écran de configuration réseau permettant de saisir une IP statique, puis on reconnecte la carte dans VMware pendant l'installation.

---

## 3. Procédure d'installation

### 3.1 Boot depuis l'ISO

- Démarrer la VM (carte réseau déconnectée)
- Le menu GRUB apparaît automatiquement
- Sélectionner **« Install UTMStack v11 Community Edition »** → Entrée

### 3.2 Configuration réseau dans l'installateur

L'installateur détecte que la carte réseau est déconnectée et affiche : `disabled, autoconfiguration failed`.

- Cliquer sur l'interface réseau listée (ex : `ens33`)
- Sélectionner **« Edit IPv4 configuration »**
- Changer IPv4 Method de **Disabled → Manual**
- Remplir les champs :

| Champ | Exemple |
|-------|---------|
| Subnet | 192.168.1.0/24 |
| Address | 192.168.1.150 |
| Gateway | 192.168.1.254 |
| Name servers | 192.168.1.1, 8.8.8.8 |
| Search domains | mondomaine.local |

- Cliquer **« Save »**

### 3.3 Reconnexion de la carte réseau dans VMware

Pendant que l'installateur attend sur l'écran Network configuration :

- Dans VMware → **VM → Paramètres**
- Sélectionner la carte réseau
- Cocher **« Connecté »** dans « État du périphérique »
- Cliquer **OK**

> ℹ️ Utiliser `Alt+Tab` pour basculer entre VMware Settings et la console de la VM sans perdre le focus.

- Revenir dans l'installateur → **« Done »** ou **« Continue »**

### 3.4 Configuration du profil utilisateur

| Champ | Description |
|-------|-------------|
| Your name | Nom complet (ex : Admin UTMStack) |
| Your server's name | Nom de la machine (ex : utmstack) |
| Pick a username | Identifiant SSH (ex : admin) |
| Choose a password | Mot de passe sudo : **noter impérativement** |
| Confirm your password | Confirmation |

- L'installation Ubuntu se déroule automatiquement (10–20 minutes)
- La VM reboot automatiquement à la fin

> ℹ️ Après le reboot, le CD-ROM peut être éjecté dans les paramètres VMware.

---

## 4. Première connexion SSH avec PuTTY

| Paramètre | Valeur |
|-----------|--------|
| Hôte | IP statique configurée à l'étape 3.2 |
| Port | 22 |
| Utilisateur | Username saisi à l'étape 3.4 |
| Mot de passe | Password saisi à l'étape 3.4 |

Passer en root immédiatement après connexion :

```bash
sudo su
```

---

## 5. Vérification de l'installation

Environ 30 minutes après le début de l'installation, vérifier que tous les services UTMStack sont démarrés :

```bash
docker service ls
```

### Installation réussie : tous les services à 1/1

```
✅ utmstack_agentmanager              1/1
✅ utmstack_backend                   1/1
✅ utmstack_event-processor-manager   1/1
✅ utmstack_event-processor-worker    1/1
✅ utmstack_frontend                  1/1
✅ utmstack_node1                     1/1  ← OpenSearch
✅ utmstack_postgres                  1/1
✅ utmstack_user-auditor              1/1
✅ utmstack_web-pdf                   1/1
```

### Installation incomplète

```
❌ bash: docker: command not found
❌ Un ou plusieurs services à 0/1
❌ Aucun service listé
```

→ Lancer l'installateur manuellement (voir étape 5.1)

### 5.1 Lancement manuel de l'installateur (si nécessaire)

> ⚠️ Cette étape n'est nécessaire que si la vérification précédente indique une installation incomplète.

```bash
free -h          # Vérifier RAM disponible (minimum 12 GB libres)
sudo su
cd /opt/utmstack
./installer
```

Suivi en parallèle (second terminal PuTTY) :

```bash
tail -f /var/log/utmstack/installer.log
```

| Message affiché | Signification |
|-----------------|---------------|
| Generating Stack configuration... | Calcul de la distribution mémoire |
| Memory distribution successful | RAM suffisante : installation continue |
| Downloading images... | Téléchargement Docker (10–20 min) |
| Installing reverse proxy... | Configuration nginx |
| Initializing databases... | PostgreSQL + OpenSearch |
| Waiting for Backend to be ready... | Démarrage backend (2–3 min) |
| Generating Connection Key... | Génération token agents |
| Installation finished successfully. | Installation terminée ✔ |

**Erreur fréquente : RAM insuffisante :**
```
error balancing memory: insufficient memory: Available 7897MB < Total Minimum Required 11150MB
```
Solution : Power Off → augmenter à 14 GB dans VMware → relancer `./installer`

---

## 6. Optimisations post-installation

> ℹ️ Les étapes 6.4, 6.5 et 6.7 ne sont pas obligatoires si UTMStack dispose de 32 GB+. Les étapes 6.1, 6.2, 6.3 et 6.6 sont toujours recommandées.

### 6.1 Mise à jour du système d'exploitation

```bash
apt update && apt upgrade -y
```

### 6.2 Mises à jour de sécurité automatiques

```bash
apt install unattended-upgrades -y
dpkg-reconfigure --priority=low unattended-upgrades
```

### 6.3 Extension LVM : disque partiel par défaut

```bash
df -h /
lvextend -l +100%FREE /dev/mapper/ubuntu--vg-ubuntu--lv
resize2fs /dev/mapper/ubuntu--vg-ubuntu--lv
df -h /   # Résultat attendu : ~145 GB disponibles
```

### 6.4 Réduction mémoire OpenSearch (lab uniquement)

```bash
sed -i 's/OPENSEARCH_JAVA_OPTS=-Xms[0-9]*m -Xmx[0-9]*m/OPENSEARCH_JAVA_OPTS=-Xms1024m -Xmx1024m/' \
  /opt/utmstack/compose.yml
```

### 6.5 Suppression des réservations mémoire Docker (lab uniquement)

```bash
sed -i '/reservations:/{N;d;}' /opt/utmstack/compose.yml
```

### 6.6 Redéploiement avec les nouvelles configurations

```bash
export UTMSTACK_TAG=v11.2.8
docker stack deploy -c /opt/utmstack/compose.yml utmstack
docker service ls   # Vérifier 1/1
```

> ℹ️ `v11.2.8` était la version du lab au moment de l'écriture. Indiquer la version **réellement installée** (`grep version /utmstack/updates/version.json`) : une autre valeur changerait la version des conteneurs.

### 6.7 Réduction RAM VM à 10 GB (lab uniquement)

> ⚠️ **Voir impérativement la [section 10](#10-ram-minimum-réelle--la-leçon-du-29-juin-2026) avant d'appliquer cette étape.** 10 GB suffit au fonctionnement quotidien mais bloque silencieusement le service d'auto-mise à jour d'UTMStack.

- Power Off la VM UTMStack
- VM → Settings → Memory → **10240 MB**
- Power On : tous les services remontent automatiquement

---

## 7. Ports importants

| Port | Service | Usage |
|------|---------|-------|
| 443 / 10001 | Frontend | Interface web |
| 9000 | agentmanager | gRPC agents : contrôle |
| 9001 | agentmanager | HTTP agents |
| 50051 | event-processor-worker | gRPC : envoi logs agents |
| 8080 | event-processor-worker | HTTP |
| 8000 | event-processor-manager | HTTP |
| 7014 | Agent Windows | Réception syslog TCP/UDP |
| 7019 | Agent Windows | Suricata EVE JSON |

> ⚠️ Le port 7014 TCP doit être ouvert manuellement dans le Windows Firewall :

```powershell
New-NetFirewallRule -DisplayName "UTMStack Syslog TCP 7014" -Direction Inbound -Protocol TCP -LocalPort 7014 -Action Allow
```

---

## 8. Snapshots recommandés

| Nom du snapshot | Moment |
|-----------------|--------|
| UTMStack-v11.2.8-clean-install | Après installation + optimisations, avant agents |
| UTMStack-v11.2.8-operational | Après connexion de tous les agents et validation syslog |
| UTMStack-before-update | Avant chaque mise à jour manuelle de version (voir section 10) |

> ⚠️ Ne jamais restaurer un backup PostgreSQL d'une version antérieure dans une installation v11.2.8.

---

## 9. Credentials

| Accès | Valeur |
|-------|--------|
| Interface web | `https://<IP configurée>` |
| Username web | `admin` |
| Password web | Généré à l'installation : affiché en fin d'installateur |
| SSH user | Username saisi à l'étape 3.4 |
| SSH password | Password saisi à l'étape 3.4 |
| Admin interface | `https://<IP>:9090` |

> ⚠️ Le mot de passe admin est généré automatiquement et affiché **une seule fois** à la fin de l'installation. Le noter immédiatement.

---

## 10. RAM minimum réelle : la leçon du 29 juin 2026

### Ce que disait ce guide jusqu'ici

L'étape 6.7 recommandait de réduire la VM à **10 GB** après l'installation initiale, pour économiser des ressources sur un lab où UTMStack partage l'hôte avec d'autres VMs. Cette recommandation **reste valable pour le fonctionnement quotidien**, mais elle cache un piège sérieux découvert après plusieurs semaines d'exploitation continue.

### Le piège : `UTMStackComponentsUpdater`

UTMStack embarque un service systemd, **`UTMStackComponentsUpdater`**, qui tourne en arrière-plan en permanence et interroge toutes les 5 minutes le serveur de l'éditeur (`cm.utmstack.com`). Quand une nouvelle version lui est proposée, il tente automatiquement de télécharger les nouvelles images Docker et de redéployer la stack : **sans aucune notification ni demande de confirmation.**

Le problème : ce processus de mise à jour a besoin de faire tourner temporairement les **anciens et les nouveaux conteneurs en parallèle** pendant la transition, ce qui exige nettement plus de RAM que le fonctionnement normal.

Sur une VM réduite à 10 GB (conformément à l'étape 6.7), ce service échoue avec :

```
error balancing memory: insufficient memory: Available 9913MB < Total Minimum Required 11150MB. (System requires 12150MB)
```

### La conséquence : une boucle d'échec silencieuse de plusieurs semaines

Sans limite de tentatives, systemd relance ce service **toutes les 2 minutes, indéfiniment**, dès qu'une mise à jour est disponible. Sur un lab resté allumé 3 semaines sans interruption, ça représente plus de **14 500 tentatives échouées** : entièrement invisibles dans l'interface UTMStack, et qui ne produisent aucune alerte.

> ⚠️ **Risque concret observé en lab :** si une opération de maintenance manuelle (redémarrage de service, `docker stack deploy`) intervient pile au moment où ce cycle d'échec de l'updater tente sa propre opération de redéploiement, les deux processus entrent en collision sur le réseau overlay Docker Swarm. Résultat observé : DNS interne instable (`server misbehaving`), table de routage IPVS désynchronisée (`no destination available` affiché en boucle sur la console), et services applicatifs (notamment `agentmanager`, responsable du SOAR) qui crashent en boucle sans lien apparent avec la cause réelle. Le diagnostic de cet incident a nécessité une journée complète, alors que la cause racine était une simple limite de RAM insuffisante pour un service qu'on ne savait même pas actif.

### Ce qu'il faut retenir

| Recommandation | Étape 6.7 (obsolète) | Validé terrain |
|---|---|---|
| RAM en fonctionnement courant | 10 GB | 10 GB *(reste valable)* |
| RAM minimum pour que l'auto-updater réussisse | Non documenté | **12 GB minimum (12150 MB exactement)** |
| RAM recommandée si l'auto-updater reste actif | Non documenté | **16 GB** (marge de sécurité pour la transition ancien/nouveau conteneurs) |

### Deux stratégies possibles

**Stratégie A : Garder le mode économique (10 GB), désactiver l'auto-updater**

Recommandé si tu préfères gérer les mises à jour manuellement, à un moment choisi :

```bash
systemctl stop UTMStackComponentsUpdater
systemctl disable UTMStackComponentsUpdater
```

Pour mettre à jour quand tu le décides : remonter la VM à 16 GB, puis suivre la section [12](#12-mettre-à-jour-utmstack-à-la-main). Une fois la mise à jour terminée et le système stabilisé, redescendre la VM à 10 GB (étape 6.7).

**C'est la stratégie retenue dans le lab depuis le 4 décembre 2026**, et la raison n'est plus seulement la mémoire : une mise à jour non choisie peut casser le SOAR sans prévenir ([chapitre 05](05-soar.md#le-contrôle-de-sécurité-de-la-v114-2836)).

**Stratégie B : Allouer durablement 16 GB à la VM**

Recommandé si l'hôte dispose de la RAM nécessaire pour les autres VMs du lab en plus de celle-ci. Laisse l'auto-updater fonctionner normalement en arrière-plan, sans intervention, mais les versions s'installent alors sans relecture des changements.

### Vérifier l'état du service avant de décider

```bash
systemctl status UTMStackComponentsUpdater --no-pager
journalctl -u UTMStackComponentsUpdater --no-pager | tail -20
```

Si tu vois un `restart counter` élevé (plusieurs centaines ou milliers) accompagné de `error balancing memory`, c'est le signe que ce piège est déjà actif sur ton installation : applique l'une des deux stratégies ci-dessus avant qu'une opération de maintenance ne déclenche le même type d'incident.


---

## 11. Limite de 1000 shards sur un nœud unique

### Symptôme

Le 21 novembre 2026, après la mise à jour en v11.3.2, plus aucune alerte des règles NF n'apparaissait dans UTMStack depuis deux jours. Côté OPNsense, tout fonctionnait : Suricata tournait et `eve.json` contenait plus de 8 000 alertes NF. Côté OpenSearch, le dernier événement Suricata datait du 19 novembre à 23:59:55 UTC.

Une coupure franche à **minuit UTC** est le signe à reconnaître : c'est l'heure à laquelle UTMStack crée les index du jour (`v11-log-suricata-AAAA-MM-JJ`, `v11-alert-AAAA-MM-JJ`, etc.). La mise à jour n'était pas en cause.

### Cause

Le journal du conteneur OpenSearch (`utmstack_node1`) donne la cause exacte :

```
this action would add [2] total shards, but this cluster currently has [1000]/[1000] maximum shards open
```

OpenSearch limite par défaut le nombre de shards ouverts à 1000 par nœud (`cluster.max_shards_per_node`). L'installation UTMStack fonctionne sur **un seul nœud**, mais crée chaque index avec **une réplique**. Une réplique ne peut jamais être placée sur le même nœud que son original : elle reste non allouée (statut `yellow`), mais elle compte quand même dans la limite. Chaque index occupe donc deux places au lieu d'une.

Dans le lab, la limite a été remplie par les journaux d'audit du module de sécurité d'OpenSearch (`security-auditlog-*`) : un index par jour depuis l'installation, 159 index, **jamais supprimés**, car la rétention d'UTMStack ne s'applique qu'aux index `v11-*`.

Une fois la limite atteinte, la création des index du jour échoue, et le processeur d'événements d'UTMStack abandonne les écritures (`Bulk request completed with errors`) sans conserver les événements. **Les événements de la période sont perdus pour UTMStack**, les alertes aussi, et le SOAR ne voit plus rien. Aucune alarme ne le signale, puisque l'index des alertes ne peut pas être créé non plus.

### Diagnostic

```bash
CID=$(docker ps -qf name=utmstack_node1 | head -1)
g() { docker exec -i $CID curl -sk -K - "https://localhost:9200/$1" < /root/.os.curl; echo; }
g '_cat/indices/v11-*?h=index,docs.count,creation.date.string&s=creation.date:desc' | head -12
g '_cluster/health?filter_path=status,active_shards,unassigned_shards'
g '_cluster/settings?include_defaults=true&filter_path=*.cluster.max_shards_per_node'
```

Si `active_shards` + `unassigned_shards` atteint 1000, la limite est atteinte. Pour voir quelles familles d'index portent les répliques non allouées :

```bash
g '_cat/shards?h=index,prirep,state' | awk '$3=="UNASSIGNED"{print $1}' \
  | sed -E 's/[0-9]{4}[.-][0-9]{2}[.-][0-9]{2}.*$/<date>/' | sort | uniq -c | sort -rn
```

> ℹ️ Les commandes `_cat` doivent être envoyées en GET. Avec une option `-d`, curl envoie un POST et OpenSearch répond `Incorrect HTTP method`.

### Correction

**1. Supprimer les répliques des index UTMStack.** Elles n'ont jamais existé physiquement, aucune donnée n'est perdue :

```bash
docker exec -i $CID curl -sk -K - -X PUT -H 'Content-Type: application/json' \
  "https://localhost:9200/v11-*/_settings" -d '{"index":{"number_of_replicas":0}}' < /root/.os.curl
```

Dans le lab, les index Suricata ont été recréés et les événements sont revenus dans la minute.

**2. Mettre une rétention sur les journaux d'audit**, avec une politique ISM (Index State Management) qui retire la réplique, supprime l'index après 30 jours et s'applique d'elle-même aux nouveaux index (`ism_template`). Le fichier est dans le dépôt : [`configs/opensearch/ism-security-auditlog-30j.json`](https://github.com/doit4everyone/utmstack-lab/blob/main/configs/opensearch/ism-security-auditlog-30j.json).

```bash
docker exec -i $CID sh -c 'cat > /tmp/ism.json' < ism-security-auditlog-30j.json
docker exec -i $CID curl -sk -K - -X PUT -H 'Content-Type: application/json' \
  "https://localhost:9200/_plugins/_ism/policies/security-auditlog-30j" -d @/tmp/ism.json < /root/.os.curl
docker exec -i $CID curl -sk -K - -X POST -H 'Content-Type: application/json' \
  "https://localhost:9200/_plugins/_ism/add/security-auditlog-*" -d '{"policy_id":"security-auditlog-30j"}' < /root/.os.curl
```

La deuxième commande doit répondre `"failures":false`. ISM traite les index par cycles de quelques minutes : dans le lab, les 159 journaux d'audit sont passés à 29 en moins d'une heure.

**3. Rendre la correction durable.** Le modèle d'index d'UTMStack recrée une réplique sur chaque nouvel index. Le script cron [`scripts/utmstack-syslog-pipeline.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/utmstack-syslog-pipeline.sh), qui tourne déjà toutes les 5 minutes pour CrowdSec (chapitre 04), remet les répliques à 0 sur `v11-*`, `top_queries-*` et `.opendistro-ism-managed-index-history-*`, avec un appel par famille d'index.

> ⚠️ Les index système protégés (`.opendistro-ism-config`, `.opendistro-job-scheduler-lock`) refusent toute modification, même pour l'utilisateur `admin` (`security_exception`, code 403). Une requête qui les inclut est refusée **en bloc**, sans rien modifier sur les autres index : c'est pour cette raison que le script traite chaque famille séparément. Leurs 3 répliques non allouées restent, et le statut du cluster reste `yellow`, sans conséquence.

Résultat dans le lab : **379 shards actifs sur 1000**, une marge qui ne se remplit plus, puisque les index `v11-*` sont purgés par UTMStack et les journaux d'audit par ISM.

> ℹ️ **Depuis la v11.4.7**, UTMStack porte lui-même la limite à 30 000 shards et retire les répliques de ses index sur un nœud unique. Les étapes 1 et 3 ne sont donc nécessaires que sur une version plus ancienne. La rétention des journaux d'audit (étape 2) reste utile.

### Ce qu'il faut retenir

- Sur un nœud unique, les répliques ne servent à rien et consomment la moitié de la limite de shards.
- Tout ce qui crée un index par jour sans rétention finit par bloquer le cluster, même s'il ne s'agit que de quelques Mo par jour.
- **Une surveillance qui passe par UTMStack ne voit pas cette panne**, puisque UTMStack ne peut plus rien écrire. Il faut une vérification hors bande : absence d'événements Suricata depuis 30 minutes, part de la limite de shards utilisée.

---

## 12. Mettre à jour UTMStack à la main

Procédure utilisée dans le lab les 14, 22 et 25 décembre 2026, de la v11.4.2 à la v11.4.11. Compter 30 à 90 minutes. Toutes les commandes se lancent en root sur le serveur UTMStack.

### Ce qu'il faut savoir

- `UTMStackComponentsUpdater` reste désactivé. On le démarre seulement le temps de la mise à jour.
- **Le serveur de l'éditeur choisit la version suivante**, une à la fois ou avec un saut (11.4.2 → 11.4.8 le 22 décembre). Compter environ 10 minutes par version.
- Quand le journal affiche `Update available`, la mise à jour est déjà enregistrée : arrêter le service ne l'annule pas. **Le snapshot est la seule protection**, notamment contre un passage non voulu en v12, dont la migration ne reprend ni les flows SOAR ni les visualisations.
- Journal : `/utmstack/updates/logs/utmstack-updater.log`.

### 12.1 Préparer

1. Lire les notes des versions sur la [page GitHub d'UTMStack](https://github.com/utmstack/UTMStack/releases).
2. Prendre un snapshot de la VM.
3. Vérifier l'état de départ :

{% raw %}
```bash
docker service ls --format '{{.Name}} {{.Replicas}}'     # 9 services en 1/1
utmstack_installer --version
```
{% endraw %}

> ⚠️ Si `AirGap mode detected` s'affiche, le réseau n'est pas encore prêt. Attendre quelques minutes et relancer la commande avant de continuer.

### 12.2 Mettre le SOAR en pause

Chaque version redémarre le backend, qui rejouerait les alertes ouvertes (chapitre 05) :

```bash
PSQL="docker exec -i $(docker ps -qf name=utmstack_postgres) psql -U postgres -d utmstack"
$PSQL -c "UPDATE utm_alert_response_rule SET rule_active = false WHERE id IN (5000, 5001, 5002);"
```

### 12.3 Appliquer

Dans un premier terminal, suivre le journal :

```bash
tail -F /utmstack/updates/logs/utmstack-updater.log | grep --line-buffered -E 'Update available|Applying pending|Successfully applied|error'
```

Dans un second :

```bash
systemctl start UTMStackComponentsUpdater
```

| Message | Réaction |
|---|---|
| `could not reload the panel's nginx … service update paused` | attendu à chaque version, ne rien faire |
| `error applying setup … exit status 7` | OpenSearch n'était pas prêt ; le service réessaie seul. Arrêter si l'erreur revient deux fois sur la même version |
| `Successfully applied update` de la version visée | `systemctl stop UTMStackComponentsUpdater` tout de suite |
| `Update available: v12.` | arrêter le service et revenir au snapshot |
| Rien pendant 15 minutes | le serveur ne propose rien : voir 12.5 |

### 12.4 Relancer le SOAR et contrôler

`utmstack-pre-restart.sh` ([chapitre 05](05-soar.md#script-utmstack-pre-restartsh)) ferme les alertes des flows arrivées entre-temps, redémarre le backend une dernière fois, puis réactive les flows. (Dans le lab, ces étapes ont été faites à la main ; le script fait la même chose, avec un redémarrage de plus.) Ensuite :

{% raw %}
```bash
systemctl is-enabled UTMStackComponentsUpdater     # disabled
utmstack_installer --version
docker service ls --format '{{.Name}} {{.Replicas}} {{.Image}}'
docker exec -i $(docker ps -qf name=utmstack_node1 | head -1) curl -sk -K - \
  'https://localhost:9200/_cluster/health?filter_path=status,active_shards,unassigned_shards' < /root/.os.curl; echo
docker service logs --since 40m utmstack_backend 2>&1 | grep -ciE 'skipping alert|refusing to interpolate'     # 0
```
{% endraw %}

- OpenSearch peut rester **rouge** plusieurs minutes, le temps de rouvrir ses index, puis passer au **jaune**. Le jaune est l'état normal du lab : deux index système `.opendistro-*` gardent une réplique non placée.
- Vérifier que les règles natives désactivées le sont toujours, que les règles du lab sont actives et que les visualisations s'affichent.
- **Le SOAR n'est validé que par un cas réel** : une nouvelle ligne `START` suivie de `BAN` ou `SKIP` dans `/var/log/soar_ban.log`, sur OPNsense.

Prendre enfin un nouveau snapshot de l'état validé.

### 12.5 Quand le serveur ne propose rien

Le serveur de l'éditeur mémorise les mises à jour déjà livrées, sans connaître la version réellement installée. Après un retour à un snapshot plus ancien, il croit donc l'instance à jour, et le journal reste vide. Constaté le 25 décembre 2026.

L'installateur prévoit une application hors ligne. Exemple pour la v11.4.11 :

```bash
V=v11.4.11
systemctl stop UTMStackComponentsUpdater
cp -p /usr/local/bin/utmstack_installer /root/utmstack_installer.avant-maj
cp -p /utmstack/updates/version.json /root/version.json.avant-maj
curl -fL -o /root/installer-$V https://github.com/utmstack/UTMStack/releases/download/$V/installer
file /root/installer-$V          # exécutable ELF 64 bits attendu, pas une page HTML
install -m 755 /root/installer-$V /usr/local/bin/utmstack_installer
sed -i -E "s/\"version\": *\"v11[.0-9]*\"/\"version\": \"$V\"/" /utmstack/updates/version.json
echo "{\"id\":\"offline\",\"version\":\"$V\",\"edition\":\"community\",\"changelog\":\"Application manuelle\",\"update_locks\":\"\"}" > /utmstack/updates/pending-updates.json
```

Vérifier ensuite qu'OpenSearch est au moins **jaune** (commande de l'étape 12.4), puis démarrer le service, qui applique le fichier en attente :

```bash
systemctl start UTMStackComponentsUpdater
```

> ⚠️ **Ne pas démarrer le service tant qu'OpenSearch est rouge.** Sinon, l'application échoue avec `opensearch not ready`, et le service efface le fichier en attente sans réessayer. Il faut alors arrêter le service, attendre le jaune, recréer `pending-updates.json` et recommencer.

---

[← À qui s'adresse ce lab](00-public.md) | [Retour à l'index](../) | [Intégration Suricata →](02-suricata.md)
