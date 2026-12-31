---
title: "Règles Suricata avancées : suricata-update & NF Rules | DoIt4Everyone"
description: "Ajout de règles Suricata avancées sur OPNsense : suricata-update (stamus/lateral, tgreen/hunting, abuse.ch JA3), NF Rules networkforensic.dk, mode IPS drop, Spamhaus, CINS, règle custom DVR exploit, persistance."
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

# Règles Suricata avancées : suricata-update & NF Rules

> [← Retour à l'index](../)

> ⚠️ **Mise à jour du 27 décembre 2026.** Les trois tâches de 0 h 30 qui rechargeaient chacune Suricata (`kill -USR2`) sont remplacées par un seul script et un seul redémarrage, après un incident qui a privé le lab de détection pendant 19 heures. La règle à retenir est à la [Partie 7](#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde) : **après une modification de règles, on redémarre Suricata, on ne le recharge pas à chaud.**

---

## ⚠️ Prérequis critique : HOME_NET doit inclure le réseau WAN

Par défaut, OPNsense configure `HOME_NET` avec uniquement le réseau LAN. Si Suricata surveille l'interface WAN (vmx1 dans ce lab, em1 avec des cartes e1000), **toutes les règles `-> $HOME_NET` sont aveugles** sur le trafic WAN : les scanners, les attaques et les sondes ne sont jamais détectés.

**Symptôme :** les règles NF-Scanners (Shodan, Censys, BinaryEdge) ne déclenchent aucune alerte malgré un trafic de scan visible dans les logs.

**Fix :** OPNsense GUI → **Services → Intrusion Detection → Administration → Settings → Home Networks** → ajouter le réseau WAN :

```
10.100.1.0/24, 192.168.1.0/24
```

Vérification :
```bash
grep "HOME_NET" /usr/local/etc/suricata/suricata.yaml | head -1
# → HOME_NET: "[10.100.1.0/24,192.168.1.0/24]"
```

**Résultat après correction** : en 24h, 139 scans bloqués par les règles NF qui étaient précédemment invisibles :

| Scanner | Hits bloqués | SID |
|---|---|---|
| Stretchoid | 40 | 5034xxx |
| BinaryEdge 1 | 36 | 5034101 |
| BinaryEdge 2 | 36 | 5034104 |
| Visionheight | 17 | 5034xxx |
| ShadowServer | 10 | 5034xxx |
| SYN scans divers | 12 | 9000200 |
| Dshield blocklist | 23 | 2402000 |

> ℹ️ **Visibilité UTMStack** : les événements `event_type: alert` avec `action: blocked` remontent dans UTMStack et peuvent déclencher les corrélations. Les événements `event_type: drop` (un par paquet supprimé) y arrivent aussi, avec le bloc `alert` de la règle : pour compter les blocages sans doublon, voir le [chapitre 04](04-dashboards.md#tableau-de-bord-suricata).

---

## Stratégie et sources retenues

OPNsense gère nativement ET Open et Abuse.ch via **Services → Intrusion Detection → Administration → Download**. Ces sources couvrent l'essentiel. Pour aller plus loin sans compromettre la conformité nLPD, trois sources complémentaires ont été retenues :

| Source | Méthode | Contenu | Règles (juin 2026) |
|---|---|---|---|
| ET Open + Abuse.ch | UI OPNsense | Référence absolue | ~30 000 |
| suricata-update | CLI | Lateral movement, threat hunting, JA3 | ~1330 |
| NF Scanners | Script custom | Scanners connus (Shodan, Censys…) en `drop` | 222 |
| NF Local | Script custom | Threat hunting, C2, malware | 727 |
| NF Suricata | Script custom | JA3 fingerprints botnets/RAT | 6 |

> ℹ️ Ces nombres évoluent chaque semaine. Relevé du 27 décembre 2026 : 1 306 règles suricata-update, 255 NF Scanners, 827 NF Local, 6 NF Suricata.

**Rejeté : ET Pro Telemetry :** partage anonyme des alertes avec Proofpoint (USA). Non conforme nLPD pour un contexte PME suisse.

---

## Partie 1 : suricata-update

### Sources activées

```bash
suricata-update update-sources
suricata-update enable-source stamus/lateral    # Lateral movement SMB/DCERPC
suricata-update enable-source tgreen/hunting    # Threat hunting général
suricata-update enable-source etnetera/aggressive
suricata-update enable-source abuse.ch/sslbl-ja3
suricata-update disable-source et/open          # Déjà géré par OPNsense UI
```

> ⚠️ `abuse.ch/feodotracker` désactivé : déjà présent dans OPNsense (`abuse.ch.feodotracker.rules`).

> ⚠️ **`ptrules/open` (Positive Technologies) abandonnée le 1er décembre 2026.** Depuis début novembre 2026, le serveur `rules.ptsecurity.com` présente un certificat émis par le **Russian Trusted Root CA**, l'autorité racine de l'État russe, absente des magasins de certificats habituels : le téléchargement échoue (`CERTIFICATE_VERIFY_FAILED`) et suricata-update se rabat silencieusement sur la dernière copie en cache, qui ne sera plus jamais mise à jour. Ajouter cette autorité aux certificats de confiance du pare-feu n'est pas une option raisonnable. Positive Technologies figure par ailleurs sur la liste des sanctions du Trésor américain depuis avril 2021. La source a été désactivée (`suricata-update disable-source ptrules/open`), ce qui retire 433 règles. Les mouvements latéraux Windows restent couverts par `stamus/lateral`, et l'activité Active Directory par les règles de corrélation du chapitre 11.

### Conflit avec OPNsense : architecture

OPNsense génère `suricata.yaml` avec cette structure :

```yaml
default-rule-path: /usr/local/etc/suricata/opnsense.rules
rule-files:
  - suricata.rules          ← ignoré (écrasé par installed_rules.yaml)
include:
  - installed_rules.yaml    ← liste effective des fichiers chargés
```

**Solution :** sortir suricata-update directement dans `opnsense.rules/` et ajouter `suricata.rules` à `installed_rules.yaml`.

### disable.conf : exclure les règles DNP3 et les doublons

OPNsense désactive le protocole DNP3 (SCADA) : les règles correspondantes font échouer le chargement.

Le même fichier exclut les règles que suricata-update apporte en double. Les règles Feodo Tracker sont déjà chargées par OPNsense depuis `abuse.ch.feodotracker.rules`, et la source `etnetera/aggressive` embarque une copie de deux règles NF CobaltStrike (SID 5000001 et 5000002) déjà présentes dans `NF-local.rules`. Une règle chargée deux fois est refusée (`Duplicate signature`) : le Suricata en service l'ignore, mais le mode test `suricata -T` échoue (« Loading signatures failed »).

```bash
mkdir -p /var/lib/suricata/update
nano /var/lib/suricata/update/disable.conf
```

Contenu :
```
re:SURICATA DNP3
# Doublons : déjà chargées depuis abuse.ch.feodotracker.rules (OPNsense)
re:Feodo Tracker
# Doublons : copies NF CobaltStrike apportées par etnetera/aggressive, déjà dans NF-local.rules
5000001
5000002
```

Pour vérifier qu'aucun doublon ne reste actif dans le fichier fusionné :

```sh
grep -cE '^alert.*sid:(900513699|5000001|5000002);' /usr/local/etc/suricata/opnsense.rules/suricata.rules
```

Le résultat doit être `0`.

### Déploiement

```bash
suricata-update \
  --disable-conf /var/lib/suricata/update/disable.conf \
  -o /usr/local/etc/suricata/opnsense.rules \
  --no-test

cp /usr/local/etc/suricata/opnsense.rules/suricata.rules /usr/local/etc/suricata/rules/suricata.rules
echo " - suricata.rules" >> /usr/local/etc/suricata/installed_rules.yaml
service suricata restart
```

> ⚠️ **Copie dans `rules/` indispensable (décembre 2026) :** à chaque installation de règles (démarrage, « Apply » dans l'interface, mise à jour), OPNsense recopie tous les fichiers de son dossier source `/usr/local/etc/suricata/rules/` vers `opnsense.rules/`. Dans ce lab, une ancienne copie non filtrée de `suricata.rules` (juin 2026) s'y trouvait : elle écrasait le résultat de suricata-update à chaque démarrage et annulait `disable.conf` (règles exclues revenues, erreurs DNP3, 412 règles obsolètes rechargées). Copier le résultat filtré dans `rules/` garantit qu'OPNsense recopie la bonne version. Pour vérifier après un redémarrage ou un Apply, une règle exclue doit rester commentée dans les deux fichiers :
>
> ```sh
> grep 'sid:2270000;' /usr/local/etc/suricata/rules/suricata.rules /usr/local/etc/suricata/opnsense.rules/suricata.rules | cut -c1-80
> ```
>
> (2270000 est la première règle DNP3 ; le résultat doit commencer par `# alert` dans les deux fichiers.)

> ℹ️ **Correction (décembre 2026) :** une version précédente de ce chapitre attribuait l'échec du mode `-T` à la redéfinition de `rule-files` par `installed_rules.yaml`. Cette redéfinition ne produit qu'un message d'information. L'échec venait des règles en double (voir `disable.conf` ci-dessus) : une fois les doublons exclus, `suricata -T` réussit. `--no-test` reste conseillé dans le script hebdomadaire, car le test complet charge un second moteur de 175 000 règles pendant plusieurs minutes, lourd pour un pare-feu qui dispose de peu de mémoire.

> ℹ️ Sur OPNsense, le résultat de `suricata -T` ne s'affiche pas à l'écran : il est écrit dans le journal du jour (`/var/log/suricata/latest.log`), où il faut chercher « Configuration provided was successfully loaded » ou « Loading signatures failed ».

### Script de mise à jour

Le script est dans le dépôt : [`scripts/update-suricata-rules.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/update-suricata-rules.sh). Il met à jour les sources, applique `disable.conf`, copie le résultat dans le dossier source d'OPNsense et vérifie `installed_rules.yaml`.

```sh
fetch -o /conf/update-suricata-rules.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/update-suricata-rules.sh
cp /conf/update-suricata-rules.sh /usr/local/bin/ && chmod +x /usr/local/bin/update-suricata-rules.sh
cp /var/lib/suricata/update/disable.conf /conf/suricata-update-disable.conf
```

Il ne recharge plus Suricata : les nouvelles règles sont prises en compte au redémarrage du lundi à 5 h (Partie 7).

### Cron : lundi 3h

Dans `/etc/cron.d/suricata-update`, avec une copie dans `/conf/suricata-update` :

```
0	3	*	*	1	root	/usr/local/bin/update-suricata-rules.sh >> /var/log/suricata-update.log 2>&1
```

---

## Partie 2 : NF Rules (networkforensic.dk)

> ℹ️ Les listes NF prennent du retard sur les scanners qui ajoutent des sondes : en novembre 2026, une adresse Modat sur trois leur échappait. Le [chapitre 12](12-scanners-internet.html) mesure leur couverture réelle et complète les trous par des règles locales dans `custom.rules` (SID 1000048 à 1000050 et 1000060 à 1000079), régénérées chaque semaine quand une liste officielle existe.

### Source

[https://networkforensic.dk/SNORT/default.html](https://networkforensic.dk/SNORT/default.html) : règles écrites en format Snort, mises à jour régulièrement.

| Fichier ZIP | Contenu | Conversion |
|---|---|---|
| `NF-Scanners.zip` | 222 règles Snort en juin 2026 : 80 scanners connus | flow + `alert` → `drop` |
| `NF-local.zip` | 729 règles Snort en juin 2026 : threat hunting général | flow uniquement |
| `NF-Suricata.zip` | 6 règles Suricata natives : JA3 botnets/RAT | aucune |

### Pourquoi `drop` pour NF-Scanners

En mode `alert` + SOAR, le scanner reçoit une réponse avant le ban → il sait que l'IP existe. En mode `drop` IPS direct, le paquet est bloqué immédiatement sans réponse → invisibilité totale. Suricata en mode IPS sur OPNsense exécute réellement le `drop`.

> ℹ️ Les règles `drop` génèrent quand même un événement dans `eve.json` avec `alert_action: blocked` : UTMStack voit toujours l'alerte.

### Conversions Snort → Suricata 8.x

| Problème | Correction sed |
|---|---|
| `flow:to_server,established` | → `flow:established,to_server` |
| `flow:from_server,established` | → `flow:established,from_server` |
| `flow:from_client,established` | → `flow:established,to_server` |
| `flow:established, to_server` (espace) | → sans espace |
| `;;` double point-virgule | → `;` |
| `flowbits:noalert` | → `noalert` |
| `dsize:X<>Y content:` (semicolon manquant) | → `dsize:X<>Y; content:` |

**SIDs désactivés (incompatibles Suricata 8.x) :**
- `5017877` : PCRE invalide (`\m` non supporté par pcre2)
- `5050006` : sticky buffer incompatible

**SID remplacé par une règle locale :** `5018812` (« Exe file masquerading using Right-to-Left Override »). Elle cherche, n'importe où dans une réponse HTTP, le texte « This program cannot be run in DOS mode » écrit à l'envers. Dans le lab, elle a produit 501 alertes en 7 jours, toutes sur des téléchargements de Windows Update. Le script l'écarte, et la règle locale `1000047` de `custom.rules` la remplace : même condition, avec `flowbits:isnotset,ET.INFO.WindowsUpdate;` en plus.

### Script de mise à jour

Le script est dans le dépôt : [`scripts/update-nf-rules.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/update-nf-rules.sh). L'adresse WAN du lab, `192.168.1.203`, y est à remplacer par la vôtre **avant** le premier lancement. Il télécharge les trois archives, affiche leur empreinte SHA1, applique les conversions ci-dessus, passe NF-Scanners en `drop`, exclut le WAN d'OPNsense de la règle NGROK (voir la Partie 3), puis garde une copie dans `/conf/`.

```sh
fetch -o /conf/update-nf-rules.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/update-nf-rules.sh
grep -n '192.168.1.203' /conf/update-nf-rules.sh
```

Remplacer l'adresse dans le fichier, puis :

```sh
cp /conf/update-nf-rules.sh /usr/local/bin/ && chmod +x /usr/local/bin/update-nf-rules.sh
/usr/local/bin/update-nf-rules.sh
```

> ℹ️ C'est le seul script qui recharge encore Suricata à chaud, parce qu'il est aussi lancé hors planning quand OPNsense efface les fichiers NF (voir [Persistance : Problème connu](#persistance--problème-connu)). Le redémarrage du lundi à 5 h libère ensuite la mémoire.

### Cron : lundi 4h (décalé de suricata-update)

```
# /etc/cron.d/nf-rules
0	4	*	*	1	root	/usr/local/bin/update-nf-rules.sh >> /var/log/nf-rules-update.log 2>&1
```

### Persistance après mises à jour OPNsense : mécanisme syshook

#### Comment fonctionne un syshook OPNsense

OPNsense exécute au démarrage tous les scripts présents dans `/usr/local/etc/rc.syshook.d/start/` par ordre alphabétique. Ces scripts sont des hooks de boot personnalisés : l'équivalent d'un `rc.local` sous Linux. Le préfixe numérique (`98-`) détermine l'ordre d'exécution (après les services système).

**Persistance du hook lui-même :** `/usr/local/etc/` a survécu aux mises à jour d'OPNsense faites dans le lab. En revanche, une **réinstallation complète** ou une **migration vers une nouvelle VM** efface ce répertoire. La stratégie retenue : sauvegarder le hook dans `/conf/` (toujours persistant, inclus dans les backups OPNsense XML) et le redéployer manuellement si nécessaire.

#### Création initiale du hook

Le hook complet, consolidé, est dans le dépôt : [`configs/opnsense/98-soar-ban`](https://github.com/doit4everyone/utmstack-lab/blob/main/configs/opnsense/98-soar-ban).

```sh
fetch -o /usr/local/etc/rc.syshook.d/start/98-soar-ban https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/configs/opnsense/98-soar-ban
```

Il restaure depuis `/conf/` :

| Élément | Fichiers dans `/conf/` |
|---|---|
| Script du SOAR ([chapitre 05](05-soar.md)) | `soar_ban.sh` |
| suricata-update : script, cron, exclusions | `update-suricata-rules.sh`, `suricata-update`, `suricata-update-disable.conf` |
| Règles NF | `NF-Scanners.rules`, `NF-local.rules`, `NF-Suricata.rules` |
| Suppressions (Partie 3) | `threshold.config` ; la directive `threshold-file` est ajoutée au `suricata.yaml` en place, et `/conf/suricata.yaml` ne sert que de secours |
| Règles locales (Partie 6 et [chapitre 12](12-scanners-internet.html)) | `custom.rules`, `custom-rules-fix.sh`, `modat-rule-update*`, `binaryedge-rule-update*` |
| Redémarrage nocturne et chien de garde (Partie 7) | `suricata-drop-fix` |

> ⚠️ Retirez du hook les lignes dont vous n'avez pas le fichier dans `/conf/`. Le hook ne restaure ni `update-nf-rules.sh` ni son cron : après une réinstallation, refaites les étapes « Script de mise à jour » et « Cron » ci-dessus.

```bash
chmod +x /usr/local/etc/rc.syshook.d/start/98-soar-ban
```

#### Sauvegarde dans /conf/

```bash
cp /usr/local/etc/rc.syshook.d/start/98-soar-ban /conf/98-soar-ban
```

`/conf/` est inclus dans les backups XML OPNsense (**System → Configuration → Backups**). En cas de réinstallation, restaurer le backup XML suffit à récupérer `/conf/98-soar-ban`, puis redéployer manuellement :

```bash
cp /conf/98-soar-ban /usr/local/etc/rc.syshook.d/start/98-soar-ban
chmod +x /usr/local/etc/rc.syshook.d/start/98-soar-ban
```

#### Vérification

```bash
sh -n /usr/local/etc/rc.syshook.d/start/98-soar-ban  # syntaxe OK si aucune sortie
sh /usr/local/etc/rc.syshook.d/start/98-soar-ban      # test d'exécution manuelle
```

---

## Partie 3 : Réduction du bruit avec threshold.config

### Contexte

OPNsense ne configure pas `threshold.config` par défaut. Le fichier n'est pas référencé dans `suricata.yaml` généré automatiquement : Suricata l'ignore complètement même s'il existe sur disque.

Sans ce mécanisme, certaines signatures légitimes mais très répétitives (Mirai botnet, wget injection par le même bot, anomalies TCP) génèrent des dizaines d'alertes par heure sans valeur ajoutée.

> ⚠️ `threshold.config` se charge **uniquement au démarrage de Suricata** : un `kill -USR2` (rechargement des règles) ne le relit pas. Toute modification nécessite `service suricata restart`. Garder une copie dans `/conf/threshold.config`, restaurée au démarrage par le hook.

### Création du fichier threshold.config

```bash
nano /usr/local/etc/suricata/threshold.config
```

Deux types d'entrées :

**`suppress`** : supprime complètement les alertes d'un SID :
```
suppress gen_id 1, sig_id 2210008
```

**`threshold`** : limite à N alertes par source/heure :
```
threshold gen_id 1, sig_id 2610808, type threshold, track by_src, count 1, seconds 3600
```

### Suppressions et thresholds en place

```
# Bruit TCP/HTTP infrastructure : supprimés le 2026-06-03
# SURICATA STREAM anomalies (TCP normal avec middleboxes/NAT)
suppress gen_id 1, sig_id 2221010   # HTTP unable to match response
suppress gen_id 1, sig_id 2210008   # STREAM 3way SYN resend
suppress gen_id 1, sig_id 2210022   # STREAM anomalie
suppress gen_id 1, sig_id 2210023   # STREAM anomalie
suppress gen_id 1, sig_id 2210024   # STREAM anomalie
suppress gen_id 1, sig_id 2210025   # STREAM anomalie
suppress gen_id 1, sig_id 2210026   # STREAM anomalie
suppress gen_id 1, sig_id 2210027   # STREAM anomalie
suppress gen_id 1, sig_id 2210028   # STREAM anomalie
suppress gen_id 1, sig_id 2210042   # STREAM ESTABLISHED SYN resend
suppress gen_id 1, sig_id 2210043   # STREAM SYNACK wrong ack
suppress gen_id 1, sig_id 2210044   # STREAM TIMEWAIT anomalie
suppress gen_id 1, sig_id 2210045   # STREAM Packet invalid timestamp

# Thresholds : 1 alerte par IP source par heure
# TGI HUNT wget injection (Mirai botnet en boucle)
threshold gen_id 1, sig_id 2610808, type threshold, track by_src, count 1, seconds 3600
threshold gen_id 1, sig_id 2610850, type threshold, track by_src, count 1, seconds 3600

# Faux positif : OPNsense External IP lookup (ipify.org)
suppress gen_id 1, sig_id 2047703, track by_src, ip 192.168.1.203

# Faux positif : NF AsyncRAT 5021607 sur Microsoft Teams (plages officielles M365, ID 11 et 12), 2026-12-01
suppress gen_id 1, sig_id 5021607, track by_either, ip 52.112.0.0/14
suppress gen_id 1, sig_id 5021607, track by_either, ip 52.122.0.0/15
```

> ℹ️ La règle NF 5021607 (« AsyncRAT - Server Running on internal network ») se déclenchait sur les connexions de Microsoft Teams : le certificat présenté était bien celui de `teams.microsoft.com`, émis par Microsoft, et la destination appartient à `52.122.0.0/15`, plage officielle de Teams. Derrière le NAT, la même connexion apparaissait deux fois (depuis le poste en LAN et depuis l'adresse NAT). `track by_either` couvre les deux sens du flux. La règle reste active vers toute autre destination.

> ⚠️ **`suppress` ne fonctionne PAS sur les règles `drop`** : testé avec SID 7000005 (NGROK JA3). Le suppress empêche l'`alert` mais le `drop` continue de fire. Pour les règles `drop`, modifier la source de la règle directement (voir section NF-Suricata ci-dessous).

| Type de règle | suppress/threshold | Modification directe |
|---|---|---|
| `alert` | ✅ fonctionne | pas nécessaire |
| `drop` | ❌ ne fonctionne pas | ✅ modifier la règle |

### Faux positif NGROK JA3 : CrowdSec CAPI (règle drop)

CrowdSec (écrit en Go) utilise un fingerprint JA3 identique à NGROK (aussi en Go). La règle NF SID 7000005 (`drop`) bloque les connexions CrowdSec CAPI sortantes d'OPNsense.

**Le `suppress` dans threshold.config ne fonctionne pas** sur cette règle `drop`. Fix : modifier la règle directement dans `NF-Suricata.rules` pour exclure l'IP WAN d'OPNsense :

```
# Avant (bloque tout $HOME_NET, y compris OPNsense)
drop tls $HOME_NET 1024: -> $EXTERNAL_NET 443 (msg:"NF - NGROK Tunnels - JA3 match"; ...

# Après (exclut OPNsense WAN)
drop tls [$HOME_NET,!192.168.1.203] 1024: -> $EXTERNAL_NET 443 (msg:"NF - NGROK Tunnels - JA3 match"; ...
```

Cette modification est automatiquement réappliquée par `update-nf-rules.sh` après chaque mise à jour des règles NF (voir section Partie 2).

### Déclaration dans suricata.yaml

OPNsense ne référence pas automatiquement `threshold.config`. Il faut ajouter la directive manuellement :

```bash
nano /usr/local/etc/suricata/suricata.yaml
```

Ajouter `threshold-file` juste après `default-rule-path` :

```yaml
default-rule-path: /usr/local/etc/suricata/opnsense.rules
threshold-file: /usr/local/etc/suricata/threshold.config
rule-files:
  - suricata.rules
```

> ⚠️ **Ne pas utiliser sed** pour cette modification : la syntaxe `\n` et les chemins avec `/` sont problématiques sur FreeBSD/csh.

Vérification :
```bash
grep "threshold-file" /usr/local/etc/suricata/suricata.yaml
```

Puis restart (obligatoire : `kill -USR2` ne recharge pas threshold.config) :
```bash
service suricata restart
```

### Persistance : OPNsense régénère suricata.yaml

OPNsense régénère `suricata.yaml` lors des mises à jour et des changements de réglages, et supprime alors la directive `threshold-file`. Au démarrage, si la directive manque, le hook `98-soar-ban` l'ajoute au fichier en place, ce qui conserve les réglages faits dans l'interface. Une copie complète sert de secours, au cas où l'ajout ne serait pas possible :

```bash
# Après avoir configuré threshold-file manuellement
cp /usr/local/etc/suricata/suricata.yaml /conf/suricata.yaml
```

> ⚠️ Après tout changement de réglages Suricata dans l'interface, vérifier que `threshold-file` est toujours présent, puis refaire `cp /usr/local/etc/suricata/suricata.yaml /conf/suricata.yaml`. La copie de secours reste ainsi à jour.

---

## Partie 4 : Spamhaus DROP en mode drop

> ℹ️ Deux flux sont souvent confondus sous ce titre. **Spamhaus** (`ET DROP Spamhaus…`, fichier `drop.rules`) est livré en `alert` : la conversion ci-dessous est nécessaire. **Dshield** (`ET DROP Dshield…`, sid 2402000, fichier `dshield.rules`) est déjà livré en `drop` : rien à faire.

### Problème

Les règles ET DROP de Spamhaus sont en mode `alert` par défaut. Les IPs les plus dangereuses d'Internet passent le firewall : elles sont détectées mais **pas bloquées**.

### Correction

```bash
sed -i '' 's/^alert/drop/' /usr/local/etc/suricata/opnsense.rules/drop.rules
service suricata restart

# Vérifier
grep -c "^drop" /usr/local/etc/suricata/opnsense.rules/drop.rules
grep -c "^alert" /usr/local/etc/suricata/opnsense.rules/drop.rules
```

### Persistance

Le téléchargement nocturne des règles (minuit) remet `drop.rules` en mode `alert`. La conversion est refaite chaque nuit à 0 h 30 par `suricata-nightly-fix.sh` (Partie 7).

---

## Partie 5 : CINS Active Threat Intelligence en mode drop

### Problème

Comme Spamhaus (Partie 4), le flux **ET CINS Active Threat Intelligence** (`ciarmy.rules` : CINS Army, liste de réputation IP) est livré par Emerging Threats en mode `alert`. Les IP listées comme malveillantes par CINS traversent donc le firewall sans être bloquées :

```
event.alert.action: allowed
event.alert.metadata.tag: CINS
event.alert.signature: "ET CINS Active Threat Intelligence Poor Reputation IP group X"
```

Volume mesuré : **299 règles** au format `alert ip [...] any -> $HOME_NET any` dans `ciarmy.rules`, organisées en groupes (`group 1` à `group N`).

### Correction : sed ciblé

À la différence de la Partie 4 (transformation globale de `drop.rules`), le `sed` vise le format `alert ip` propre à `ciarmy.rules`, pour ne pas toucher d'autres syntaxes de règles éventuellement présentes dans le même fichier :

```bash
cp /usr/local/etc/suricata/opnsense.rules/ciarmy.rules /conf/ciarmy.rules.backup-`date +%Y%m%d`
sed -i '' 's/^alert ip/drop ip/' /usr/local/etc/suricata/opnsense.rules/ciarmy.rules
service suricata restart

# Vérifier
grep -c "^drop ip"  /usr/local/etc/suricata/opnsense.rules/ciarmy.rules   # → 299
grep -c "^alert ip" /usr/local/etc/suricata/opnsense.rules/ciarmy.rules   # → 0
```

> ⚠️ Utiliser des **backticks**, pas `$()` : csh (shell par défaut OPNsense) ne supporte pas la substitution de commande au format bash et renvoie `Illegal variable name.`

### Persistance

`ciarmy.rules` est téléchargé de nouveau presque chaque nuit, en mode `alert`. La conversion est refaite à 0 h 30 par `suricata-nightly-fix.sh` (Partie 7).

### Pourquoi 299 règles individuelles plutôt qu'une transformation via l'UI

OPNsense permet de basculer une règle individuelle Alert/Drop via Services → Intrusion Detection → Administration → Rules, mais sans action groupée par fichier source. Avec 299 règles à traiter, le `sed` reste la seule approche réaliste : l'UI étant réservée à des ajustements ponctuels sur une poignée de règles.

### Validation en conditions réelles

Dans le Log Explorer d'UTMStack, une adresse CINS bloquée apparaît avec `event.alert.action` = `blocked`.

> ℹ️ Le blocage par Suricata ne déclenche pas à lui seul un ban CrowdSec : le flow 5001 réagit aux événements d'anomalie, et le flow 5002 aux attaques que Suricata a laissées passer. Une même adresse peut toutefois être bannie pour une autre raison, par exemple sa réputation (flow 5000). Le détail des flows est au [chapitre 05](05-soar.md).

Une fois bloqué côté Suricata, le trafic CINS bascule de `action: allowed` à `action: blocked` : il devient alors éligible aux exclusions de bruit posées côté règles de corrélation UTMStack, voir [annexe : Réduction du bruit, règles de corrélation UTMStack](correlation-rules-tuning.md).

---

## Partie 6 : règle custom pour l'exploitation DVR/NVR (r00ts3c / ViewLog.asp)

### Contexte : pourquoi bloquer alors que la philosophie du lab est d'observer

Ce lab suit une règle générale (voir l'annexe [Réduction du bruit, règles de corrélation UTMStack](correlation-rules-tuning.md)) : bloquer sur réputation IP confirmée, mais seulement **observer** sur anomalie comportementale, pour éviter de bloquer par erreur du trafic légitime (Google, Azure, scanners de sécurité...) sur la base d'un simple pattern suspect.

Le cas rencontré ici est une exception délibérée à cette règle, parce qu'il ne présente **aucune ambiguïté** :

```
event.http.hostname: 127.0.0.1
event.http.url: /cgi-bin/ViewLog.asp
event.http.http_user_agent: r00ts3c-owned-you
```

C'est une tentative d'exploitation d'une vulnérabilité connue sur des DVR/NVR en marque blanche (endpoint `ViewLog.asp`), avec un User-Agent auto-signé par un botnet/scanner automatisé : aucun logiciel légitime n'envoie jamais `r00ts3c-owned-you` comme User-Agent. Volume observé : **12 tentatives en une journée, depuis 3 IP distinctes** (Italie, Hong Kong, Chine), certaines en GET, d'autres en POST, ce qui est cohérent avec un botnet distribué qui scanne Internet en continu, pas un acteur unique ciblant ce lab spécifiquement.

### Choix du SID : vérifier avant d'écrire

Avant d'ajouter une règle custom, vérifier qu'aucun SID de la plage utilisée n'est déjà pris ailleurs (ce lab réutilise la tranche `7000000+` depuis NGROK JA3 dans `NF-Suricata.rules`) :

```bash
grep -rhoE "sid:70000[0-9]+" /usr/local/etc/suricata/opnsense.rules/ | sort -u
grep -rhoE "sid:70000[0-9]+" /usr/local/etc/suricata/rules/ | sort -u
```

> ℹ️ Une plage de SID partagée entre plusieurs fichiers de règles (`NF-Suricata.rules`, `custom.rules`, etc.) n'implique pas que chaque fichier contienne une suite continue : les SID 7000001 à 7000006 rencontrés ici vivent dans d'autres fichiers, `custom.rules` ne contient que le SID retenu ci-dessous.

### Règle : syntaxe Suricata 8.x avec sticky buffers

Ajouter la règle dans la copie de référence, `/conf/custom.rules`. Le fichier actif, `opnsense.rules/custom.rules`, est réécrit chaque nuit (voir plus bas) : il ne faut pas le modifier directement.

```
drop http $EXTERNAL_NET any -> $HOME_NET any (msg:"CUSTOM DROP - r00ts3c ViewLog.asp DVR exploit attempt"; flow:established,to_server; http.user_agent; content:"r00ts3c-owned-you"; http.uri; content:"/cgi-bin/ViewLog.asp"; classtype:attempted-admin; sid:7000007; rev:1;)
```

Puis l'appliquer, avec le script de la [Partie 7](#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde), qui copie le fichier et redémarre Suricata :

```sh
sh /conf/suricata-nightly-fix.sh
```

Vérification (chercher la confirmation de démarrage complet, pas seulement l'absence d'erreur) :
```bash
grep -i "engine started" /var/log/suricata/latest.log | tail -1
```

### ⚠️ Découverte : `custom.rules` est réinitialisé chaque nuit à minuit

**Constaté le 2026-07-08** : la règle, ajoutée et vérifiée la veille au soir (fichier actif + backup `/conf/` identiques via `diff`), avait disparu le lendemain matin, remplacée par des dizaines de répétitions du seul commentaire d'en-tête du fichier, sans plus aucune règle réelle.

```bash
ls -la /usr/local/etc/suricata/opnsense.rules/custom.rules
# -rw-r--r--  1 root wheel  4226 Jul  8 00:00 ...
```

L'horodatage à **00:00 pile** confirme la cause : OPNsense régénère `custom.rules` à minuit, dans le même cycle que le téléchargement nocturne des règles qui réinitialise déjà `drop.rules` (Partie 4). Le hook `98-soar-ban` ne s'exécute qu'**au démarrage du système** : il ne protège pas contre ce cycle de régénération qui survient indépendamment de tout reboot. Un `uptime` au moment de la découverte confirmait que le système n'avait pas redémarré depuis la veille au soir, écartant toute autre explication.

> ℹ️ Ce parallèle avec la découverte faite côté UTMStack (les règles de corrélation, elles aussi réinitialisées par un simple redémarrage de conteneur sans reboot complet : voir l'annexe correlation-rules-tuning.md) illustre un principe général valable des deux côtés de l'infrastructure : une protection uniquement au boot ne suffit jamais à elle seule, il faut aussi couvrir les cycles de régénération propres à chaque système.

### Persistance

La copie de référence est `/conf/custom.rules` : c'est elle que l'on modifie. Elle est restaurée au démarrage par le hook, et chaque nuit à 0 h 30 par `suricata-nightly-fix.sh` (Partie 7).

Le petit script [`scripts/custom-rules-fix.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/custom-rules-fix.sh), appelé par les mises à jour de Modat et BinaryEdge ([chapitre 12](12-scanners-internet.html)), copie le même fichier sans toucher à Suricata.

Pour appliquer tout de suite une modification de `/conf/custom.rules` :

```sh
sh /conf/suricata-nightly-fix.sh
tail -2 /var/log/suricata-nightly-fix.log
```

### Vérification de la persistance : ne pas se fier à un seul test

Un premier `diff` identique entre le fichier actif et le backup peut donner un faux sentiment de sécurité si le backup lui-même a été fait à un mauvais moment (par exemple après que la source ait déjà été vidée par le cycle de minuit). Vérifier les deux dans l'ordre :

```bash
grep "7000007" /usr/local/etc/suricata/opnsense.rules/custom.rules
grep "7000007" /conf/custom.rules
diff /usr/local/etc/suricata/opnsense.rules/custom.rules /conf/custom.rules
```

Un `diff` silencieux confirme des fichiers strictement identiques, mais seulement si les deux contiennent bien la règle attendue, pas juste une absence commune.

> ℹ️ Le fichier accumule à chaque cycle de régénération une nouvelle copie du commentaire d'en-tête sans dédupliquer les précédentes : cosmétique, sans impact sur le fonctionnement de la règle. Pas d'action nécessaire, sauf préférence esthétique.

---

## Partie 7 : un seul redémarrage nocturne et un chien de garde

### Ce qui s'est passé le 26 décembre 2026

Le 26 décembre au soir, une vérification de routine montre que le dernier événement Suricata reçu par UTMStack date de 0 h 45, 19 heures plus tôt. Les autres sources arrivaient normalement, et rien n'avait donné l'alerte. Sur OPNsense, `dmesg` donne la cause :

```
… (suricata) … was killed: failed to reclaim memory
```

Le système avait tué, dans la même minute, `suricata`, `ntopng`, `netstat`, `crowdsec` et `crowdsec-firewall-bouncer`, sur une machine virtuelle de 8 Go.

La cause la plus probable est l'ancien montage de ce chapitre. Trois tâches cron (Spamhaus, CINS, règles locales) s'exécutaient à la même minute, 0 h 30, et chacune envoyait un `kill -USR2` à Suricata, une demi-heure après le rechargement de la mise à jour nocturne.

**Pourquoi le rechargement à chaud coûte cher :** Suricata construit le nouveau moteur de détection avant de libérer l'ancien, et la mémoire n'est pas rendue ensuite au système. Mesuré dans le lab :

| Situation | Mémoire résidente de Suricata |
|---|---|
| Après un rechargement à chaud | 6,2 Go |
| Après un redémarrage complet | 1,9 Go |
| 13 heures après un redémarrage nocturne | 1,97 Go |

### Le script de nuit

[`scripts/suricata-nightly-fix.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/suricata-nightly-fix.sh) remplace les trois tâches :

1. il attend la fin de la mise à jour des règles d'OPNsense (`rule-updater.py`), 20 minutes au plus ;
2. il restaure les trois fichiers NF depuis `/conf/` et les déclare dans `installed_rules.yaml` ;
3. il restaure `custom.rules`, passe Spamhaus et CINS en `drop` ;
4. il redémarre Suricata **une seule fois** ;
5. il vérifie que Suricata tourne et l'écrit dans `/var/log/suricata-nightly-fix.log`.

Contrepartie : l'inspection s'arrête environ une minute et demie par nuit.

Si un fichier NF manque dans `/conf/`, le script l'écrit dans son journal (`WARNING: … missing or empty`) et continue. Sans les règles NF de la Partie 2, ce message est normal.

### ⚠️ Incident du 30 décembre 2026 : Suricata redémarrait sans les règles NF

La première version du script, en service du 26 au 30 décembre 2026, ne restaurait pas les règles NF. **Si vous l'avez installée, remplacez-la.**

Trois mécanismes se combinaient :

1. à minuit, OPNsense supprime de `opnsense.rules/` les fichiers absents de son dossier source `rules/`, dont les trois fichiers NF ;
2. à 0 h 30 min 0 s, le script de nuit et le contrôle `nf-rules-check` partaient en même temps. Suricata démarrait à 0:30:03, les fichiers NF n'étaient prêts qu'à 0:30:05 ;
3. `update-nf-rules.sh` demandait alors un rechargement (`kill -USR2`), mais Suricata ignore ce signal pendant son démarrage.

Rien ne le signalait : Suricata tournait, et les fichiers NF étaient bien présents sur le disque, avec le bon nombre de règles. Seul le nombre d'alertes par heure le montrait :

| Période | Alertes « NF - Known Scanner » | Explication |
|---|---|---|
| 28 décembre, 4 h à 23 h | 320 | règles chargées par les tâches du lundi |
| 29 décembre, 0 h à 16 h | **0** | redémarrage de 0 h 30 sans les règles NF |
| 29 décembre, 17 h à 22 h | 278 | redémarrages d'OPNsense à 14 h 04 et 16 h 09 : les fichiers NF étaient déjà sur le disque |
| 30 décembre, 0 h à 12 h | **0** | de nouveau perdues à 0 h 30 |

La correction tient en deux points : le script de nuit remet les fichiers NF **avant** le redémarrage, et `nf-rules-check` ne tourne plus entre 0 h et 1 h (voir [Persistance : Problème connu](#persistance--problème-connu)).

**Validée la nuit du 31 décembre :** fichiers NF remis en place à 0:30:00, Suricata démarré à 0:30:03, et 61 alertes « NF - Known Scanner » entre 1 h et 10 h, là où il n'y en avait aucune les deux nuits précédentes.

Pour contrôler une installation, comparer l'heure des fichiers NF à celle du démarrage de Suricata. Les fichiers doivent être **plus anciens** :

```sh
ls -l /usr/local/etc/suricata/opnsense.rules/NF-*.rules
ps -axo lstart,command | grep '[s]uricata -D'
```

Puis compter les alertes NF par heure. Une nuit sans aucune ligne ne prouve rien à elle seule, car ces scanners passent par vagues, mais une journée entière est suspecte :

```sh
env LC_ALL=C grep -hF '"signature":"NF - Known Scanner' /var/log/suricata/eve.json | cut -c15-27 | sort | uniq -c
```

> ⚠️ **Ne pas copier les fichiers NF dans `rules/`**, contrairement à `suricata.rules` (Partie 1). L'idée semble plus simple, puisqu'OPNsense les réinstallerait lui-même. Mais il applique alors ses propres réglages : dans ce lab, un fichier de quatre règles `alert` et une règle `drop` placé dans `rules/` en est ressorti avec cinq règles `drop`. Les 827 règles `alert` de NF-local pourraient ainsi se mettre à bloquer du trafic légitime.

> ℹ️ **Limite :** entre 0 h et 0 h 30, les règles NF peuvent encore manquer si OPNsense recharge Suricata à minuit. La règle de pare-feu du [chapitre 12](12-scanners-internet.html#bloquer-au-pare-feu--lalias-scanners_internet) bloque les scanners connus pendant ce temps.

### Le chien de garde

[`scripts/soc-watchdog.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/soc-watchdog.sh) vérifie toutes les 5 minutes CrowdSec, son module de blocage et Suricata. Un service arrêté est relancé, et un message part vers UTMStack par le canal syslog de CrowdSec, une fois par heure au plus et par service :

| Message | Signification |
|---|---|
| `SOC_WATCHDOG DOWN: suricata` | le service était arrêté, relance en cours |
| `SOC_WATCHDOG UP: suricata restarted` | la relance a réussi |
| `SOC_WATCHDOG ERROR: suricata still down` | la relance a échoué, intervention nécessaire |

La règle « SOC Watchdog » du [chapitre 11](11-correlations-yaml.html#règles-du-soar) transforme `DOWN` et `ERROR` en alerte. Pendant le script de nuit, Suricata n'est pas relancé : un fichier verrou le signale, ignoré au-delà de 40 minutes pour ne pas bloquer le chien de garde si le script de nuit est interrompu.

**Maintenance volontaire :** `touch /conf/soc-watchdog.off` suspend le chien de garde, `rm /conf/soc-watchdog.off` le remet en service.

### Installation

Dans `sh` sur OPNsense :

```sh
R=https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main
fetch -o /conf/suricata-nightly-fix.sh $R/scripts/suricata-nightly-fix.sh
fetch -o /conf/soc-watchdog.sh $R/scripts/soc-watchdog.sh
fetch -o /conf/custom-rules-fix.sh $R/scripts/custom-rules-fix.sh
fetch -o /conf/suricata-drop-fix $R/configs/opnsense/suricata-drop-fix
sh -n /conf/suricata-nightly-fix.sh && sh -n /conf/soc-watchdog.sh && echo SYNTAXE_OK
cp /conf/custom-rules-fix.sh /usr/local/bin/ && chmod +x /usr/local/bin/custom-rules-fix.sh
cp /conf/suricata-drop-fix /etc/cron.d/suricata-drop-fix
```

Le fichier cron, [`configs/opnsense/suricata-drop-fix`](https://github.com/doit4everyone/utmstack-lab/blob/main/configs/opnsense/suricata-drop-fix), garde le nom de l'ancienne tâche Spamhaus, pour que le hook existant le restaure sans modification :

```
30 0 * * * root /bin/sh /conf/suricata-nightly-fix.sh
*/5 * * * * root /bin/sh /conf/soc-watchdog.sh
0 5 * * 1 root /bin/sh /conf/suricata-nightly-fix.sh
```

> ⚠️ **Si vous aviez installé l'ancien montage**, supprimez les deux autres tâches, sinon elles continueront à recharger Suricata à 0 h 30. Retirez aussi leurs lignes du hook, qui les restaurerait au démarrage :
>
> ```sh
> rm /etc/cron.d/ciarmy-drop-fix /conf/ciarmy-drop-fix
> rm /etc/cron.d/custom-rules-fix /conf/custom-rules-fix
> ```

### Test

Le script de nuit d'abord :

```sh
sh /conf/suricata-nightly-fix.sh
tail -2 /var/log/suricata-nightly-fix.log
```

La dernière ligne doit commencer par la date et `END: suricata running`. Puis le chien de garde, en arrêtant CrowdSec :

```sh
service crowdsec stop
sh /conf/soc-watchdog.sh
tail -2 /var/log/soc-watchdog.log
```

Résultat attendu : `DOWN: crowdsec, starting`, puis `UP: crowdsec restarted`.

### Le planning complet

| Heure | Tâche | Effet sur Suricata |
|---|---|---|
| Chaque jour, 0 h | Mise à jour des règles d'OPNsense | rechargement par OPNsense |
| Chaque jour, 0 h 30 | `suricata-nightly-fix.sh` | **redémarrage** |
| Lundi, 3 h | `update-suricata-rules.sh` | aucun |
| Lundi, 4 h | `update-nf-rules.sh` | rechargement à chaud |
| Lundi, 4 h 30 et 4 h 40 | `modat-rule-update.sh`, `binaryedge-rule-update.sh` | aucun |
| Lundi, 5 h | `suricata-nightly-fix.sh` | **redémarrage**, prend en compte toutes les règles du lundi |
| Toutes les 5 minutes | `soc-watchdog.sh` | relance seulement s'il est arrêté |
| Toutes les 30 minutes, sauf entre 0 h et 1 h | contrôle de la présence des règles NF (`nf-rules-check`) | rechargement seulement si elles manquaient |

---

## Vérification globale

```bash
# Règles NF chargées
grep -c "^drop"  /usr/local/etc/suricata/opnsense.rules/NF-Scanners.rules
grep -c "^alert" /usr/local/etc/suricata/opnsense.rules/NF-local.rules
grep -c "^drop"  /usr/local/etc/suricata/opnsense.rules/NF-Suricata.rules

# threshold-file présent dans suricata.yaml
grep "threshold-file" /usr/local/etc/suricata/suricata.yaml

# Erreurs au chargement Suricata
grep -i "error" /var/log/suricata/latest.log | grep "NF-"

# Suricata tourne, et combien de mémoire il occupe
service suricata status
ps -axo pid,rss,command | grep '[s]uricata -D'

# Dernier passage du script de nuit, et relances du chien de garde
tail -2 /var/log/suricata-nightly-fix.log
tail -5 /var/log/soc-watchdog.log
```

---

## Gestion des règles NF : CLI uniquement

> ⚠️ Les règles NF ne sont **pas visibles dans l'UI OPNsense** (Services → Intrusion Detection → Rules). L'UI ne gère que les règles téléchargées via son propre système (onglet Download). Les règles NF sont chargées directement par Suricata via `installed_rules.yaml` : toute gestion passe par la CLI.

```bash
# Chercher une règle par SID
grep "sid:5034006" /usr/local/etc/suricata/opnsense.rules/NF-Scanners.rules

# Lister les règles par scanner
grep "Censys" /usr/local/etc/suricata/opnsense.rules/NF-Scanners.rules
grep "Shodan" /usr/local/etc/suricata/opnsense.rules/NF-Scanners.rules

# Désactiver une règle spécifique (commenter)
sed -i '' 's/^drop.*sid:5034006.*/#&/' /usr/local/etc/suricata/opnsense.rules/NF-Scanners.rules

# Appliquer la modification
service suricata restart
```

> ⚠️ Une règle NF commentée à la main redevient active à la mise à jour du lundi. Pour une exclusion durable, ajouter son SID à la ligne `grep -v` de `update-nf-rules.sh`.

---

## Persistance : Problème connu

OPNsense régénère le répertoire `opnsense.rules/` à chaque installation de règles : la nuit à minuit, et lors de chaque téléchargement via l'UI (**Download → Apply**). Les fichiers NF sont alors supprimés. Le hook `98-soar-ban` ne les restaure qu'au démarrage du système.

**Solution :** la nuit, `suricata-nightly-fix.sh` les remet en place avant de redémarrer Suricata (Partie 7). Le reste du temps, un cron de surveillance passe toutes les 30 minutes :

```
# /etc/cron.d/nf-rules-check
*/30	1-23	*	*	*	root	test -f /usr/local/etc/suricata/opnsense.rules/NF-Scanners.rules || /usr/local/bin/update-nf-rules.sh >> /var/log/nf-rules-update.log 2>&1
```

Si `NF-Scanners.rules` est absent → `update-nf-rules.sh` est relancé automatiquement.

> ⚠️ **`1-23` et non `*`.** Lancé à 0 h 30 en même temps que le script de nuit, ce contrôle réécrit les fichiers NF pendant que Suricata démarre. Pour corriger une installation existante :
>
> ```sh
> sed -i '' 's#^\*/30[[:space:]]*\*#*/30 1-23#' /etc/cron.d/nf-rules-check
> ```

---

> ℹ️ *En service sur OPNsense 26.7.11 et Suricata 8.0.9, décembre 2026. Première version du chapitre : OPNsense 26.1, Suricata 8.0.4 et 8.0.5, suricata-update 1.3.7.*

---

[← SOC AI](06-soc-ai.md) | [Retour à l'index](../) | [Audit NTLM et migration Kerberos →](08-ntlm-audit.md) | [Annexe : réduction du bruit](correlation-rules-tuning.md)
