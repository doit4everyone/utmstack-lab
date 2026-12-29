---
title: "Intégration Suricata OPNsense → UTMStack | DoIt4Everyone"
description: "Procédure d'intégration Suricata dans UTMStack v11 via syslog-ng natif : cartes VMXNET3 et mémoire pour le mode IPS, clé abuse.ch. Pipeline OPNsense → agent Windows port 7019, source file() native, haute performance."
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

# Intégration Suricata : OPNsense → UTMStack

> [← Retour à l'index](../)

## Architecture

```
OPNsense : Suricata en mode IPS sur WAN et LAN
    ↓ /var/log/suricata/eve.json
syslog-ng source file() native (C, asynchrone)
    ↓ format syslog BSD : <174>MMM DD HH:MM:SS host suricata[1]: {JSON}
    ↓ TCP 10.100.1.16:7019
Agent UTMStack gest-srv
    ↓
Parseur natif Suricata UTMStack
    ↓
origin.ip / event.alert.signature / origin.geolocation.* / ...
```

> ℹ️ OPNsense tourne sous FreeBSD : aucun agent UTMStack ou Filebeat n'est disponible. La source `file()` native syslog-ng lit directement `eve.json` en C de façon asynchrone, sans script shell intermédiaire nécessaire.

---

## Prérequis : cartes VMXNET3 pour Suricata en mode IPS

En mode IPS (« Capture mode : Netmap (IPS) »), Suricata se place dans le trafic des cartes réseau par netmap. Sous VMware, les cartes e1000 (pilote `em`) posent alors un problème dès que la VM OPNsense dépasse 3 Go de mémoire. Utilisez des cartes **VMXNET3** (pilote `vmx`).

### Symptômes

Constatés le 2 décembre 2026, après le passage de la VM OPNsense de 3 à 4 Go :

- pertes de paquets intermittentes, par rafales, vers le pare-feu (`ping -t 10.100.1.254`) comme à travers lui (`ping -t 1.1.1.1`), avec des réponses isolées au-delà de 1 seconde ;
- trames non IP déformées sur les cartes, avec des en-têtes Ethernet fabriqués (par exemple `00:0a:00:00:00:00 > f0:00:02:00:00:00`, ethertype `0x3a00`) :
  ```bash
  tcpdump -eni em0 -c 5 'not ip and not ip6 and not arp'
  ```
- flot d'alertes de décodage Suricata : 2200003 « SURICATA IPv4 truncated packet » et 2200121 « SURICATA Ethertype unknown », plus de 600 000 par heure ;
- tout disparaît dès que Suricata est arrêté (`configctl ids stop`).

### Cause

La combinaison cartes e1000, netmap en mode IPS et plus de 3 Go de mémoire. Le même système est stable à 3 Go avec des cartes e1000, et à 4 Go avec des cartes VMXNET3. Explication probable : au-delà de 3 Go, VMware place une partie de la mémoire au-dessus de l'adresse physique 4 Go (`sysctl hw.physmem` passe de 3 167 797 248 à 4 241 539 072), et les tampons netmap qui y tombent sont mal gérés par la carte e1000 émulée ou son pilote. Les trames déformées sont les paquets perdus : Suricata les réinjecte avec un en-tête abîmé, et le destinataire les jette.

> ⚠️ **Piège de diagnostic :** l'augmentation de mémoire avait été faite le même jour qu'une mise à jour d'OPNsense (26.7.10, qui remplace Hyperscan par Vectorscan). Revenir à la version précédente, changer de moteur de motifs, réduire les tampons netmap ou désinstaller Zenarmor n'ont rien changé. Seule la mémoire ramenée à 3 Go, puis le passage en VMXNET3, ont fait disparaître le problème. Après un changement de matériel virtuel, testez-le seul avant toute mise à jour.

### Passage en VMXNET3

1. Sauvegardez la configuration (System → Configuration → Backups), éteignez OPNsense, fermez l'onglet de la VM dans VMware Workstation et prenez un snapshot.
2. Dans le fichier `.vmx`, notez les adresses MAC (`ethernet0.generatedAddress`, `ethernet1.generatedAddress`) et l'interface qu'elles portent (LAN ou WAN), puis remplacez :
   ```
   ethernet0.virtualDev = "e1000"
   ethernet1.virtualDev = "e1000"
   ```
   par :
   ```
   ethernet0.virtualDev = "vmxnet3"
   ethernet1.virtualDev = "vmxnet3"
   ```
   Les adresses MAC sont conservées.
3. Au démarrage, OPNsense ne trouve plus `em0` et `em1`. À la console, option **1) Assign interfaces** : pas de VLAN, puis attribuez WAN et LAN aux cartes `vmx` d'après leur adresse MAC.
4. Vérifiez :
   ```bash
   ifconfig -l
   ifconfig vmx0 | grep -E 'ether|inet '
   ifconfig vmx1 | grep -E 'ether|inet '
   pgrep -lf suricata
   ```
   Les réglages qui désignent les interfaces par leur nom logique (Suricata, règles de pare-feu, VPN) suivent automatiquement. Contrôlez les outils qui peuvent citer le nom du pilote, comme l'interface écoutée par ntopng.

Dans ce lab : LAN `em0` → `vmx0`, WAN `em1` → `vmx1`.

### Une seule file par carte

Une carte VMXNET3 crée une file de réception et d'émission par processeur virtuel (2 dans ce lab), et Suricata analyse chaque file dans un fil séparé. Les connexions ouvertes par le pare-feu lui-même (syslog vers UTMStack, HTTPS vers Internet) produisent alors des alertes 2210059 « SURICATA STREAM pkt seen on wrong thread », environ deux par minute : les paquets émis par OPNsense entrent par l'anneau système, les réponses par l'une des files de la carte.

Revenez à une file par carte, comme avec l'e1000. System → Settings → **Tunables** :

| Tunable | Valeur |
|---|---|
| `dev.vmx.0.iflib.override_nrxqs` | `1` |
| `dev.vmx.0.iflib.override_ntxqs` | `1` |
| `dev.vmx.1.iflib.override_nrxqs` | `1` |
| `dev.vmx.1.iflib.override_ntxqs` | `1` |

Ces valeurs sont lues au démarrage du pilote : redémarrez OPNsense, puis vérifiez :

```bash
dmesg | grep -iE 'vmx[01].*queue'
# Attendu : vmx0: Using 1 RX queues 1 TX queues (et de même pour vmx1)
```

### Contrôle après chaque mise à jour d'OPNsense

```bash
pgrep -lf suricata
tcpdump -eni vmx0 -c 5 'not ip and not ip6 and not arp'
```

Suricata doit tourner avec `--netmap`, et `tcpdump` ne doit rien capturer en une minute (interrompre par Ctrl+C). Côté WAN, des trames non IP légitimes peuvent apparaître : HomePlug AV (ethertype `0x88e1`, adaptateurs CPL) et LLDP.

---

## Mémoire de la VM OPNsense

La VM du lab dispose de **8 Go** depuis le 25 décembre 2026. À 4 Go, Suricata occupait 2,9 Go et le système utilisait 4 Go de swap un peu plus d'une heure après le démarrage. En régime normal, Suricata tient dans environ 2 Go : c'est le **rechargement à chaud** des règles qui coûte cher, parce qu'il construit un second moteur sans rendre la mémoire du premier (6,2 Go mesurés après un rechargement).

Même avec 8 Go, plusieurs rechargements rapprochés ont fini par faire tuer Suricata et CrowdSec par le système, le 26 décembre. La règle retenue : **un seul redémarrage par nuit, pas de rechargements en série**. Le script et l'explication complète sont au [chapitre 07](07-custom-rules.md#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde).

Pour surveiller :

```sh
swapinfo -h
dmesg | grep 'was killed'
```

La seconde commande ne doit montrer aucune nouvelle ligne. `dmesg` garde les messages jusqu'au redémarrage : une ligne déjà connue n'est pas une nouvelle panne.

---

## Règles abuse.ch : une clé est obligatoire

Depuis le 21 octobre 2026, abuse.ch exige une clé d'accès gratuite (Auth-Key) pour télécharger ThreatFox et URLhaus. Sans elle, le téléchargement échoue chaque nuit, et OPNsense continue avec les anciens fichiers **sans le signaler dans l'interface**. Dans le lab, ces règles sont restées figées deux mois.

1. Créer un compte sur [auth.abuse.ch](https://auth.abuse.ch/), puis générer la clé (« Generate Key »).
2. OPNsense 26.7.8 ou plus récent : Services → Intrusion Detection → Administration → **Download**, champ `abuse_ch.token`.
3. Lancer « Download & Update Rules », puis vérifier la date en tête des fichiers :

```sh
grep -m1 'Last updated' /usr/local/etc/suricata/rules/abuse.ch.*.rules
```

> ⚠️ **La clé apparaît en clair dans le journal système d'OPNsense**, dans l'adresse de téléchargement. La masquer avant de partager un extrait : `sed -E 's#exports/[^/]+/#exports/CLE/#'`.

> ℹ️ **URLhaus est désactivé dans le lab.** Son fichier est passé d'environ 21 Mo à 177 Mo, et le serveur coupe souvent les gros transferts. ThreatFox (41 Mo) est conservé, même si son téléchargement échoue aussi de temps en temps : le fichier précédent reste alors en place.

---

## Interfaces inspectées : WAN et LAN

Depuis le 12 novembre 2026, Suricata inspecte aussi l'interface LAN, en plus du WAN : Services → Intrusion Detection → Administration → **Interfaces** : `LAN, WAN`. Laissez « Promiscuous mode » décoché : OPNsense est un routeur, tout le trafic qu'il transmet lui est adressé, et le mode promiscuous ajouterait le trafic entre les autres machines, que le réseau virtuel VMware diffuse comme un concentrateur.

### Ce que le LAN apporte

- **Les connexions sortantes avant la traduction d'adresses (NAT)** : sur le WAN, toutes les connexions sortantes portent l'adresse du pare-feu (192.168.1.203) ; sur le LAN, Suricata voit l'adresse réelle du poste.
- **Le trafic interne qui traverse le pare-feu.** Sur la première heure, 188 événements sur le LAN contre 71 sur le WAN (79 `tls`, 108 `anomaly`, 2 alertes).

### Limites

- **Un seul sens du trafic entre machines du même réseau.** Le trafic entre les postes et le DC ne passe pas par le pare-feu : Suricata n'en voit qu'une partie. Conséquence typique : environ 2 700 anomalies par jour « SURICATA Applayer Detect protocol only one direction » (2260002) pour le LDAP du DC. L'origine est une adresse privée, donc sans risque de bannissement par le SOAR. Pour ce trafic, les journaux Windows restent la source de référence.
- **Des actions d'administration légitimes déclenchent des alertes.** Exemple : un poste d'administration qui lit un script `.ps1` dans le partage `NETLOGON` du DC (sid 2027204 et 2025705, signalés comme « Lateral Movement Indicators »).

### Suppressions ciblées

Ne désactivez pas ces signatures globalement : supprimez-les pour les seules machines concernées, dans `/usr/local/etc/suricata/threshold.config` :

```
suppress gen_id 1, sig_id 2027204, track by_src, ip 10.100.1.16
suppress gen_id 1, sig_id 2025705, track by_src, ip 10.100.1.16
suppress gen_id 1, sig_id 2027204, track by_src, ip 10.100.1.2
suppress gen_id 1, sig_id 2025705, track by_src, ip 10.100.1.2
suppress gen_id 1, sig_id 2027204, track by_src, ip 10.100.1.153
suppress gen_id 1, sig_id 2025705, track by_src, ip 10.100.1.153
suppress gen_id 1, sig_id 2027202, track by_src, ip 10.100.1.16
suppress gen_id 1, sig_id 2025701, track by_src, ip 10.100.1.16
```

(10.100.1.153 : poste d'administration ; 10.100.1.16 : gest-srv ; 10.100.1.2 : sous-autorité de certification.) Chaque ligne ne vaut que pour une adresse source : une lecture de script depuis toute autre machine continue de déclencher l'alerte. Gardez une copie de référence dans `/conf/threshold.config`, restaurée au démarrage par le hook `98-soar-ban` (voir le [chapitre 07](07-custom-rules.md#persistance-après-mises-à-jour-opnsense--mécanisme-syshook)), et redémarrez Suricata après chaque modification : `kill -USR2` ne recharge pas les suppressions.

Les jeux de règles App-detect d'OPNsense `OPN_Media_Streaming` et `OPN_Social_Media` produisent aussi des alertes sur de simples requêtes DNS (YouTube, Reddit, LinkedIn) : désactivez-les dans l'onglet **Download** s'ils ne vous servent pas.

---

## Étape 1 : Activer l'intégration Suricata dans UTMStack

Dans UTMStack → **Data Sources** → sélectionner l'agent **gest-srv** → activer l'intégration **Suricata**.

Sur **gest-srv** en PowerShell Administrator :

```powershell
Start-Process "C:\Program Files\UTMStack\UTMStack Agent\utmstack_agent_service_windows_amd64.exe" `
  -ArgumentList 'enable-integration', 'suricata', 'tcp' `
  -NoNewWindow -Wait
```

Ouvrir le port 7019 TCP inbound sur gest-srv :

```powershell
New-NetFirewallRule -DisplayName "UTMStack Suricata TCP 7019" `
  -Direction Inbound -Protocol TCP -LocalPort 7019 -Action Allow
```

Vérifier que le port écoute :

```powershell
netstat -an | findstr "7019"
```

Résultat attendu : `0.0.0.0:7019 ... LISTENING`

---

## Étape 2 : Configuration syslog-ng native sur OPNsense

### 2.1 Source eve.json

Si OPNsense utilise ntopng, la source `s_suricata_eve` existe déjà dans `/usr/local/etc/syslog-ng.conf.d/suricata-ntopng.conf`. Vérifier et s'assurer qu'elle inclut `program-override` et les options de facility :

```bash
nano /usr/local/etc/syslog-ng.conf.d/suricata-ntopng.conf
```

```
source s_suricata_eve {
    file("/var/log/suricata/eve.json"
        follow-freq(1)
        flags(no-parse)
        default-facility(local5)
        default-severity(info)
        program-override("suricata")
    );
};
```

> ⚠️ **`program-override("suricata")` est obligatoire.** Sans lui, syslog-ng envoie la priorité `<13>` (user-level) au lieu de `<174>` (local5.info) et UTMStack ne parse pas les champs JSON : les événements arrivent en raw sans `origin.ip`, `event.alert.signature`, etc.

Si la source n'existe pas, créez-la directement dans `suricata-native.conf` (voir ci-dessous).

### 2.2 Destination UTMStack avec template BSD

Créer `/usr/local/etc/syslog-ng.conf.d/suricata-native.conf` :

```bash
nano /usr/local/etc/syslog-ng.conf.d/suricata-native.conf
```

```
destination d_utmstack_suricata {
    network("10.100.1.16" port(7019) transport("tcp")
        template("<174>${MONTH_ABBREV} ${DAY} ${HOUR}:${MIN}:${SEC} ${HOST} suricata[1]: ${MESSAGE}\n")
    );
};

log {
    source(s_suricata_eve);
    destination(d_utmstack_suricata);
};
```

> ⚠️ **`${HOUR}:${MIN}:${SEC}` et non `${TIME}`.** Avec `flags(no-parse)`, la variable `${TIME}` est vide : le timestamp disparaît du syslog header et UTMStack ne reconnaît plus le format. Utiliser les macros individuelles.

> ℹ️ Le PID `[1]` est fictif mais obligatoire : UTMStack attend le format `suricata[PID]:` pour activer l'extraction des champs JSON.

Valider et redémarrer :

```bash
syslog-ng --syntax-only && service syslog-ng restart
service syslog-ng status
```

Vérifier la connexion :

```bash
netstat -an | grep "10.100.1.16" | grep ESTABLISHED
# Attendu : tcp4 ... 10.100.1.254.XXXXX 10.100.1.16.7019 ESTABLISHED
```

> ℹ️ La connexion vers le port 7019 est établie de façon **lazy** : uniquement lors de l'arrivée du premier événement Suricata.

---

## Étape 3 : Hook de démarrage (timing reboot)

syslog-ng démarre avant que l'agent UTMStack soit joignable au boot. Un hook rc.syshook force un restart après 60 secondes :

```bash
nano /usr/local/etc/rc.syshook.d/start/99-syslog-ng-restart
```

```sh
#!/bin/sh
sleep 60
/usr/sbin/service syslog-ng restart
```

```bash
chmod +x /usr/local/etc/rc.syshook.d/start/99-syslog-ng-restart
```

---

## Étape 4 : Vérification et test d'injection

**Vérifier que Suricata génère du trafic :**

```bash
tail -f /var/log/suricata/eve.json | grep -v '"event_type":"stats"'
```

Des événements `http`, `dns`, `flow` doivent défiler en continu.

**Test d'injection manuelle :**

```bash
echo '{"timestamp":"2026-05-28T11:00:00.000000+0200","flow_id":111111111,"in_iface":"vmx1","event_type":"alert","src_ip":"1.2.3.4","src_port":12345,"dest_ip":"192.168.1.203","dest_port":80,"proto":"TCP","alert":{"action":"blocked","gid":1,"signature_id":2029022,"rev":3,"signature":"ET SCAN Test Injection","category":"Attempted Administrator Privilege Gain","severity":1},"direction":"to_server"}' >> /var/log/suricata/eve.json
```

Dans UTMStack → **Log Explorer** → filtre `dataType: suricata` : l'événement doit apparaître avec tous les champs parsés :

| Champ UTMStack | Contenu |
|---|---|
| `dataType` | `suricata` |
| `dataSource` | `10.100.1.254` |
| `event.eventType` | `alert` |
| `event.alert.signature` | Nom de la règle déclenchée |
| `event.alert.action` | `blocked` ou `allowed` |
| `event.alert.severity` | 1 (High) à 3 (Low) |
| `event.alert.category` | Catégorie de la signature |
| `origin.ip` | IP source de l'attaque |
| `origin.geolocation.country` | Pays (enrichi automatiquement) |
| `origin.geolocation.countryCode` | Code pays |
| `origin.geolocation.asn` | Numéro d'AS |
| `origin.geolocation.aso` | Nom de l'AS |
| `target.ip` | IP cible |

> ✅ Si `origin.ip` et `event.alert.signature` apparaissent → le pipeline fonctionne correctement et les règles de corrélation UTMStack peuvent se déclencher.

---

## Bugs connus

### `${TIME}` vide avec `flags(no-parse)`

**Symptôme :** Le raw dans UTMStack montre `<174>May 28 ms.lab.local suricata[1]:` sans heure, les champs ne sont pas parsés.

**Cause :** `flags(no-parse)` empêche syslog-ng d'extraire le timestamp du message, laissant `${TIME}` vide.

**Solution :** Utiliser `${HOUR}:${MIN}:${SEC}` dans le template.

### `<13>` au lieu de `<174>`

**Symptôme :** Les événements arrivent avec priorité `<13>` (user-level), UTMStack les reçoit comme raw sans champs structurés.

**Cause :** `program-override("suricata")` absent de la source `file()`.

**Solution :** Ajouter `program-override("suricata")` + `default-facility(local5)` + `default-severity(info)` dans la source.

---

## Points de vigilance

- **Inspection du LAN** : utile pour voir les postes avant le NAT, mais partielle pour le trafic interne et source de bruit (WinRM, Kerberos, LDAP, partages du DC) : prévoir des suppressions ciblées (voir « Interfaces inspectées : WAN et LAN »)
- **Source unique** : syslog-ng interdit deux sources lisant le même fichier. Si ntopng utilise déjà `eve.json`, réutilisez `s_suricata_eve` dans le `log {}` plutôt que d'en créer une nouvelle
- **`suricata-native.conf`** survit aux reboots et aux mises à jour OPNsense
- **Port 7014 TCP** doit rester ouvert sur gest-srv pour le pipeline CrowdSec (voir `03-crowdsec.md`)
- **Page Suricata Alerts dans OPNsense UI** : bug connu, tourne en boucle sur "Processing request..." indépendamment du pipeline. Utiliser `tail -f /var/log/suricata/eve.json` en CLI à la place

---

> ℹ️ *En service sur OPNsense 26.7.11, Suricata 8.0.9 et UTMStack v11.4.11, décembre 2026. Pipeline testé à l'origine sur OPNsense 26.1 et UTMStack v11.2.8 ; section VMXNET3 : OPNsense 26.7.9 et 26.7.10p1.*

---

[← Installation et architecture](01-installation.md) | [Retour à l'index](../) | [Intégration CrowdSec →](03-crowdsec.md)
