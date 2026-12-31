---
title: "Chapitre 12 : Scanners Internet, mesurer et combler les trous des règles NF | DoIt4Everyone"
description: "Mesure de la couverture des règles NF face aux scanners Internet connus (liste OpenFilters et trafic réel sur 30 jours), règles Suricata locales régénérées depuis les listes officielles (Modat, BinaryEdge, Censys, Group-IB), alias de blocage au pare-feu et tableau de bord UTMStack « Scanners Internet »."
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

# Chapitre 12 : Scanners Internet

> [← Retour à l'index](../)

## Sommaire

- [Point de départ : une adresse sur trois laissée passer](#point-de-départ--une-adresse-sur-trois-laissée-passer)
- [Mesurer la couverture théorique](#mesurer-la-couverture-théorique)
- [Mesurer ce qui frappe réellement](#mesurer-ce-qui-frappe-réellement)
- [Règles locales : principes communs](#règles-locales--principes-communs)
- [Modat (sid 1000048)](#modat-sid-1000048)
- [BinaryEdge (sid 1000060 à 1000079)](#binaryedge-sid-1000060-à-1000079)
- [Group-IB (sid 1000049) et Censys (sid 1000050)](#group-ib-sid-1000049-et-censys-sid-1000050)
- [Shodan : une plage retirée des règles NF](#shodan--une-plage-retirée-des-règles-nf)
- [Bloquer au pare-feu : l'alias `scanners_internet`](#bloquer-au-pare-feu--lalias-scanners_internet)
- [Ce que le lab ne bloque pas, et pourquoi](#ce-que-le-lab-ne-bloque-pas-et-pourquoi)
- [Vérifier l'absence de double comptage](#vérifier-labsence-de-double-comptage)
- [Tableau de bord « Scanners Internet »](#tableau-de-bord--scanners-internet-)
- [Limites](#limites)
- [Annexe : qui sont ces scanners ?](#annexe--qui-sont-ces-scanners-)

---

Les règles NF de networkforensic.dk (chapitre 07) bloquent en `drop` les scanners Internet connus : Shodan, Censys, Shadowserver, Onyphe et des dizaines d'autres. Ce chapitre répond à une question simple : **que laissent-elles passer ?** Il décrit la méthode de mesure, les règles locales ajoutées pour combler les trous qui comptent vraiment, et le tableau de bord qui permet de suivre le résultat.

Les mesures de couverture ont été faites dans le lab entre le 17 et le 21 novembre 2026, sur UTMStack v11.3 CE et OPNsense 26.1 (Suricata 8). Le cas Shodan et le blocage au pare-feu datent du 30 décembre 2026 (OPNsense 26.7).

---

## Point de départ : une adresse sur trois laissée passer

Le 17 novembre 2026, une vérification sur la plateforme Magnify de Modat (un moteur de recherche d'équipements exposés, du même type que Shodan) montre que l'adresse publique du lab y est référencée. Les règles NF couvrent pourtant Modat. La comparaison avec la liste officielle des sondes Modat, publiée sur `https://scanner.modat.io/ipv4.txt`, donne l'explication :

| Liste officielle Modat | Valeur |
|---|---|
| Plages publiées | 37 |
| Adresses | 195 |
| Adresses absentes des règles NF | **64**, soit une sur trois |

Les règles NF reposent sur des listes maintenues à la main, qui prennent du retard quand un scanner ajoute des sondes. Si Modat passe à travers, d'autres scanners passent aussi. Il fallait le mesurer pour tous, pas seulement pour celui qu'on avait remarqué.

---

## Mesurer la couverture théorique

### La liste de référence

Le dépôt GitHub [OpenFilters/internet-scanners](https://github.com/OpenFilters/internet-scanners) rassemble les plages d'adresses des scanners Internet connus, une organisation par fichier (`cidr/<organisation>_v4.txt`). Au moment de la mesure (mise à jour du 15 novembre 2026), il couvre **75 organisations et 77 975 adresses IPv4**, sous licence Unlicense.

> ⚠️ C'est une liste **communautaire**. Pour Modat, elle contient des plages /24 plus larges que la liste officielle. Elle sert ici d'outil de mesure : chaque règle Suricata locale décrite plus bas repose sur une liste officielle ou sur une vérification indépendante. Depuis le 30 décembre 2026, elle alimente aussi une règle de pare-feu, limitée au trafic entrant ([voir plus bas](#bloquer-au-pare-feu--lalias-scanners_internet)).

### Extraire les adresses des règles NF

Sur OPNsense, toutes les adresses et plages présentes dans les règles NF actives :

```sh
grep -hE '^(drop|alert)' /usr/local/etc/suricata/opnsense.rules/NF-*.rules \
  | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' | sort -u > /tmp/nf-all.txt
wc -l /tmp/nf-all.txt
```

Dans le lab, la liste contient 1 219 entrées. Le filtre `^(drop|alert)` écarte les règles désactivées (lignes commençant par `#alert`), qui ne protègent plus rien, ainsi que les commentaires, où figurent des numéros de version qui ressemblent à des adresses (`2.9.16.1`, `2.8.18.0`). La liste inclut en revanche des adresses qui ne sont pas des scanners (serveurs DNS publics, adresses de destination de certaines règles), ce qui ne fausse pas la mesure : seules les adresses présentes dans les listes de scanners sont comptées.

### Calculer la couverture par organisation

Le script [`scripts/scanners/scanners-couverture.py`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/scanners/scanners-couverture.py) (Python 3, sans dépendance) fusionne les plages et calcule, pour chaque organisation, combien de ses adresses sont couvertes par les règles :

```bash
git clone https://github.com/OpenFilters/internet-scanners.git
python3 scanners-couverture.py couverture nf-all.txt internet-scanners/cidr modat-officiel.txt
```

Le dernier argument, facultatif, ajoute des listes déjà couvertes par des règles locales (ici la liste officielle Modat, couverte par la règle 1000048).

**Résultat : les règles NF couvrent 30 % des adresses connues** (23 661 sur 77 975). Les plus gros trous :

| Organisation | Adresses | Couvertes | Manquantes |
|---|---|---|---|
| Tenable ASM | 6 339 | 0 % | 6 339 |
| Stretchoid | 7 474 | 24 % | 5 653 |
| Intruder | 5 448 | 0 % | 5 448 |
| BitSight | 5 376 | 0 % | 5 376 |
| Hunter (Qianxin) | 3 617 | 0 % | 3 617 |
| BinaryEdge | 3 805 | 7 % | 3 520 |
| IPinfo | 2 702 | 1 % | 2 669 |
| Alpha Strike Labs | 2 560 | 0 % | 2 560 |
| Palo Alto Networks (Xpanse) | 5 632 | 59 % | 2 304 |
| Censys | 5 120 | 70 % | 1 536 |
| Mandiant ASM | 1 268 | 0 % | 1 268 |

À l'inverse, Shadowserver, Rapid7, Onyphe, Netscout et Recyber sont couverts à plus de 98 %.

**Ce chiffre de 30 % ne suffit pas pour décider.** Une partie de ces organisations ne scanne pas tout Internet : Tenable, Intruder et Mandiant font de la gestion de surface d'attaque pour leurs clients et ne testent en principe que les cibles déclarées. Il faut donc croiser avec le trafic réellement reçu.

---

## Mesurer ce qui frappe réellement

### Exporter les adresses sources sur 30 jours

Sur la VM UTMStack, le script [`scripts/scanners/sources-30j.py`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/scanners/sources-30j.py) interroge OpenSearch et produit une ligne par adresse source vue par Suricata : adresse, nombre d'événements, nombre d'événements bloqués.

```bash
python3 sources-30j.py > /root/sources-30j.txt
```

Il agrège sur `origin.ip.keyword`, un champ typé et agrégeable en v11.3 (les champs `event.*`, eux, ne le sont pas : voir le chapitre 04). Le comptage des blocages filtre sur `event.eventType` = `alert` et `event.alert.action` = `blocked`, pour ne pas compter deux fois le même paquet (l'événement `drop` porte aussi le bloc `alert`).

### Croiser avec les listes de scanners

```bash
python3 scanners-couverture.py croise nf-all.txt internet-scanners/cidr sources-30j.txt modat-officiel.txt
```

Le script écarte les adresses privées, puis indique pour chaque organisation les adresses vues, les événements, les blocages, et la part qui n'est couverte par aucune règle.

**Résultat sur 30 jours** (export du 17 novembre 2026) : 3 472 adresses publiques, 74 195 événements, dont 15 892 bloqués.

| Origine du trafic | Adresses | Événements | Part du trafic total |
|---|---|---|---|
| Scanners connus (présents dans la liste OpenFilters) | 1 582 | 23 302 | 31 % |
| dont couverts par les règles | 1 031 | 18 912 | 25 % |
| dont **non couverts** par les règles | **551** | **4 390** | **6 %** |
| Adresses hors de toute liste de scanners | 1 890 | 50 893 | 69 % |

Sur les 4 390 événements de scanners non couverts, 900 ont quand même été bloqués par d'autres règles.

L'écart entre la théorie et la pratique est net. **Sur le papier, les règles couvrent 30 % des adresses de scanners connues. Dans les faits, elles couvrent 81 % du trafic que ces scanners envoient réellement** (18 912 événements sur 23 302). Les scanners qui ne sont pas couverts sont, pour la plupart, ceux qui ne viennent jamais : Tenable, Intruder et Mandiant, les plus gros absents sur le papier, n'apparaissent dans aucun événement en 30 jours.

Les scanners qui passent réellement, par volume :

| Organisation | Adresses non couvertes | Événements | Bloqués quand même |
|---|---|---|---|
| BinaryEdge | 36 | 1 630 | 298 |
| Group-IB | 2 | 565 | 177 |
| Censys | 50 | 266 | 52 |
| BitSight | 68 | 264 | 60 |
| securityresearch.net | 1 | 229 | 0 |
| VirusTotal | 49 | 223 | 61 |
| FOFA | 4 | 174 | 2 |
| Infrawatch | 69 | 162 | 49 |
| Stretchoid | 54 | 127 | 34 |

> ℹ️ Une même adresse peut figurer dans deux listes (Intruder utilise par exemple des sondes Tenable) : les totaux sont des ordres de grandeur.

Les 1 890 adresses hors de toute liste se répartissent en deux groupes. D'un côté, des hébergeurs (Linode, DigitalOcean) déjà en partie bloqués par d'autres règles : des scanners non déclarés ou des attaquants, qu'aucune liste ne couvrira. De l'autre, des adresses jamais bloquées dans des plages Microsoft, Fastly ou GitHub : le plus souvent du trafic légitime du lab, pas du scan.

---

## Règles locales : principes communs

Les trous qui comptent sont comblés par des règles locales dans `custom.rules` (chapitre 07, partie 6), avec les mêmes principes pour toutes :

1. **Une source officielle quand elle existe**, régénérée automatiquement chaque semaine, plutôt qu'une liste figée qui vieillira comme les règles NF.
2. **Une plage de SID réservée et vérifiée libre avant usage** : 1000048 à 1000050 pour les règles fixes, 1000060 à 1000079 pour les lots BinaryEdge.
3. **Un libellé commun**, `CUSTOM DROP - <organisation> scanner`, qui permet de les filtrer ensemble dans UTMStack sans confondre avec les autres règles locales.
4. **Pas de recouvrement inutile avec NF** pour les règles fixes : seules les adresses absentes des règles NF y figurent.
5. **Test avant installation** avec `suricata -T -S <fichier>`, puis ajout dans `/conf/custom.rules`, la copie de référence. Les règles sont prises en compte au redémarrage suivant de Suricata : chaque nuit à 0 h 30, le lundi à 5 h, ou tout de suite avec `sh /conf/suricata-nightly-fix.sh` ([chapitre 07, partie 7](07-custom-rules.html#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde)).

Avant de réserver une plage :

```sh
grep -cE 'sid:10000[67][0-9];' /conf/custom.rules
```

Le résultat doit être `0`.

---

## Modat (sid 1000048)

Modat est un service néerlandais (Modat B.V.) de cartographie des équipements exposés sur Internet, avec sa plateforme de recherche Magnify. Son comportement dans le lab est particulier : sur 14 jours, **1 599 événements sur seulement 3 ports, depuis 11 adresses**. À titre de comparaison, Akamai a produit 3 720 événements répartis sur 1 765 ports. Modat est donc insistant plutôt que large : il revient très souvent sur les mêmes services.

### La règle

Une seule règle couvre les 37 plages officielles :

```
drop ip [23.111.14.183/32,23.111.14.184/29,...,212.73.148.52/32] any -> $HOME_NET any (msg:"CUSTOM DROP - Modat scanner (liste scanner.modat.io/ipv4.txt)"; classtype:attempted-recon; priority:1; sid:1000048; rev:1;)
```

Elle n'est pas écrite à la main : le script de régénération la produit depuis la liste publiée.

### Régénération hebdomadaire

Le script [`scripts/modat-rule-update.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/modat-rule-update.sh), placé dans `/conf/modat-rule-update.sh` sur OPNsense :

1. télécharge la liste officielle ;
2. la valide : au moins 10 lignes, chaque ligne est un CIDR valide ;
3. génère la règle et la teste avec `suricata -T -S` ;
4. ne remplace la ligne 1000048 dans `/conf/custom.rules` que si la liste a changé, puis lance `custom-rules-fix.sh`, qui copie le fichier sans recharger Suricata ;
5. en cas d'erreur, garde l'ancienne règle et l'écrit dans `/var/log/modat-rule-update.log` et dans syslog (`modat-rule`).

Cron : `/conf/modat-rule-update`, copié dans `/etc/cron.d/` par le hook `98-soar-ban` :

```
30 4 * * 1 root /usr/local/bin/modat-rule-update.sh
```

La nouvelle règle est chargée par le redémarrage du lundi à 5 h, commun à toutes les mises à jour hebdomadaires. Prérequis : `custom-rules-fix.sh` et `suricata-nightly-fix.sh`, installés au chapitre 07.

Installation, dans `sh` sur OPNsense :

```sh
fetch -o /conf/modat-rule-update.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/modat-rule-update.sh
chmod 755 /conf/modat-rule-update.sh
echo '30 4 * * 1 root /usr/local/bin/modat-rule-update.sh' > /conf/modat-rule-update
cp /conf/modat-rule-update.sh /usr/local/bin/ && cp /conf/modat-rule-update /etc/cron.d/
/usr/local/bin/modat-rule-update.sh; tail -2 /var/log/modat-rule-update.log
sh /conf/suricata-nightly-fix.sh
```

Lignes du hook `/usr/local/etc/rc.syshook.d/start/98-soar-ban`, déjà présentes dans [la version du dépôt](https://github.com/doit4everyone/utmstack-lab/blob/main/configs/opnsense/98-soar-ban) :

```sh
cp /conf/modat-rule-update.sh /usr/local/bin/modat-rule-update.sh && chmod +x /usr/local/bin/modat-rule-update.sh
cp /conf/modat-rule-update /etc/cron.d/modat-rule-update
```

Premiers blocages observés le jour même de l'installation, depuis 85.217.140.10 et 85.217.140.15.

---

## BinaryEdge (sid 1000060 à 1000079)

BinaryEdge (propriété de l'assureur cyber Coalition) est **le principal trou réel** : 36 adresses non couvertes, 1 630 événements en 30 jours, dont une seule adresse (45.79.40.209) à l'origine de 390 événements sans aucun blocage.

### Source officielle

BinaryEdge publie la liste de ses sondes sur `https://api.binaryedge.io/v1/minions`, en JSON et sans clé d'API :

```sh
fetch -qo - https://api.binaryedge.io/v1/minions | head -c 200
```

Le 17 novembre 2026, elle contenait **3 805 adresses /32**, hébergées chez AWS, Linode ou DigitalOcean. Ces sondes changent souvent : la régénération hebdomadaire est indispensable.

### Une règle par lot de 300 adresses

Le script découpe la liste en **lots de 300 adresses, une règle par lot**, plutôt que de mettre 3 805 adresses dans une seule règle. Une ligne fait ainsi environ 4,6 Ko, et on évite de dépendre d'une limite de longueur de règle propre à la version de Suricata. Avec 3 805 adresses, on obtient 13 règles (sid 1000060 à 1000072). La plage réservée va jusqu'à 1000079, soit 6 000 adresses au maximum. Au-delà, le script refuse la mise à jour et le signale.

```
drop ip [3.64.29.106,3.64.190.196,...] any -> $HOME_NET any (msg:"CUSTOM DROP - BinaryEdge scanner (api.binaryedge.io/v1/minions, lot 1/13)"; classtype:attempted-recon; priority:1; sid:1000060; rev:1;)
```

### Le script

[`scripts/binaryedge-rule-update.sh`](https://github.com/doit4everyone/utmstack-lab/blob/main/scripts/binaryedge-rule-update.sh) suit la même logique que celui de Modat. Il extrait les adresses du JSON, vérifie qu'il y en a au moins 100, génère et teste les règles, et ne touche à `custom.rules` que si quelque chose a changé. Il ne retire que les lignes portant son propre libellé, les autres règles locales restent intactes. Il garde la version précédente dans `/conf/custom.rules.prec`.

Il accepte une option `-n` qui génère et teste les règles **sans rien installer**, à lancer avant la première installation :

```sh
fetch -o /conf/binaryedge-rule-update.sh https://raw.githubusercontent.com/doit4everyone/utmstack-lab/main/scripts/binaryedge-rule-update.sh
chmod 755 /conf/binaryedge-rule-update.sh
/conf/binaryedge-rule-update.sh -n
# TEST : 3805 adresses, 13 règles acceptées par suricata -T, rien installé
```

Installation, dans `sh` sur OPNsense :

```sh
cp /usr/local/etc/rc.syshook.d/start/98-soar-ban /root/98-soar-ban.bak
sed -i '' -e '/modat-rule-update/{p;s/modat/binaryedge/g;}' /usr/local/etc/rc.syshook.d/start/98-soar-ban
echo '40 4 * * 1 root /usr/local/bin/binaryedge-rule-update.sh' > /conf/binaryedge-rule-update
cp /conf/binaryedge-rule-update.sh /usr/local/bin/ && cp /conf/binaryedge-rule-update /etc/cron.d/
/usr/local/bin/binaryedge-rule-update.sh; tail -2 /var/log/binaryedge-rule-update.log
grep -c 'CUSTOM DROP - BinaryEdge' /conf/custom.rules
sh /conf/suricata-nightly-fix.sh
```

La commande `sed` duplique dans le hook chaque ligne Modat en version BinaryEdge. Le cron passe le lundi à 4 h 40, dix minutes après Modat et vingt minutes avant le redémarrage de Suricata. Avec le hook du dépôt, la commande `sed` est inutile : ses lignes BinaryEdge y sont déjà.

---

## Group-IB (sid 1000049) et Censys (sid 1000050)

Ces deux scanners produisent moins de trafic non couvert, et une règle fixe suffit.

**Group-IB** ne publie pas de liste officielle connue. La règle reprend ses **16 adresses fixes** de la liste communautaire, sans les 3 déjà présentes dans les règles NF. L'attribution est vérifiée par le DNS inverse avant installation :

```sh
drill -x 89.248.172.11 | grep PTR
# 11.172.248.89.in-addr.arpa. 3600 IN PTR asm.group-ib.com.
```

**Censys** publie ses plages sur sa page d'exclusion de la collecte (`docs.censys.com/docs/opt-out-of-data-collection`, 16 plages /24 lors de la mise à jour du 28 octobre 2026). Les règles NF en couvrent 12. La règle 1000050 ajoute les 4 manquantes : `66.132.148.0/24`, `66.132.186.0/24`, `66.132.195.0/24` et `66.132.224.0/24`.

```
drop ip [80.82.65.153,80.82.70.118,80.82.70.133,80.82.70.228,80.82.70.40,89.248.171.23,89.248.171.24,89.248.172.9,89.248.172.10,89.248.172.11,89.248.172.12,89.248.172.14,89.248.172.33,94.102.49.128,94.102.49.210,94.102.63.23] any -> $HOME_NET any (msg:"CUSTOM DROP - Group-IB scanner (adresses fixes hors NF)"; classtype:attempted-recon; priority:1; sid:1000049; rev:1;)
drop ip [66.132.148.0/24,66.132.186.0/24,66.132.195.0/24,66.132.224.0/24] any -> $HOME_NET any (msg:"CUSTOM DROP - Censys scanner (plages officielles hors NF)"; classtype:attempted-recon; priority:1; sid:1000050; rev:1;)
```

Après avoir écrit ces deux lignes complètes dans `/tmp/new.rules`, test puis installation :

```sh
suricata -T -c /usr/local/etc/suricata/suricata.yaml -S /tmp/new.rules > /dev/null 2>&1 && echo TEST_OK
cp /conf/custom.rules /conf/custom.rules.prec && cat /tmp/new.rules >> /conf/custom.rules && sh /conf/suricata-nightly-fix.sh
```

Ces deux règles sont fixes : la page Censys est à revérifier de temps en temps, à la main.

---

## Shodan : une plage retirée des règles NF

Le 30 décembre 2026, l'adresse publique du lab figure de nouveau sur Shodan, avec les ports 80, 500 et 4500. InternetDB, l'accès gratuit et sans compte aux données de Shodan, montre aussi le port 443 :

```sh
fetch -qo - https://internetdb.shodan.io/VOTRE_ADRESSE_PUBLIQUE
```

La fiche Shodan donne l'heure exacte de chaque passage, en UTC. Il suffit de chercher la même heure, convertie en heure locale, dans `eve.json` et dans le journal de nginx. Résultat : une seule sonde, `165.227.55.4`, vue le 28 décembre sur le port 500 et le 30 sur le port 80. Son nom confirme l'origine :

```sh
drill -x 165.227.55.4 | grep PTR
# kiwi.census.shodan.io.
```

**La cause est une mise à jour de la liste.** En juin 2026, les règles NF bloquaient toute la plage `165.227.55.0/24`. La version de novembre remplace les plages par 47 adresses isolées, et celle-ci n'en fait pas partie. Une liste peut donc aussi **perdre** des adresses : une couverture vérifiée une fois n'est pas acquise.

Le 30 décembre, nginx a répondu à deux requêtes (`/` et `/robots.txt`) avant que Suricata bloque la suite de la visite, moins d'une seconde après la première. C'était trop tard : une seule réponse suffit pour être indexé. Pour la même raison, un bannissement par le SOAR ou CrowdSec ne peut pas empêcher une première indexation.

> ℹ️ La règle NF pour Shodan en TCP exige `flow:established` : elle ne bloque qu'une fois la connexion ouverte. La bannière est protégée, mais le port apparaît ouvert. Un blocage au pare-feu, lui, arrête le premier paquet.

La nuit du 30 décembre, un second défaut s'ajoutait : Suricata avait redémarré sans les règles NF ([chapitre 07, partie 7](07-custom-rules.html#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde)). Il n'explique pas le passage du 28 décembre, pendant lequel elles étaient chargées.

---

## Bloquer au pare-feu : l'alias `scanners_internet`

Plutôt que d'ajouter une règle Suricata par scanner, une règle de pare-feu bloque toute la liste OpenFilters dès le premier paquet. OPNsense la télécharge lui-même chaque jour : pas de script, pas de rechargement de Suricata.

### Créer l'alias

**Firewall → Aliases**, puis `+` :

| Champ | Valeur |
|---|---|
| Name | `scanners_internet` |
| Type | URL Table (IPs) |
| Refresh Frequency | 1 jour |
| Content | `https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/cidr/scanners_v4.txt` |

Enregistrer, puis **Apply**. Vérifier que la table est remplie :

```sh
pfctl -t scanners_internet -T show | wc -l
pfctl -t scanners_internet -T show | grep -w 165.227.55.4
```

Dans le lab, le 30 décembre 2026 : **26 201 entrées**, soit environ 76 000 adresses.

### Créer la règle

**Firewall → Rules**, interface **WAN** :

| Champ | Valeur |
|---|---|
| Action | **Block** (le formulaire propose Pass par défaut) |
| Quick | coché |
| Direction | In |
| Version | IPv4 |
| Protocol | any |
| Source | `scanners_internet` |
| Destination | any |
| Log | coché |
| Description | `Scanners Internet connus - blocage WAN` |

La règle doit se trouver **au-dessus** de toutes les autorisations du WAN : elles sont en `quick`, la première qui correspond l'emporte. Après **Apply**, contrôler l'ordre :

```sh
pfctl -sr | grep -nE 'scanners_internet|port = (http|https|isakmp|ipsec-nat-t)'
```

La ligne `block` doit porter un numéro plus petit que les lignes `pass`.

### Avant de l'activer

- **Accès distants.** La règle passe aussi avant les VPN. Tester l'adresse publique de chaque site distant : `pfctl -t scanners_internet -T test ADRESSE` doit répondre `0/1 addresses match`.
- **Certificats Let's Encrypt.** Avec la validation HTTP-01, Let's Encrypt contacte le port 80 [depuis plusieurs endroits](https://community.letsencrypt.org/t/multi-perspective-validation-geoblocking-faq/218158), sans publier ses adresses. Surveiller le premier renouvellement, ou passer à la validation DNS-01, qui ne demande aucun port ouvert.

### Pourquoi garder les règles NF

- **Les deux sources se complètent.** Sur les 47 adresses Shodan de la liste NF, 10 manquent dans la liste OpenFilters. À l'inverse, les règles Shodan en place dans le lab ne couvraient que 49 des 80 entrées d'OpenFilters.
- **Suricata voit le trafic avant le pare-feu.** Les scanners déjà bloqués par les règles NF continuent d'alimenter le tableau de bord ci-dessous. La règle de pare-feu n'arrête que ceux qu'elles laissent passer, et son journal montre donc directement leurs trous.

---

## Ce que le lab ne bloque pas, et pourquoi

Ce tableau concerne les **règles Suricata**. La plupart de ces organisations figurent dans la liste OpenFilters : leur trafic entrant est donc bloqué au pare-feu depuis le 30 décembre 2026.

| Organisation | Décision | Raison |
|---|---|---|
| Tenable, Intruder, Mandiant | rien | jamais vus en 30 jours ; ils ne scannent en principe que les cibles de leurs clients |
| VirusTotal, Stretchoid | rien | adresses Google Cloud (VirusTotal) et Azure (Stretchoid) partagées et réattribuées, très peu d'événements par adresse : le risque de bloquer un jour un service légitime dépasse le gain |
| Infrawatch | rien pour l'instant | plages dédiées, mais 162 événements répartis sur 69 adresses en 30 jours : gain trop faible |
| BitSight, FOFA | rien pour l'instant | intérêt modéré, à reconsidérer si leur volume augmente |
| securityresearch.net | rien | une seule adresse, à surveiller |

---

## Vérifier l'absence de double comptage

Une adresse peut être couverte à la fois par une règle NF et par une règle locale : c'est le cas de 131 des 195 adresses Modat et d'environ 285 adresses BinaryEdge. Si Suricata produisait deux alertes pour le même paquet, les compteurs d'événements bloqués compteraient double.

Vérification sur 24 heures pour 85.217.140.10, couverte par NF et par la 1000048 :

```bash
CID=$(docker ps -qf name=utmstack_node1)
for F in '{"term":{"event.alert.signature_id":"1000048"}}' '{"prefix":{"event.alert.signature":"NF - "}}' '{"match_all":{}}'; do
  docker exec -i $CID curl -sk -K - -H 'Content-Type: application/json' "https://localhost:9200/v11-log-suricata-*/_count" \
    -d "{\"query\":{\"bool\":{\"filter\":[{\"term\":{\"origin.ip\":\"85.217.140.10\"}},{\"term\":{\"event.eventType\":\"alert\"}},{\"range\":{\"@timestamp\":{\"gte\":\"now-24h\"}}},$F]}}}" < /root/.os.curl; echo
done
```

Résultat : 3 alertes 1000048, 20 alertes NF, 23 alertes au total. **Chaque alerte porte une seule signature**, les deux règles n'ont pas répondu au même paquet. Les compteurs restent justes.

---

## Tableau de bord « Scanners Internet »

Le tableau de bord rassemble les règles NF et les règles locales. Les 9 visualisations « Scanners - » sont créées en SQL par copie de visualisations existantes, selon la méthode du chapitre 04. Le script complet est dans le dépôt : [`configs/utmstack/scanners-dashboard.sql`](https://github.com/doit4everyone/utmstack-lab/blob/main/configs/utmstack/scanners-dashboard.sql).

```bash
docker exec -i $(docker ps -qf name=postgres | head -1) psql -U postgres -d utmstack < scanners-dashboard.sql
```

Il sauvegarde d'abord la table `utm_visualization`, ne recrée pas une visualisation qui existe déjà, et liste ce qu'il a créé.

| Visualisation | Type | Période | Filtre propre |
|---|---|---|---|
| Suricata - Count NF Blocked | compteur | 24 h | `raw` contient `NF` (chapitre 04) |
| Suricata - Scanners NF distincts (24 h) | compteur | dernière heure | statistiques SOC_STATS (chapitre 04) |
| Scanners - Règles locales bloquées (24 h) | compteur | 24 h | `raw` contient `CUSTOM` et `scanner` |
| Scanners - Modat bloqué (24 h) | compteur | 24 h | `event.alert.signature_id` = 1000048 |
| Scanners - BinaryEdge bloqué (24 h) | compteur | 24 h | `raw` contient `CUSTOM` et `BinaryEdge` |
| Scanners - Group-IB bloqué (24 h) | compteur | 24 h | `event.alert.signature_id` = 1000049 |
| Scanners - Censys hors NF bloqué (24 h) | compteur | 24 h | `event.alert.signature_id` = 1000050 |
| Suricata - NF Scanners Map | carte | 24 h | `raw` contient `NF` |
| Scanners - Carte règles locales (24 h) | carte | 24 h | `raw` contient `CUSTOM` et `scanner` |
| Scanners - Règles locales par heure (24 h) | courbe | 24 h | idem |
| Suricata - Scanners NF distincts par jour | courbe | 30 jours | statistiques SOC_STATS |
| Scanners - Fournisseurs, règles locales (7 j) | barres | 7 jours | idem, regroupé par `origin.geolocation.aso.keyword` |
| Scanners - Adresses bloquées, règles locales (7 j) | table | 7 jours | idem, regroupé par `origin.ip.keyword` |

Toutes les visualisations « Scanners - » filtrent aussi sur `event.eventType` = `alert` et `event.alert.action` = `blocked`. Le couple `CUSTOM` et `scanner` exclut la règle locale r00ts3c du chapitre 07, qui porte aussi le préfixe `CUSTOM DROP`.

**Contrôle de cohérence :** le compteur « Règles locales bloquées » doit être égal à la somme des quatre compteurs Modat, BinaryEdge, Group-IB et Censys. Au premier affichage : 4 = 4 + 0 + 0 + 0. Les compteurs à 0 pendant quelques jours n'indiquent pas un filtre cassé : ces scanners ne passent pas tous les jours.

### Deux pièges rencontrés

**L'ordre d'évaluation d'un `OR` en PostgreSQL n'est pas garanti.** La première version du script désignait la visualisation source soit par son ID (`id:1000018`), soit par son nom (`name:...`), avec une jointure du type `(src LIKE 'id:%' AND v.id = substr(src,4)::bigint) OR (...)`. PostgreSQL a évalué la conversion en `bigint` sur une ligne « name: », et la transaction entière a été annulée (`invalid input syntax for type bigint`). Sur une base de test, l'ordre avait été favorable par hasard. La version publiée utilise des `CASE`, dont l'ordre d'évaluation est garanti.

**Les libellés internes sont copiés avec la visualisation.** Les compteurs créés par copie affichaient « NF Scanners Blocked » et le tableau « Top IP scanners NF bloquées », libellés stockés dans `aggregation` ou `chart_config`. Le script les remplace par « Alertes bloquées » et « Adresses bloquées ». Après une copie, il faut toujours vérifier ces libellés, sinon le tableau de bord induit en erreur.

> ⚠️ **Données manquantes les 20 et 21 novembre 2026.** Pendant ces deux jours, OpenSearch a refusé de créer les index du jour (limite de 1000 shards atteinte) : les courbes du tableau de bord présentent un trou à ces dates. Cause et correction : [chapitre 01, limite de shards](01-installation.html#11-limite-de-1000-shards-sur-un-nœud-unique).

---

## Limites

- **Bloquer les scanners connus ne protège pas un service exposé.** Cela limite la présence de l'adresse du lab dans les catalogues publics (Shodan, Censys, Modat) et réduit le bruit, mais il suffit d'une sonde absente des listes pour y revenir, et les attaquants scannent depuis leurs propres adresses, absentes de toute liste. La seule vraie protection d'un service sensible reste de ne pas l'exposer.
- **Les listes changent, et peuvent perdre des adresses.** Les règles régénérées (Modat, BinaryEdge) suivent les listes officielles ; les règles fixes (Group-IB, Censys) et les règles NF vieillissent. La mesure de ce chapitre est à refaire périodiquement, par exemple chaque trimestre, avec les mêmes scripts.
- **La liste OpenFilters est communautaire.** Elle peut contenir une adresse légitime. Le lab ne l'utilise que pour refuser des connexions **entrantes** : une machine du lab peut toujours contacter ces adresses. Ne pas la charger sur le LAN en sortie.
- **Un scanner inconnu de toutes les listes passe encore.** Seule une autorisation par pays (alias GeoIP sur les règles du WAN) ou la fermeture du port règle ce cas. Le lab ne filtre pas par pays, pour continuer d'observer les attaques.
- **Les fiches existantes restent en ligne un certain temps.** Après un blocage, regarder la date de dernière observation, pas la présence de la fiche.
- **Les adresses cloud sont réattribuées.** Une sonde BinaryEdge hébergée chez AWS peut appartenir à quelqu'un d'autre la semaine suivante. Le risque est limité par la régénération hebdomadaire et par le fait que la règle ne vise que le trafic entrant vers `$HOME_NET`.

---

## Annexe : qui sont ces scanners ?

Techniquement, toutes ces organisations font la même chose : elles scannent l'ensemble des adresses IPv4 en continu, notent ce qui répond et constituent une base de données. Elles se distinguent par l'usage qu'elles en font et par leurs clients :

- **Moteurs de recherche d'actifs exposés :** la base est consultable par abonnement, par des défenseurs comme par des attaquants (Shodan, Censys, Criminal IP, FOFA, Modat).
- **Gestion de la surface d'attaque (ASM) :** l'entreprise cliente reçoit la liste de ce qu'elle expose sans le savoir (Palo Alto Networks Cortex Xpanse, Group-IB, Onyphe).
- **Notation de sécurité et assurance cyber :** une note est attribuée à chaque organisation à partir de ce qui est visible de l'extérieur (BitSight, SecurityScorecard, Coalition).
- **Recherche et intérêt général :** les résultats sont transmis gratuitement aux propriétaires des réseaux et aux CERT nationaux (Shadowserver).

### Le cas qui concerne directement les PME : notation et assurance

Une PME peut être notée sans le savoir. BitSight note plus de 200 000 organisations sur une échelle de 250 à 900, et sept des dix premiers assureurs cyber sont ses clients : ils s'en servent pour accepter ou refuser un dossier, fixer la prime et suivre les assurés. Moody's a investi 250 millions de dollars dans BitSight en 2021. L'assureur cyber Coalition a racheté BinaryEdge, une société zurichoise, en janvier 2020, pour alimenter sa souscription. SecurityScorecard, spécialiste du risque des fournisseurs, a racheté le scanner britannique Driftnet en mai 2026.

Concrètement, un service mal configuré visible depuis Internet peut peser sur la prime d'assurance d'une PME, ou sur sa note quand un grand client évalue ses fournisseurs, sans que personne ne l'en ait informée.

### Les scanners vus dans le lab

Organisations de la liste OpenFilters ayant produit plus de 150 événements dans le lab sur 30 jours (mesure de novembre 2026, voir [Mesurer ce qui frappe réellement](#mesurer-ce-qui-frappe-réellement)), hors regroupement « universities » de la liste (748 événements, plusieurs établissements de recherche). Informations vérifiées le 3 décembre 2026 ; ces sociétés changent souvent de nom ou de propriétaire.

| Organisation | Événements | Pays et origine | Activité | Désinscription |
|---|---|---|---|---|
| Modat | 7 771 | Pays-Bas (La Haye), fondée en 2024 | moteur de recherche d'actifs (Magnify) | aucune demande possible : publie ses adresses pour qu'on les bloque ([modat.io/opt-out](https://modat.io/opt-out)) |
| BinaryEdge (Coalition) | 1 708 | Suisse (Zurich), rachetée en 2020 par l'assureur américain Coalition | données pour la souscription d'assurance cyber | e-mail à `support@binaryedge.io` avec les adresses à exclure ([Coalition](https://help.coalitioninc.com/hc/en-us/articles/48928737389979-What-the-BinaryEdge-scanner-does-and-why-Coalition-may-scan-your-internet-facing-systems)) |
| Criminal IP (AI Spera) | 1 451 | Corée du Sud, fondée en 2017 | moteur de recherche et renseignement sur les menaces, ASM | aucune trouvée |
| Stretchoid | 1 200 | opérateur non identifié | se présente comme une plateforme d'identification des services exposés | formulaire sur [stretchoid.com](https://stretchoid.com/) ; le SANS Internet Storm Center relève le manque de transparence de l'opérateur et invite à la prudence avant de lui confier ses adresses |
| Shodan | 1 062 | États-Unis, lancé en 2009 par John Matherly | moteur de recherche d'actifs | aucune : seul le blocage est possible |
| Nokia Deepfield (Genome) | 1 058 | Nokia | cartographie d'Internet pour la détection et l'atténuation des attaques DDoS | aucune demande formelle ; plages publiées pour les bloquer ou les autoriser ([nokia.com/genomecrawler](https://nokia.com/genomecrawler)) |
| Driftnet (SecurityScorecard) | 883 | Royaume-Uni, rachetée en mai 2026 par SecurityScorecard | données pour la gestion du risque des fournisseurs | aucune trouvée |
| Shadowserver | 839 | fondation à but non lucratif (États-Unis et Pays-Bas) | recherche d'intérêt général, rapports gratuits aux CERT | aucune désinscription du scan ; rapports gratuits sur son propre réseau par abonnement ([FAQ](https://shadowserver.org/faq/why-are-your-ips-scanning-my-network)) |
| Infrawatch | 807 | Royaume-Uni, fondée en 2023 | renseignement sur l'infrastructure d'Internet (en bêta) | aucune trouvée ; respecterait `robots.txt` pour le web |
| Root Evidence | 765 | États-Unis (Boise, Idaho), fondée en 2025 | gestion des vulnérabilités, risque exprimé en dollars | formulaire ([rootevidence.com/scanners](https://www.rootevidence.com/scanners)) |
| ONYPHE | 679 | France, fondée en 2017 | ASM et renseignement sur les menaces | s'engage à traiter les demandes de suppression ; adresse de contact non publiée sur sa page de présentation |
| Censys | 617 | États-Unis (Ann Arbor), issu du projet ZMap de l'université du Michigan (2015) | moteur de recherche d'actifs et ASM | e-mail avec preuve de propriété ; l'historique déjà collecté n'est pas effacé ; pas d'exclusion des adresses cloud ([documentation](https://docs.censys.com/docs/opt-out-of-data-collection)) |
| VisionHeight | 582 | pays non indiqué | renseignement sur les menaces ; vend notamment des listes de blocage des scanners bruyants | aucune trouvée |
| Group-IB | 565 | Singapour (siège depuis 2019), fondée à Moscou en 2003 ; activité russe cédée en 2023 (F.A.C.C.T.) | ASM, renseignement sur les menaces, réponse à incident | aucune trouvée |
| Palo Alto Networks (Cortex Xpanse) | 548 | États-Unis (Santa Clara), Expanse rachetée en 2020 | ASM pour les clients de Palo Alto | aucune demande formelle ; plages publiées, contact `scaninfo@paloaltonetworks.com` pour signaler un abus ([documentation](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity)) |
| BitSight (Internet Census Group) | 264 | États-Unis (Boston), fondée en 2011 | notation de sécurité, assurance cyber | e-mail à `optout@internet-census.org`, exclusion valable six mois, à renouveler ([internet-census.org](https://www.internet-census.org/)) |
| securityresearch.net | 229 | non identifié | inconnue | aucune trouvée |
| VirusTotal (Google) | 223 | Espagne (Málaga) d'origine, propriété de Google depuis 2012 | analyse de fichiers et d'URL ; scan quotidien de l'IPv4 depuis octobre 2026 | demande d'exclusion au support ([documentation](https://gtidocs.virustotal.com/docs/asm-opt-out)) |
| NETSCOUT | 184 | États-Unis (Westford, Massachusetts) | repérage des systèmes utilisables pour des attaques DDoS | formulaire, avec vérification de propriété, à renouveler chaque année ([internet-albedo.net](https://internet-albedo.net/)) |
| FOFA | 174 | Chine (Hunan HuaShun Xin'an Technology) | moteur de cartographie du cyberespace | aucune trouvée |
| IPIP.NET | 164 | Chine (Pékin), fondée en 2015 | géolocalisation et renseignement sur les adresses IP | aucune trouvée |

### Se désinscrire ou bloquer ?

Les deux se complètent, mais aucun ne suffit seul :

- **La désinscription** retire, en principe, les adresses de la base et des scans futurs. Elle dépend entièrement de la bonne volonté de l'opérateur : selon une étude publiée en 2025 dans IEEE Access, environ la moitié des scanners identifiables ne respectent pas les demandes de désinscription, et près de 70 % des scanners de recensement ne révèlent pas leur identité. Elle oblige aussi à communiquer la liste de ses adresses, ce qui demande de la prudence avec un opérateur non identifié.
- **Le blocage**, comme dans ce chapitre, ne dépend que de vous, mais suppose des listes d'adresses à jour, et l'historique déjà collecté reste dans les bases.

Pour une PME, l'ordre raisonnable est : réduire d'abord ce qui est exposé, puis bloquer les scanners connus, et demander la désinscription auprès de ceux qui la proposent et dont l'opérateur est clairement identifié (Censys, BitSight, NETSCOUT, BinaryEdge, VirusTotal).

### Sources de l'annexe

- Modat : [modat.io/opt-out](https://modat.io/opt-out), [The Hague Security Delta](https://securitydelta.nl/partners/overview-partners/modat)
- BinaryEdge et Coalition : [Coalition, rachat de BinaryEdge](https://www.coalitioninc.com/announcements/coalition-acquires-security-threat-intelligence-provider-binaryedge), [Greater Zurich Area](https://www.greaterzuricharea.com/en/news/american-insurance-provider-acquires-binaryedge), [Coalition, le scanner BinaryEdge](https://help.coalitioninc.com/hc/en-us/articles/48928737389979-What-the-BinaryEdge-scanner-does-and-why-Coalition-may-scan-your-internet-facing-systems)
- Criminal IP : [KoreaTechDesk, AI Spera](https://koreatechdesk.com/ai-spera-south-koreas-ai-cybersecurity-company-scaling-global-heights-with-criminal-ip)
- Stretchoid : [stretchoid.com](https://stretchoid.com/), [SANS Internet Storm Center](https://isc.sans.edu/diary/30670)
- Shodan : [Wikipédia](https://en.wikipedia.org/wiki/Shodan_(website)), [Comparitech](https://comparitech.com/blog/vpn-privacy/remove-device-shodan), [Creditsafe, Shodan LLC](https://www.creditsafe.com/business-index/en-gb/company/shodan-llc-us70062506)
- Nokia Deepfield : [nokia.com/genomecrawler](https://nokia.com/genomecrawler)
- Driftnet et SecurityScorecard : [SiliconANGLE](https://siliconangle.com/2026/05/14/securityscorecard-acquires-internet-scanning-startup-driftnet-bolster-third-party-risk-platform/), [SecurityScorecard](https://securityscorecard.com/company/press/securityscorecard-acquires-driftnet/)
- Shadowserver : [FAQ](https://shadowserver.org/faq/why-are-your-ips-scanning-my-network), [statut d'organisation à but non lucratif](https://www.shadowserver.org/hp-rewrite/2b547fe325128a22940dcd30a9f7f829)
- Infrawatch : [CyberSecTools](https://cybersectools.com/companies/infrawatch.md), [Known Agents](https://knownagents.com/agents/infrawatch)
- Root Evidence : [SecurityWeek](https://www.securityweek.com/root-evidence-launches-with-12-5-million-in-seed-funding/), [rootevidence.com/scanners](https://www.rootevidence.com/scanners)
- ONYPHE : [onyphe.io/about](https://www.onyphe.io/about)
- Censys : [université du Michigan](https://news.engin.umich.edu/2018/01/internet-scanning-u-m-startup-offers-new-approach-to-cybersecurity/), [désinscription](https://docs.censys.com/docs/opt-out-of-data-collection)
- VisionHeight : [AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-a5o6iofk7yfpy)
- Group-IB : [Wikipédia](https://en.wikipedia.org/wiki/Group-IB), [siège de Singapour](https://www.group-ib.com/media-center/press-releases/gib-singapore-hq/)
- Palo Alto Networks : [rachat d'Expanse](https://www.paloaltonetworks.com/company/press/2020/palo-alto-networks-completes-acquisition-of-expanse), [activité de scan](https://cortex-docs.paloaltonetworks.com/cortex-xpanse/reference/scanning-activity)
- BitSight : [Wikipédia](https://en.wikipedia.org/wiki/BitSight), [Internet Census Group](https://www.internet-census.org/)
- VirusTotal : [Wikipédia](https://en.wikipedia.org/wiki/VirusTotal), [Cyber Security News, scan quotidien](https://cybersecuritynews.com/virustotal-adds-daily-internet-scanning/), [désinscription](https://gtidocs.virustotal.com/docs/asm-opt-out)
- NETSCOUT : [internet-albedo.net](https://internet-albedo.net/), [Wikipédia](https://en.wikipedia.org/wiki/NetScout_Systems)
- FOFA : [en.fofa.info](https://en.fofa.info/about/en)
- IPIP.NET : [Neudata](https://www.neudata.co/1/vendors/ipip-net)
- Étude sur la désinscription : [IEEE Access, « Please Stop Knocking on My Door »](https://ieeeaccess.ieee.org/featured-article/please-stop-knocking-on-my-door-an-empirical-study-on-opt-out-of-internet-wide-scanning/)

---

> ℹ️ *Mesures : UTMStack v11.3 CE, OPNsense 26.1, Suricata 8, novembre 2026. Cas Shodan et blocage au pare-feu : OPNsense 26.7.11, Suricata 8.0.9, décembre 2026.*

---

[← Règles de corrélation YAML](11-correlations-yaml.md) | [Retour à l'index](../) | [Et pour une PME à petit budget ? →](13-pme-petit-budget.md)
