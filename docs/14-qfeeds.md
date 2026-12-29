---
title: "Chapitre 14 : Q-Feeds, repérer un poste qui contacte une adresse malveillante | DoIt4Everyone"
description: "Plugin Q-Feeds sur OPNsense, formule gratuite : blocage des connexions du LAN vers les adresses malveillantes connues, journal filterlog dans UTMStack et règle de corrélation testée sans contacter d'adresse malveillante."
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

# Chapitre 14 : Q-Feeds, repérer un poste qui contacte une adresse malveillante

> [← Retour à l'index](../)

## Sommaire

- [Pourquoi surveiller le trafic sortant](#pourquoi-surveiller-le-trafic-sortant)
- [Ce qu'est Q-Feeds](#ce-quest-q-feeds)
- [Étape 1 : installer le plugin](#étape-1--installer-le-plugin)
- [Étape 2 : créer la règle LAN](#étape-2--créer-la-règle-lan)
- [Étape 3 : vérifier que les blocages arrivent dans UTMStack](#étape-3--vérifier-que-les-blocages-arrivent-dans-utmstack)
- [Étape 4 : la règle de corrélation](#étape-4--la-règle-de-corrélation)
- [Étape 5 : tester sans contacter d'adresse malveillante](#étape-5--tester-sans-contacter-dadresse-malveillante)
- [Traiter une alerte](#traiter-une-alerte)
- [Limites](#limites)
- [Sources](#sources)

---

## Pourquoi surveiller le trafic sortant

Les chapitres précédents traitent surtout de ce qui arrive d'Internet : scanners, tentatives d'exploitation, listes de blocage. Ce chapitre regarde dans l'autre sens. **Un poste du réseau interne qui cherche à joindre une adresse malveillante connue est peut-être déjà compromis.** Un logiciel malveillant installé sur un poste contacte en général un serveur extérieur, pour recevoir des ordres ou envoyer des données.

La chaîne mise en place :

1. Q-Feeds fournit une liste d'adresses malveillantes à OPNsense ;
2. une règle de pare-feu bloque et journalise les connexions du LAN vers ces adresses ;
3. le journal du pare-feu arrive dans UTMStack ;
4. une règle de corrélation lève une alerte de sévérité High.

---

## Ce qu'est Q-Feeds

Q-Feeds est un fournisseur européen de renseignement sur les menaces. Son plugin pour OPNsense, `os-q-feeds-connector`, est distribué par le dépôt officiel. Il télécharge des listes et les met à disposition du pare-feu, sous la forme d'un alias.

**C'est du blocage par réputation, pas de la détection.** Une adresse absente de la liste passe. Q-Feeds complète Suricata, il ne le remplace pas.

Le chapitre utilise la formule gratuite (Community).

> ℹ️ **Âge des données de la formule gratuite.** Le site de l'éditeur annonce un retard de 24 heures. Sa documentation pour OPNsense et le comparatif de Thomas-Krenn parlent de 7 jours. L'éditeur a annoncé en avril 2026 une amélioration de cette formule, ce qui peut expliquer l'écart. Dans le lab, le plugin télécharge une nouvelle liste une fois par jour, mais cela ne dit rien de l'âge des adresses qu'elle contient.

**Pas de règle sur le WAN.** La documentation d'OPNsense propose aussi de bloquer les connexions entrantes. Le lab ne l'a pas fait : CrowdSec, Spamhaus et les règles NF couvrent déjà ce trafic.

---

## Étape 1 : installer le plugin

1. Créer un compte sur le portail Q-Feeds (`tip.qfeeds.com`), choisir la formule Community et générer une clé API.
2. Dans OPNsense, **System → Firmware → Plugins** : installer `os-q-feeds-connector`.
3. **Security → Q-Feeds Connect** : coller la clé dans **API key**, laisser **Register domain feeds** décoché, puis **Apply**.
4. Onglet **Feeds** : les listes doivent apparaître avec une date de mise à jour récente.

> ⚠️ La clé API identifie le compte. La masquer entièrement avant de publier une capture d'écran.

Vérifier que l'alias est rempli :

```sh
pfctl -t __qfeeds_malware_ip -T show | wc -l
```

Résultat dans le lab le 29 décembre 2026 : **190 986 entrées**.

---

## Étape 2 : créer la règle LAN

**Firewall → Rules**, sélectionner l'interface **LAN**, puis `+` :

| Champ | Valeur |
|---|---|
| Action | **Block** (le formulaire propose Pass par défaut) |
| Interface | LAN |
| Quick | coché |
| Direction | In |
| Version | IPv4 |
| Protocol | any |
| Source | LAN network |
| Destination | `__qfeeds_malware_ip` |
| Log | **coché** : sans journal, pas d'alerte |
| Description | `Q-Feeds - LAN vers IP malveillante connue` |

Trois pièges rencontrés en direct :

- **L'action par défaut est Pass.** Une règle enregistrée ainsi autoriserait le trafic que l'on veut bloquer.
- **L'alias se choisit dans la liste déroulante, à la place de « Single host or Network ».** Si les deux sont sélectionnés, le formulaire refuse l'enregistrement (`A value is required`).
- **Le bouton Apply.** Une règle enregistrée n'est pas active tant que l'on n'a pas cliqué sur **Apply**.

La règle doit se trouver **au-dessus** de « Default allow LAN to any rule ». Sinon, le trafic est autorisé avant de l'atteindre.

### Relever l'identifiant de la règle

OPNsense donne à chaque règle un identifiant (UUID) et l'écrit dans chaque ligne de journal. La corrélation s'appuie dessus :

```sh
pfctl -sr -vv | grep -A1 qfeeds_malware_ip
```

```text
@83 block drop in log quick on vmx0 inet from (vmx0:network:1) to <__qfeeds_malware_ip:190986> label "06341492-278b-48ef-b90b-800fbb2a0807"
  [ Evaluations: 11        Packets: 0         Bytes: 0           States: 0     ]
```

L'identifiant est la valeur de `label`. `Packets: 0` indique qu'aucun poste n'a encore été bloqué par cette règle.

---

## Étape 3 : vérifier que les blocages arrivent dans UTMStack

Ne pas tester avec une vraie adresse malveillante. La plage `192.0.2.0/24` est réservée à la documentation : personne n'y répond.

1. Créer une règle temporaire identique à la précédente, avec `192.0.2.0/24` comme destination, au-dessus de la règle d'autorisation, puis **Apply**.
2. Depuis un poste du LAN, et non depuis OPNsense, lancer `ping 192.0.2.1`.
3. Dans **Firewall → Log Files → Live View**, filtrer sur `192.0.2.1` : les lignes doivent être en rouge, sur l'interface LAN.
4. Dans UTMStack, chercher `192.0.2.1` dans le Log Explorer.

Ligne reçue dans le lab, raccourcie :

```text
<134>1 2026-12-29T15:17:25+01:00 … filterlog 69392 - [meta sequenceId="2473"] 84,,,bb973d47-782d-4a51-8b47-b1cf9cb7563b,vmx0,match,block,in,4,0x0,,128,56692,0,none,1,icmp,60,10.100.1.153,192.0.2.1,datalength=40
```

Le processus est `filterlog`, le journal du pare-feu. Le quatrième champ est l'identifiant de la règle. Les deux adresses sont la source (le poste) et la destination.

> ℹ️ Si rien n'arrive dans UTMStack, vérifier que le journal du pare-feu fait partie des journaux transmis. Dans ce lab, il l'était déjà.

Une fois le test terminé, **supprimer la règle temporaire** et cliquer sur **Apply**.

---

## Étape 4 : la règle de corrélation

L'événement arrive avec le type `syslog` : le poste et l'adresse visée restent dans le texte, sans champ dédié. La règle cherche donc l'identifiant de la règle de pare-feu dans le message brut :

```yaml
where: |-
  contains("raw", "UUID-DE-VOTRE-REGLE") &&
  contains("raw", ",block,in,")
afterEvents: []
groupBy:
  - adversary.host
deduplicateBy: []
```

Le fichier complet est dans le dépôt : [`rules/opnsense/qfeeds-lan-malicious-ip-lab.yml`](https://github.com/doit4everyone/utmstack-lab/blob/main/rules/opnsense/qfeeds-lan-malicious-ip-lab.yml).

> ⚠️ **Remplacer `UUID-DE-VOTRE-REGLE` avant l'import** par l'identifiant relevé à l'étape 2. Sans cela, la règle s'importe et ne se déclenche jamais, sans aucun message. Si la règle de pare-feu est recréée, son identifiant change : corriger aussi la corrélation.

**Pourquoi `groupBy`.** Un poste compromis peut répéter ses tentatives des centaines de fois. Or UTMStack désactive une règle qui produit plus de 50 alertes non regroupées depuis une même source ([chapitre 11](11-correlations-yaml.md#bonnes-pratiques-décriture-des-règles-v1130)). Sans regroupement, la règle risquerait de s'arrêter pendant l'incident.

Importer le fichier (**Threat Management → Correlation Rules → Import**), [vérifier que la règle est active](11-correlations-yaml.md#après-un-import--vérifier-que-la-règle-est-active), puis redémarrer les event-processors :

```bash
docker service update --force utmstack_event-processor-worker
sleep 30
docker service update --force utmstack_event-processor-manager
```

---

## Étape 5 : tester sans contacter d'adresse malveillante

Envoyer depuis OPNsense une fausse ligne de journal, au format exact de `filterlog`, avec l'identifiant de la règle Q-Feeds :

```sh
logger -p local0.info -t filterlog '84,,,UUID-DE-VOTRE-REGLE,vmx0,match,block,in,4,0x0,,128,56692,0,none,1,icmp,60,10.100.1.153,192.0.2.1,datalength=40'
```

Résultats du 29 décembre 2026 :

| Envoi | Résultat |
|---|---|
| Deux lignes presque simultanées | Deux alertes High séparées |
| Une ligne deux minutes plus tard | Regroupée sous une alerte ouverte (colonne **Echoes** à 1) |

Le regroupement fonctionne donc, sauf quand les premiers événements arrivent ensemble. Explication probable : la première alerte n'est pas encore enregistrée quand la seconde est traitée.

Ce test valide la corrélation, pas le blocage : celui-ci est vérifié à l'étape 3.

---

## Traiter une alerte

1. Lire le message brut : la première adresse est le poste du LAN, la seconde l'adresse malveillante.
2. **Ouvrir aussi les alertes regroupées** : elles peuvent concerner un autre poste.
3. Vérifier la réputation et le propriétaire de l'adresse distante.
4. Sur le poste, retrouver le processus à l'origine de la connexion (Sysmon 3 et 22, cache DNS, `Get-NetTCPConnection`).
5. Si le poste est compromis, l'isoler. **Le blocage arrête la communication, pas le programme qui l'a lancée.**
6. En cas de faux positif, le signaler sur le portail Q-Feeds.

---

## Limites

- **La liste a du retard.** Une adresse récente n'y figure pas : l'absence d'alerte ne prouve pas que le réseau est sain.
- **L'alerte ne nomme pas le poste.** Toutes les alertes portent le nom d'OPNsense. Un deuxième poste compromis est donc rangé sous la première alerte. UTMStack possède un analyseur pour pfSense qui extrait les adresses de `filterlog` ; sa compatibilité avec le format d'OPNsense n'a pas été testée.
- **Seul le LAN est couvert, en IPv4.** Les VPN, un second site ou une machine placée avant OPNsense ne passent pas par cette règle.
- **Le volet DNS n'est pas testé.** Q-Feeds fournit aussi une liste de domaines, utilisable avec Unbound. Un utilisateur a signalé, pendant la phase de test du plugin, qu'elle remplaçait les listes de blocage déjà choisies dans Unbound : à vérifier avant de l'activer.
- **Aucun cas réel à ce jour.** La chaîne est validée par des tests, pas encore par une vraie détection.

---

## Sources

- OPNsense : [Q-Feeds connector](https://docs.opnsense.org/manual/qfeeds.html)
- Q-Feeds : [formules](https://qfeeds.com/get-started/), [documentation pour OPNsense](https://qfeeds.com/en-opnsense-documentation), [annonce d'avril 2026 sur les formules Community et Plus](https://forum.opnsense.org/index.php?topic=51569.0)
- Thomas-Krenn : [comparatif des formules](https://www.thomas-krenn.com/en/wiki/Q-Feeds_Versions:_Feature_Comparison)
- Forum OPNsense : [liste de domaines et listes Unbound](https://forum.opnsense.org/index.php?topic=49123.225)
- MITRE ATT&CK : [T1071, Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)

---

> ℹ️ *Testé le 29 décembre 2026 sur UTMStack v11.4.11 CE et OPNsense 26.7, avec la formule Community de Q-Feeds.*

---

[← Et pour une PME à petit budget ?](13-pme-petit-budget.md) | [Retour à l'index →](../)
