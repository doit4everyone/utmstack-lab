---
title: "Chapitre 13 : Et pour une PME à petit budget ? | DoIt4Everyone"
description: "Ce que le lab enseigne à une PME qui n'a ni SIEM ni informaticien : les listes de blocage ont toujours du retard, un SIEM détecte mais ne protège pas, un SOAR peut tomber en panne en silence. Priorités concrètes : réduire l'exposition, sauvegardes, EDR, quelqu'un qui réagit."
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

# Chapitre 13 : Et pour une PME à petit budget ?

> [← Retour à l'index](../)

## Sommaire

- [Point de départ : peut-on reproduire le blocage des scanners ailleurs ?](#point-de-départ--peut-on-reproduire-le-blocage-des-scanners-ailleurs-)
- [Toute liste de blocage a du retard](#toute-liste-de-blocage-a-du-retard)
- [Ce qui compte : pouvoir voir les trous](#ce-qui-compte--pouvoir-voir-les-trous)
- [Protéger, voir, réagir, juger](#protéger-voir-réagir-juger)
- [Les priorités pour une PME à petit budget](#les-priorités-pour-une-pme-à-petit-budget)
- [Ce qui est déconseillé](#ce-qui-est-déconseillé)
- [Quand le SIEM devient utile](#quand-le-siem-devient-utile)
- [Sources](#sources)

---

Les chapitres précédents décrivent un SIEM complet, avec détection, corrélation et réponse automatique. Ce chapitre prend le problème dans l'autre sens : **que retenir de ce lab pour une PME qui n'a ni SIEM, ni informaticien, ni budget de sécurité important ?** La réponse tient en peu de mots : réduire l'exposition, des sauvegardes fiables, un EDR, et quelqu'un qui réagit. Le reste du chapitre explique pourquoi.

---

## Point de départ : peut-on reproduire le blocage des scanners ailleurs ?

Le [chapitre 12](12-scanners-internet.md) a mesuré que les règles NF laissaient passer une adresse Modat sur trois. La question suivante était naturelle : un pare-feu propriétaire courant en PME fait-il mieux ? Une recherche a été menée en décembre 2026 sur six éditeurs (Fortinet, Palo Alto Networks, Sophos, WatchGuard, Check Point, SonicWall), sur deux points :

- existe-t-il une catégorie native « scanners Internet », et peut-on **consulter son contenu** ?
- peut-on charger une liste d'adresses externe, et avec quelles limites ?

| Éditeur | Catégorie « scanners » native | Contenu consultable | Liste externe : limites documentées |
|---|---|---|---|
| Fortinet | Oui, entrées de type « …-Scanner » dans la base ISDB | Oui, en ligne de commande | De 128 000 entrées par liste (avant 7.4.4) à 5 millions (haut de gamme, 7.6.3) |
| Palo Alto Networks | Seulement avec la licence séparée Advanced IP Defense | Non précisé par la documentation | 30 listes, nombre d'entrées selon le modèle |
| Sophos (v21) | Non trouvée | Sans objet | Espace réservé en mémoire, valeur non publiée |
| WatchGuard (2026.4) | Non trouvée | Sans objet ; même la liste chargée n'est pas visible | 2 Mo, environ 131 000 adresses |
| Check Point | Non trouvée | Sans objet | 50 000 adresses par liste, 350 000 au total |
| SonicWall | Non trouvée | Sans objet | En pourcentage des objets du modèle |

> ⚠️ Ces informations proviennent de la documentation publique des éditeurs (voir [Sources](#sources)) et n'ont pas été testées sur du matériel réel. Les licences nécessaires n'ont pas été vérifiées pour tous les éditeurs.

---

## Toute liste de blocage a du retard

Tous ces pare-feu ont des trous, et OPNsense aussi : le chapitre 12 l'a montré. Le problème ne vient pas de la marque, mais de la méthode. Une liste de blocage est toujours en retard sur le terrain, pour trois raisons :

- **Les adresses changent.** Les scanners louent de nouvelles plages chez des hébergeurs cloud. Une adresse inconnue hier ne figure sur aucune liste aujourd'hui.
- **Le rafraîchissement prend du temps.** Entre l'apparition d'un scanner et son arrivée dans la liste chargée par le pare-feu, il s'écoule des heures. Avec l'offre gratuite de CrowdSec, la liste n'est mise à jour qu'une fois par jour.
- **La taille est plafonnée.** Il faut choisir ce que l'on bloque.

Une liste de blocage réduit le bruit. Elle ne protège pas, à elle seule, un service exposé.

---

## Ce qui compte : pouvoir voir les trous

Ce qui distingue les produits n'est pas d'avoir des trous ou non, c'est de **pouvoir les mesurer** :

- chez **Fortinet**, la liste des scanners se lit en ligne de commande (`diagnose internet-service id <ID>`) : on peut la comparer aux scanners réellement observés ;
- chez **Palo Alto Networks**, la liste existe, mais sous licence et sans contenu documenté ;
- chez **WatchGuard**, les adresses d'une liste chargée par l'administrateur ne sont pas affichées ;
- chez les autres, rien n'est natif : on sait ce que l'on a mis dans la liste, rien de plus.

La seule liste dont on maîtrise entièrement le contenu est celle que l'on publie soi-même, par exemple les adresses bannies par un SOAR.

---

## Protéger, voir, réagir, juger

Le lab repose sur quatre maillons, et chacun a un rôle distinct :

| Maillon | Rôle | Dans le lab |
|---|---|---|
| Réduire l'exposition | **Protège** | Pare-feu OPNsense, services non exposés |
| SIEM | **Voit** | UTMStack, Suricata, CrowdSec |
| SOAR | **Réagit vite** aux cas évidents | Bannissement automatique des scanners externes ([chapitre 05](05-soar.md)) |
| Humain | **Juge** le reste et surveille les outils | L'administrateur du lab |

Un SIEM détecte, il ne protège pas. Un scanner n'est un danger que s'il trouve quelque chose à attaquer : la protection se joue avant, dans ce que l'on expose.

Le SOAR remplace l'humain pour les réactions répétitives et sans ambiguïté, pas pour le jugement. Un compte qui se connecte depuis un pays inhabituel demande de comprendre le contexte avant d'agir : l'automatiser, c'est risquer de bloquer un client ou son propre accès. C'est pourquoi le SOAR du lab ignore les adresses privées par conception.

Surtout, **un SOAR peut tomber en panne sans prévenir**. Le lab l'a vécu en décembre 2026 : un contrôle de sécurité ajouté dans UTMStack v11.4 a désactivé les bannissements sans aucun message d'erreur, pendant qu'un script de fermeture des alertes continuait à les marquer comme traitées. Tout semblait en ordre alors que plus rien n'était bloqué. Un SOAR en panne est pire que pas de SOAR, parce qu'on se croit protégé. Trois semaines plus tard, la détection elle-même s'est arrêtée pendant 19 heures, tuée par un manque de mémoire sur le pare-feu, sans la moindre alerte ([chapitre 07](07-custom-rules.md#partie-7--un-seul-redémarrage-nocturne-et-un-chien-de-garde)). Le même risque a été traité pour le pipeline d'IA locale au [chapitre 09](09-pipeline-llm.md#11-supervision-du-pipeline--détecter-la-panne-silencieuse).

Si un maillon manque, les autres perdent une grande partie de leur valeur.

---

## Les priorités pour une PME à petit budget

Dans l'ordre :

### 1. Fermer les portes

Coût presque nul, effet le plus important :

- rien d'exposé sur Internet sans nécessité : pas d'interface d'administration du pare-feu, pas de bureau à distance (RDP) ouvert ;
- authentification multifacteur partout, en priorité sur la messagerie, le VPN et les comptes administrateurs ;
- mises à jour rapides, surtout celles du pare-feu et du VPN : les scanners cherchent avant tout des failles connues sur des équipements non corrigés ;
- comptes administrateurs séparés des comptes utilisés au quotidien.

### 2. Pouvoir repartir

Des sauvegardes hors ligne ou immuables, avec un test de restauration au moins une fois par an. C'est la seule mesure qui sauve l'entreprise quand toutes les autres ont échoué.

### 3. Protéger les postes plutôt que surveiller le réseau

Pour une PME déjà sur Microsoft 365, l'offre **Business Premium** inclut Defender for Business (un EDR, avec investigation et correction automatiques), Intune et Entra ID P1. C'est en quelque sorte un SIEM et un SOAR limités aux postes et aux comptes, entretenus par l'éditeur. Defender for Business fonctionne de façon autonome, sans Sentinel : voir le [chapitre 09](09-pipeline-llm.md#7-positionnement-économique--combien-coûte-lalternative).

### 4. Un pare-feu correct, sans surinvestir

Un modèle d'entrée de gamme d'une marque reconnue avec ses abonnements de sécurité, ou un OPNsense entretenu par un prestataire. Les listes de blocage sont utiles pour réduire le bruit, pas comme protection principale.

### 5. Quelqu'un qui réagit

- Soit un prestataire qui reçoit les alertes de l'EDR et du pare-feu et qui intervient : un contrat de supervision simple, pas forcément un SOC disponible jour et nuit ;
- soit, au minimum, une personne interne formée et une procédure écrite : qui appeler, quoi débrancher, dans quel ordre.

---

## Ce qui est déconseillé

**Un SIEM auto-hébergé sans personne pour l'exploiter.** Un SIEM sans quelqu'un qui lit les alertes devient une boîte que personne n'ouvre. Il demande aussi un entretien régulier : dans ce lab, une seule mise à jour d'UTMStack a suffi à désactiver la réponse automatique, et il a fallu passer à des mises à jour manuelles, contrôlées une par une, pour éviter que cela se reproduise.

**Compter sur une catégorie de pare-feu pour être protégé.** Qu'elle s'appelle « scanners », « IP malveillantes » ou autrement, elle aura toujours du retard sur le terrain.

---

## Quand le SIEM devient utile

Le SIEM devient nécessaire quand on veut **savoir** si quelque chose est passé : une tentative réussie, un compte compromis, un déplacement à l'intérieur du réseau. Pour cela, il n'existe pas d'autre moyen. Deux situations le justifient pour une PME :

- **la PME a grandi** et dispose d'un informaticien qui a le temps de l'exploiter : c'est l'un des publics décrits dans la page [À qui s'adresse ce lab](00-public.md) ;
- **un prestataire le mutualise** entre plusieurs clients : le coût d'entretien est partagé, et c'est le modèle où un outil comme UTMStack prend tout son sens.

Dans les deux cas, la règle reste la même : réduire l'exposition protège, le SIEM détecte, le SOAR réagit aux cas évidents, et un humain juge le reste et vérifie que les outils fonctionnent encore.

---

## Sources

- Fortinet : [ISDB, liste des services et commandes de consultation](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Internet-Service-Database-List-of-services-IP/ta-p/192757), [bloquer les scans Shodan](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-block-IoT-scans-from-Shodan/ta-p/329640), [threat feeds (7.4)](https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/891236), [limites des listes externes](https://community.fortinet.com/t5/FortiGate/Technical-Tip-External-threat-list-resource-entry-limits/ta-p/378964), [évolution des limites en 7.4.4](https://docs.fortinet.com/document/fortigate/7.4.0/new-features/677896/external-resource-entry-limit-enhancements-7-4-4)
- Palo Alto Networks : [listes prédéfinies d'Advanced IP Defense](https://docs.paloaltonetworks.com/advanced-ip-defense/getting-started/advanced-ip-defense-predefined-edls), [protection par listes d'Advanced IP Defense](https://docs.paloaltonetworks.com/advanced-ip-defense/getting-started/advanced-ip-defense-edl-based-protection)
- Sophos : [Firewall v21, listes de menaces tierces](https://www.sophos.com/en-us/blog/sophos-firewall-v21-third-party-threat-feeds), [forum Sophos, limites en SFOS 21](https://community.sophos.com/sophos-xg-firewall/f/discussions/148256/sfos-21-third-party-threat-feed-limits)
- WatchGuard : [Configure Custom Dynamic Aliases](https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/Fireware/policies/custom_dynamic_aliases.html)
- Check Point : [External Network Feeds (R81.20)](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Network_Feed.htm), [External Network Feeds (R82.10)](https://sc1.checkpoint.com/documents/R82.10/WebAdminGuides/EN/CP_R82.10_SecurityManagement_AdminGuide/Content/Topics-SECMG/Network_Feed.htm)
- SonicWall : [fichier DEAG (SonicOS 7.1)](https://sonicwall.com/support/technical-documentation/docs/sonicos-7-1-objects/Content/Match_Objects/Dynamic_Group/about-deag-file.htm)
- CrowdSec : [intégration des listes de blocage dans les pare-feu](https://docs.crowdsec.net/u/integrations/intro)

---

> ℹ️ *Recherche menée en décembre 2026 sur la documentation publique des éditeurs. Lab exploité sur UTMStack v11.4.11 CE, OPNsense 26.7, Suricata 8.*

---

[← Scanners Internet](12-scanners-internet.md) | [Retour à l'index](../) | [Q-Feeds →](14-qfeeds.md)
