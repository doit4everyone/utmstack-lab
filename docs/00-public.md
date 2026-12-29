---
title: "À qui s'adresse ce lab | DoIt4Everyone"
description: "Les publics visés par la documentation UTMStack Lab : prestataires informatiques, informaticiens internes, personnes en formation, communauté UTMStack. Ce que ce lab n'est pas : un mode d'emploi pour PME à petit budget."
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

# À qui s'adresse ce lab

> [← Retour à l'index](../)

Ce lab documente un SIEM complet : UTMStack, Suricata, CrowdSec, réponse automatique (SOAR), règles de corrélation et pipeline d'analyse par IA locale. Il est construit pour une infrastructure de type PME, mais ce n'est **pas un mode d'emploi pour une PME à petit budget**. Faire fonctionner cet ensemble demande du temps, des compétences et un entretien régulier : les mises à jour d'UTMStack, de Suricata ou d'OPNsense cassent parfois ce qui marchait la veille, et le lab en donne plusieurs exemples.

Pour une PME sans informaticien, les priorités sont ailleurs : elles sont décrites au [chapitre 13](13-pme-petit-budget.md).

---

## Les prestataires informatiques

C'est le public principal. Un prestataire qui surveille plusieurs PME peut mutualiser un SIEM et un SOAR entre ses clients : c'est le modèle où un outil comme UTMStack prend tout son sens, parce que le coût d'entretien est partagé.

Le lab lui apporte ce que la documentation de l'éditeur ne donne pas :

- des règles de corrélation testées en conditions réelles ;
- une chaîne de réponse automatique qui fonctionne, du SIEM jusqu'au blocage sur le pare-feu ;
- surtout, les pièges rencontrés et leur solution : un contrôle de sécurité d'UTMStack v11.4 qui désactive le SOAR sans message d'erreur, les cartes réseau e1000 qui rendent Suricata instable en mode IPS, les alertes marquées comme traitées alors qu'aucun blocage n'a eu lieu.

## Les informaticiens internes des PME moyennes

Une entreprise de 50 à 200 personnes, avec un ou deux informaticiens qui veulent savoir ce qui se passe sur leur réseau. Ils ont le temps d'entretenir un SIEM, à condition de ne pas repartir de zéro. Le lab leur évite des semaines d'essais et d'erreurs.

## Les personnes en formation

Futurs analystes SOC, étudiants, personnes en reconversion vers la cybersécurité. Le lab montre un environnement complet, avec de vraies pannes, de vrais faux positifs et la démarche suivie pour les résoudre, y compris les fausses pistes. Les chapitres sont écrits pour être reproduits sous VMware Workstation.

## La communauté UTMStack

La documentation officielle d'UTMStack est succincte, et les changements de comportement entre versions ne sont pas toujours annoncés. Les chapitres de ce lab documentent ce qui a été constaté version après version, avec les commandes de vérification.

---

## Ce que ce lab n'est pas

- **Pas une solution clé en main.** Chaque chapitre décrit un lab, avec ses adresses, ses choix et ses limites. Tout doit être adapté avant une mise en production.
- **Pas une garantie de protection.** Un SIEM détecte, il ne protège pas à lui seul. Le [chapitre 13](13-pme-petit-budget.md) explique pourquoi la réduction de l'exposition passe avant.
- **Pas un remplaçant de l'EDR.** Le SIEM travaille au niveau du réseau et de l'infrastructure ; l'EDR protège les postes de l'intérieur. Les deux sont complémentaires.

---

> ℹ️ *Lab exploité sur UTMStack v11.4.11 CE, OPNsense 26.7.11, Suricata 8.0.9, décembre 2026.*

---

[Retour à l'index](../) | [Installation et architecture →](01-installation.md)
