#!/bin/sh
# Mise à jour hebdomadaire des règles suricata-update sur OPNsense (cron : lundi 03:00)
# /usr/local/bin/update-suricata-rules.sh, cron /etc/cron.d/suricata-update :
#   0 3 * * 1 root /usr/local/bin/update-suricata-rules.sh >> /var/log/suricata-update.log 2>&1
# Exclusions (DNP3, doublons Feodo Tracker et NF) : /var/lib/suricata/update/disable.conf
# ptrules/open désactivée le 2026-12-01 : certificat émis par le Russian Trusted Root CA, non reconnu
/usr/local/bin/suricata-update update-sources
/usr/local/bin/suricata-update \
  --disable-conf /var/lib/suricata/update/disable.conf \
  -o /usr/local/etc/suricata/opnsense.rules \
  --no-test

# Copie dans le dossier source d'OPNsense : à chaque installation de règles (démarrage, Apply),
# OPNsense recopie rules/suricata.rules vers opnsense.rules/ ; sans cette copie, une version
# non filtrée (juin 2026) écrasait le résultat et annulait disable.conf
cp /usr/local/etc/suricata/opnsense.rules/suricata.rules /usr/local/etc/suricata/rules/suricata.rules

# Vérifier que suricata.rules est dans installed_rules.yaml
grep -q "suricata\.rules" /usr/local/etc/suricata/installed_rules.yaml || \
  echo " - suricata.rules" >> /usr/local/etc/suricata/installed_rules.yaml

# Pas de rechargement ici : un seul redémarrage, le lundi à 5 h, par suricata-nightly-fix.sh
# (les rechargements à chaud cumulés ont épuisé la mémoire le 26 décembre 2026)
echo "suricata-update done: `date`"
