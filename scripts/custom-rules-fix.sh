#!/bin/sh
# custom-rules-fix.sh : restaure les règles Suricata locales depuis /conf
# OPNsense : /usr/local/bin/custom-rules-fix.sh, copie de référence /conf/custom-rules-fix.sh
#
# Appelé par modat-rule-update.sh et binaryedge-rule-update.sh après une mise à jour.
# Ne recharge plus Suricata : les règles sont prises en compte au prochain redémarrage
# (0 h 30 chaque nuit, et le lundi à 5 h), fait par suricata-nightly-fix.sh.
# Pour appliquer tout de suite un changement : sh /conf/suricata-nightly-fix.sh
cp /conf/custom.rules /usr/local/etc/suricata/opnsense.rules/custom.rules
