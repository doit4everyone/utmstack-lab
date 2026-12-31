#!/bin/sh
# suricata-nightly-fix.sh : corrections nocturnes des règles Suricata, puis un seul redémarrage
# OPNsense : /conf/suricata-nightly-fix.sh, lancé par cron à 0 h 30, et le lundi à 5 h
#
# Remplace suricata-drop-fix, ciarmy-drop-fix et custom-rules-fix, qui
# rechargeaient chacun Suricata (kill -USR2) à la même minute. Un rechargement
# à chaud garde l'ancien moteur pendant la construction du nouveau : la nuit du
# 26 décembre 2026, Suricata et CrowdSec ont été tués par manque de mémoire.
# Un redémarrage complet libère l'ancienne mémoire avant de charger les règles.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
RULES="/usr/local/etc/suricata/opnsense.rules"
INSTALLED="/usr/local/etc/suricata/installed_rules.yaml"
LOCK="/var/run/suricata-nightly.lock"
exec >> /var/log/suricata-nightly-fix.log 2>&1

echo "$(date) START"
touch "$LOCK"
trap 'rm -f "$LOCK"' EXIT

# La mise à jour des règles (minuit) doit être terminée : 20 minutes au plus
n=0
while pgrep -f rule-updater.py > /dev/null && [ "$n" -lt 20 ]; do
    sleep 60
    n=$((n + 1))
done
[ "$n" -gt 0 ] && echo "$(date) waited $n min for rule-updater"

# Règles NF : OPNsense les efface à minuit (fichiers absents de son dossier source).
# Elles sont remises ici, avant le redémarrage : remises après, elles ne sont pas chargées.
# Ne pas les copier dans rules/ : OPNsense y applique ses réglages et peut changer alert en drop.
for f in NF-Scanners NF-local NF-Suricata; do
    if [ -s "/conf/$f.rules" ]; then
        cp "/conf/$f.rules" "$RULES/$f.rules"
        grep -q "$f\.rules" "$INSTALLED" || echo " - $f.rules" >> "$INSTALLED"
    else
        echo "$(date) WARNING: /conf/$f.rules missing or empty"
    fi
done

# Règles locales restaurées, Spamhaus et CINS en blocage
cp /conf/custom.rules "$RULES/custom.rules"
sed -i '' 's/^alert/drop/' "$RULES/drop.rules"
sed -i '' 's/^alert ip/drop ip/' "$RULES/ciarmy.rules"

service suricata restart
sleep 120
if pgrep -x suricata > /dev/null; then
    echo "$(date) END: suricata running, $(swapinfo -k | tail -1)"
else
    echo "$(date) ERROR: suricata not running after restart"
fi
