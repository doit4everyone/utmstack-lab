#!/bin/sh
# soc-watchdog.sh : relance Suricata, CrowdSec et son module de blocage s'ils sont arrêtés
# OPNsense : /conf/soc-watchdog.sh, lancé par cron toutes les 5 minutes
#
# Pause (maintenance) : touch /conf/soc-watchdog.off, puis rm pour reprendre.
# Les messages partent vers UTMStack par le canal syslog de CrowdSec, une fois
# par heure au plus et par service, pour ne pas inonder les alertes.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
LOG="/var/log/soc-watchdog.log"

[ -f /conf/soc-watchdog.off ] && exit 0

check() {
    # $1 : nom affiché, $2 : service, $3 et suivants : arguments de pgrep
    NAME=$1; SVC=$2; shift 2
    FLAG="/var/run/soc-watchdog.$NAME"
    if pgrep "$@" > /dev/null; then rm -f "$FLAG"; return; fi
    NOTIFY=1
    [ -n "$(find "$FLAG" -mmin -60 2>/dev/null)" ] && NOTIFY=0 || touch "$FLAG"
    echo "$(date) DOWN: $NAME, starting" >> "$LOG"
    [ $NOTIFY -eq 1 ] && logger -p local5.err -t crowdsec "SOC_WATCHDOG DOWN: $NAME"
    service "$SVC" onestart >> "$LOG" 2>&1
    sleep 5
    if pgrep "$@" > /dev/null; then
        echo "$(date) UP: $NAME restarted" >> "$LOG"
        [ $NOTIFY -eq 1 ] && logger -p local5.notice -t crowdsec "SOC_WATCHDOG UP: $NAME restarted"
    else
        echo "$(date) ERROR: $NAME still down" >> "$LOG"
        [ $NOTIFY -eq 1 ] && logger -p local5.err -t crowdsec "SOC_WATCHDOG ERROR: $NAME still down"
    fi
}

check crowdsec crowdsec -x crowdsec
check crowdsec-firewall-bouncer crowdsec_firewall -f crowdsec-firewall-bouncer
# Suricata n'est pas relancé pendant le redémarrage nocturne. Un verrou de plus
# de 40 minutes est abandonné (script de nuit interrompu) : il est ignoré.
LOCK="/var/run/suricata-nightly.lock"
[ -n "$(find "$LOCK" -mmin -40 2>/dev/null)" ] || check suricata suricata -x suricata
