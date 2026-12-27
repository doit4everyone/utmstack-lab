#!/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH
LOG="/var/log/soar_ban.log"
IP=$1
COUNTRY=$2
ASN=$3
EVENT_TIMESTAMP=$4
ORIGIN=$5
LAT=$6
LON=$7
ALERT_ID=$8

echo "$(date) START: IP=$IP COUNTRY=$COUNTRY ASN=$ASN TS=$EVENT_TIMESTAMP ORIGIN=$ORIGIN LAT=$LAT LON=$LON" >> "$LOG"

# Un argument qui n'est pas une adresse IP est refusé avant tout traitement
if ! echo "$IP" | grep -Eq '^([0-9]{1,3}[.]){3}[0-9]{1,3}$|^[0-9A-Fa-f]*:[0-9A-Fa-f:.]+$'; then
    echo "$(date) ERROR: '$IP' is not an IP address, ignored" >> "$LOG"
    echo "ERROR: not an IP address"
    exit 1
fi

[ -z "$COUNTRY" ] || [ "$COUNTRY" = "null" ] && COUNTRY="Unknown"
[ -z "$ASN" ] || [ "$ASN" = "null" ] && ASN="AS0"
# Coordonnées UTMStack de l'adresse (carte CrowdSec) : vides si absentes ou non numériques
echo "$LAT" | grep -Eq '^-?[0-9]+([.][0-9]+)?$' || LAT=""
echo "$LON" | grep -Eq '^-?[0-9]+([.][0-9]+)?$' || LON=""
# -------------------------------------------------------
# 0. Protection des adresses internes
# -------------------------------------------------------
# Toutes les plages privées (RFC 1918), le local et le lien local.
# Couvre aussi le VPN IKEv2 (10.2.8.0/24).
case "$IP" in
    10.*|127.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
        echo "$(date) SKIP: $IP is internal, not banning" >> "$LOG"
        echo "OK: $IP (internal)"
        exit 0
        ;;
esac

# -------------------------------------------------------
# 0a. Origine = adresse NAT du pare-feu (côté WAN)
# -------------------------------------------------------
# Une alerte Suricata levée sur la réponse d'un flux entrant
# (direction to_client) porte l'adresse WAN du pare-feu comme source :
# un scan entrant vers le port 80 devenait ainsi une fausse
# « connexion sortante » (constaté les 29 et 30 novembre 2026).
# Une vraie connexion sortante d'un poste est vue aussi côté LAN,
# avec la véritable adresse interne : elle reste traitée en 0b.
WAN_NAT_IP="192.168.1.203"
if [ "$ORIGIN" = "$WAN_NAT_IP" ]; then
    echo "$(date) SKIP: origin $ORIGIN is the firewall NAT address (reply to an inbound flow), $IP ignored" >> "$LOG"
    echo "OK: $IP (origin is the firewall NAT address, ignored)"
    exit 0
fi

# -------------------------------------------------------
# 0b. Connexion sortante : un poste interne vers une IP signalée
# -------------------------------------------------------
# Pas de ban automatique (risque de faux positif des listes de
# réputation sur un grand fournisseur, par exemple Microsoft).
# Message syslog SOAR_OUTBOUND, repris par une règle UTMStack
# dont l'alerte reste ouverte pour investigation du poste.
if [ -n "$ORIGIN" ] && [ "$ORIGIN" != "null" ] && [ "$ORIGIN" != "$IP" ]; then
    case "$ORIGIN" in
        10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
            echo "$(date) OUTBOUND: $ORIGIN -> $IP, not banned" >> "$LOG"
            logger -p local5.alert -t crowdsec \
              "SOAR_OUTBOUND {\"origin\":\"$ORIGIN\",\"ip\":\"$IP\",\"country\":\"$COUNTRY\",\"as\":\"$ASN\"}"
            echo "OK: $IP (outbound from $ORIGIN, not banned)"
            exit 0
            ;;
    esac
fi

# -------------------------------------------------------
# 0c. Adresse publique du lab (dynamique)
# -------------------------------------------------------
# Le client OpenVPN du deuxième site (portable) peut se présenter avec
# l'adresse publique du lab elle-même. Cette adresse est dynamique :
# elle est résolue à chaque exécution par le nom DynDNS du pare-feu.
# Les résolveurs publics sont interrogés directement : la liste de
# /etc/resolv.conf peut contenir un serveur muet ou un DNS interne qui
# ne connaît pas ce nom (constaté le 25 décembre 2026).
# Si aucun ne répond, la dernière adresse connue est utilisée.
SELF_FQDN="ms.lab.local"
SELF_DNS="9.9.9.9 1.1.1.1"
SELF_CACHE="/conf/soar_self_ip.txt"
SELF_IP=""
for DNS in $SELF_DNS; do
    SELF_IP=$(timeout 3 drill "@$DNS" "$SELF_FQDN" A 2>/dev/null | awk '$1 !~ /^;/ && $3 == "IN" && $4 == "A" {print $5; exit}')
    # Une réponse vide, mal formée ou privée n'est pas l'adresse publique
    echo "$SELF_IP" | grep -Eq '^([0-9]{1,3}[.]){3}[0-9]{1,3}$' || SELF_IP=""
    case "$SELF_IP" in
        10.*|127.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) SELF_IP="" ;;
    esac
    [ -n "$SELF_IP" ] && break
done
if [ -n "$SELF_IP" ]; then
    echo "$SELF_IP" > "$SELF_CACHE.$$" && mv "$SELF_CACHE.$$" "$SELF_CACHE"
else
    SELF_IP=$(cat "$SELF_CACHE" 2>/dev/null)
    echo "$(date) WARN: $SELF_FQDN not resolved, last known address used: ${SELF_IP:-none}" >> "$LOG"
fi
if [ -n "$SELF_IP" ] && [ "$IP" = "$SELF_IP" ]; then
    echo "$(date) SKIP: $IP is the lab public address ($SELF_FQDN), not banning" >> "$LOG"
    echo "OK: $IP (lab public address)"
    exit 0
fi

# -------------------------------------------------------
# 1. Détection de rejeu par l'horodatage de l'événement
# -------------------------------------------------------
# Les horodatages SOAR sont en UTC (suffixe Z) : TZ=UTC obligatoire
# Depuis UTMStack v11.4 (contrôle #2836), $(timestamp) est refusé dans les commandes
# (caractères jugés dangereux pour le shell) : les flows passent "-" à la place,
# et le contrôle de rejeu est sauté ; la déduplication sur 7 jours reste le filet de sécurité.
if [ -n "$EVENT_TIMESTAMP" ] && [ "$EVENT_TIMESTAMP" != "null" ] && [ "$EVENT_TIMESTAMP" != "-" ] && [ "$EVENT_TIMESTAMP" != '$(timestamp)' ]; then
    TS_CLEAN=$(echo "$EVENT_TIMESTAMP" | sed 's/\.[0-9]*//' | sed 's/+[0-9:]*//' | sed 's/Z$//' | tr 'T' ' ')
    EVENT_UNIX=$(TZ=UTC date -j -f "%Y-%m-%d %H:%M:%S" "$TS_CLEAN" "+%s" 2>/dev/null)
    NOW_UNIX=$(date +%s)
    if [ -n "$EVENT_UNIX" ] && [ "$EVENT_UNIX" -gt 0 ]; then
        AGE=$((NOW_UNIX - EVENT_UNIX))
        echo "$(date) TIMESTAMP: age=${AGE}s" >> "$LOG"
        if [ "$AGE" -gt 7200 ]; then
            echo "$(date) REPLAY: event is ${AGE}s old, skipping ban for $IP" >> "$LOG"
            echo "OK: $IP (replay)"
            exit 0
        fi
    else
        echo "$(date) TIMESTAMP: parse failed for '$EVENT_TIMESTAMP', skipping replay check" >> "$LOG"
    fi
fi

# -------------------------------------------------------
# 2. Mémoire des bans sur 7 jours : récidive
# Jusqu'au 9 décembre 2026, une adresse présente dans cette mémoire était ignorée
# pendant 7 jours, alors que son ban ne dure que 24 heures : un scanner revenu
# entre le 2e et le 7e jour n'était plus banni. Désormais, une adresse déjà bannie
# dans les 7 derniers jours est bannie à nouveau, pour 7 jours. Les exécutions en
# double d'une même alerte restent sans effet grâce au contrôle du ban actif (étape 3).
# -------------------------------------------------------
RECENT_BANS="/conf/soar_recent_bans.txt"

if [ -f "$RECENT_BANS" ]; then
    CUTOFF=$(date -v-168H +%s 2>/dev/null)
    if [ -z "$CUTOFF" ]; then
        CUTOFF=$(date -d '168 hours ago' +%s 2>/dev/null)
    fi
    if [ -n "$CUTOFF" ]; then
        awk -v cutoff="$CUTOFF" '$1 > cutoff' "$RECENT_BANS" > /tmp/bans_clean.txt
        mv /tmp/bans_clean.txt "$RECENT_BANS"
    fi
fi

DURATION="24h"
ACTION="BAN"
if grep -q " $IP$" "$RECENT_BANS" 2>/dev/null; then
    DURATION="168h"
    ACTION="BAN RECIDIVE"
fi

# -------------------------------------------------------
# 2a. Géolocalisation locale, seulement avant un vrai bannissement
# -------------------------------------------------------
# Coordonnées absentes (UTMStack v11.4 refuse de transmettre une longitude négative, contrôle #2836) :
# recherche dans la base GeoLite2-City de CrowdSec, sur OPNsense.
# Depuis le 25 décembre 2026, cette recherche vient après les contrôles d'exclusion :
# une adresse interne ou ignorée n'est plus géolocalisée pour rien.
GEO_DB="/var/db/crowdsec/data/GeoLite2-City.mmdb"
if { [ -z "$LAT" ] || [ -z "$LON" ]; } && [ -x /usr/local/bin/mmdblookup ] && [ -r "$GEO_DB" ]; then
    LAT=$(/usr/local/bin/mmdblookup --file "$GEO_DB" --ip "$IP" location latitude 2>/dev/null | awk '/<double>/{print $1}')
    LON=$(/usr/local/bin/mmdblookup --file "$GEO_DB" --ip "$IP" location longitude 2>/dev/null | awk '/<double>/{print $1}')
    echo "$LAT" | grep -Eq '^-?[0-9]+([.][0-9]+)?$' || LAT=""
    echo "$LON" | grep -Eq '^-?[0-9]+([.][0-9]+)?$' || LON=""
    echo "$(date) GEO: $IP -> lat=$LAT lon=$LON (GeoLite2-City local)" >> "$LOG"
fi

# -------------------------------------------------------
# 3. Bannissement CrowdSec
# -------------------------------------------------------
# Le ban n'est noté (mémoire des récidives, journal, UTMStack) que si CrowdSec l'accepte
if ! /usr/local/bin/cscli decisions list --ip "$IP" 2>/dev/null | grep -q "ban"; then
    if /usr/local/bin/cscli decisions add --ip "$IP" --duration "$DURATION" --reason utmstack; then
        echo "$(date +%s) $IP" >> "$RECENT_BANS"
        logger -p local5.alert -t crowdsec \
          "CROWDSEC_BAN {\"event_type\":\"ban\",\"ip\":\"$IP\",\"reason\":\"utmstack\",\"country\":\"$COUNTRY\",\"as\":\"$ASN\",\"lat\":\"$LAT\",\"lon\":\"$LON\",\"type\":\"ban\"}"
        echo "$(date) $ACTION: $IP ($COUNTRY / $ASN) durée $DURATION" >> "$LOG"
        echo "OK: $ACTION $IP ($COUNTRY / $ASN) $DURATION"
    else
        echo "$(date) ERROR: CrowdSec refused the ban of $IP" >> "$LOG"
        echo "ERROR: CrowdSec refused the ban of $IP"
    fi
else
    echo "$(date) SKIP: $IP already in CrowdSec" >> "$LOG"
    echo "OK: $IP (exists)"
fi

# -------------------------------------------------------
# 4. Fermeture de l'alerte par l'API UTMStack
# (ALERT_ID non exposé par le SOAR : section prête pour une version future)
# -------------------------------------------------------
if [ -n "$ALERT_ID" ] && [ "$ALERT_ID" != "null" ]; then
    TOKEN=$(cat /conf/utmstack_token.txt 2>/dev/null)
    if [ -n "$TOKEN" ]; then
        curl -sk -X POST "https://10.100.1.150/api/utm-alerts/status" \
          -H "Authorization: Bearer $TOKEN" \
          -H "Content-Type: application/json" \
          -d "{\"alertIds\":[\"$ALERT_ID\"],\"status\":5,\"statusObservation\":\"Auto-closed by SOAR after CrowdSec ban\"}" \
          >> "$LOG" 2>&1
        echo "$(date) ALERT CLOSED: $ALERT_ID" >> "$LOG"
    fi
fi

echo "$(date) END: completed for $IP" >> "$LOG"
