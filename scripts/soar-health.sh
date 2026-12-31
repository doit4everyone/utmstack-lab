#!/bin/bash
# soar-health.sh : signale un SOAR qui ne réagit plus, alors que les services semblent actifs
# VM UTMStack : /usr/local/bin/soar-health.sh
# Cron : */5 * * * * root /usr/local/bin/soar-health.sh
#
# Trois pannes recherchées :
#   1. les exécutions échouent (agent déconnecté du canal de commande)
#   2. des alertes arrivent, mais le backend ne crée plus aucune exécution
#   3. plus aucun flow n'est actif (oubli après une maintenance)
# Une panne est signalée si elle dure plus de 10 minutes, puis rappelée toutes les
# 6 heures. Pour la panne 1, il faut un nouvel échec après ce délai : si l'agent s'est
# rétabli entre-temps, aucune alerte n'est envoyée.
# Le script ne modifie rien dans UTMStack.
#
# État sans envoi d'alerte : soar-health.sh --etat
# Identifiants OpenSearch : /root/.os.curl (chmod 600)

AGENT_SYSLOG_IP="<UTMSTACK_AGENT_IP>"  # agent UTMStack qui reçoit le syslog (ex. 10.100.1.16)
AGENT_SYSLOG_PORT=7014
SEUIL_ALERTES=5                        # panne 2 : alertes en 3 h sans aucune exécution
RAPPEL_MIN=360                         # rappel toutes les 6 heures
LOG="${LOG:-/var/log/soar-health.log}"
ETAT="${ETAT:-/var/lib/soar-health}"
DELAI=600                              # secondes avant de signaler une panne

T="utm_alert_response_rule_execution"
sql() {
    docker exec "$(docker ps -q -f name=utmstack_postgres | head -1)" \
        psql -U postgres -d utmstack -t -A -c "$1" 2>/dev/null
}
entier() { [[ "$1" =~ ^[0-9]+$ ]]; }

# Échecs des 6 dernières heures, sans exécution réussie depuis (heures en UTC en base)
ECHECS=$(sql "SELECT count(*) FROM $T WHERE execution_status = 'FAILED'
  AND execution_date > (NOW() AT TIME ZONE 'UTC') - INTERVAL '6 hours'
  AND execution_date > COALESCE((SELECT max(execution_date) FROM $T WHERE execution_status = 'EXECUTED'), 'epoch');")
# Heure (epoch) du dernier échec
DERNIER=$(sql "SELECT COALESCE(floor(EXTRACT(EPOCH FROM max(execution_date)))::bigint, 0) FROM $T WHERE execution_status = 'FAILED';")
EXECUTIONS=$(sql "SELECT count(*) FROM $T WHERE execution_date > (NOW() AT TIME ZONE 'UTC') - INTERVAL '3 hours';")
FLOWS=$(sql "SELECT count(*) FROM utm_alert_response_rule WHERE rule_active = true;")

# Noms des alertes qui déclenchent un flow actif
NOMS=$(sql "SELECT rule_conditions::jsonb::text FROM utm_alert_response_rule WHERE rule_active = true;" | python3 -c "
import sys, json
noms = set()
for ligne in sys.stdin:
    if ligne.strip():
        for c in json.loads(ligne):
            if c.get('field') == 'name' and c.get('operator') == 'IS' and c.get('value'):
                noms.add(c['value'])
print(json.dumps(sorted(noms)) if noms else '')" 2>/dev/null)

ALERTES="?"
if [ -n "$NOMS" ]; then
    ALERTES=$(docker exec -i "$(docker ps -q -f name=utmstack_node1 | head -1)" curl -sk -K - \
        -H 'Content-Type: application/json' 'https://localhost:9200/v11-alert-*/_count' \
        -d '{"query":{"bool":{"filter":[{"terms":{"name.keyword":'"$NOMS"'}},{"range":{"@timestamp":{"gte":"now-3h","lt":"now-10m"}}}]}}}' \
        < /root/.os.curl 2>/dev/null | python3 -c "import sys, json; print(json.load(sys.stdin)['count'])" 2>/dev/null)
    entier "$ALERTES" || ALERTES="?"
fi

# Décision
PANNE=""
if ! entier "$ECHECS" || ! entier "$EXECUTIONS" || ! entier "$FLOWS"; then
    PANNE="base UTMStack injoignable, etat du SOAR inconnu"
elif [ "$FLOWS" -eq 0 ]; then
    PANNE="aucun flow actif"
elif [ "$ECHECS" -gt 0 ]; then
    PANNE="$ECHECS execution(s) en echec en 6 heures, agent probablement deconnecte"
elif [ "$ALERTES" = "?" ]; then
    PANNE="OpenSearch injoignable, etat du SOAR inconnu"
elif [ "$ALERTES" -ge "$SEUIL_ALERTES" ] && [ "$EXECUTIONS" -eq 0 ]; then
    PANNE="$ALERTES alertes en 3 heures et aucune execution, backend probablement bloque"
fi

RESUME="flows=$FLOWS echecs_6h=$ECHECS executions_3h=$EXECUTIONS alertes_3h=$ALERTES"
if [ "$1" = "--etat" ]; then
    echo "$RESUME"
    echo "${PANNE:-OK}"
    entier "$DERNIER" && [ "$DERNIER" -gt 0 ] && echo "dernier echec : $(date -d "@$DERNIER" '+%d.%m.%Y %H:%M:%S')"
    exit 0
fi

mkdir -p "$ETAT"
if [ -z "$PANNE" ]; then
    [ -f "$ETAT/envoyee" ] && echo "$(date -Is) RETABLI : $RESUME" >> "$LOG"
    rm -f "$ETAT/vue" "$ETAT/envoyee"
    exit 0
fi

# Première détection : on note l'heure et on attend
if [ ! -f "$ETAT/vue" ]; then
    date +%s > "$ETAT/vue"
    echo "$(date -Is) DETECTEE : $PANNE ($RESUME)" >> "$LOG"
    exit 0
fi
LIMITE=$(( $(cat "$ETAT/vue") + DELAI ))
case "$PANNE" in
    *"en echec"*) [ "$DERNIER" -gt "$LIMITE" ] || exit 0 ;;
    *)            [ "$(date +%s)" -ge "$LIMITE" ] || exit 0 ;;
esac
# Déjà signalée il y a moins de 6 heures
[ -n "$(find "$ETAT/envoyee" -mmin -"$RAPPEL_MIN" 2>/dev/null)" ] && exit 0

if logger -n "$AGENT_SYSLOG_IP" -P "$AGENT_SYSLOG_PORT" -T -p local0.crit -t soar-health \
    "SOAR-HEALTH FAILURE - $PANNE"; then
    touch "$ETAT/envoyee"
    echo "$(date -Is) ALERTE : $PANNE ($RESUME)" >> "$LOG"
else
    echo "$(date -Is) ERREUR : alerte non envoyee : $PANNE" >> "$LOG"
fi
