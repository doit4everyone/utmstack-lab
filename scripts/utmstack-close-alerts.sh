#!/bin/bash
# utmstack-close-alerts.sh
# 1. Ferme les alertes gérées par le SOAR (dynamique) après 15 minutes
# 2. Purge les PENDING SOAR de plus de 3 minutes
# Cron : */5 * * * * root /usr/local/bin/utmstack-close-alerts.sh >> /var/log/utmstack-close-alerts.log 2>&1
#
# Identifiants OpenSearch : /root/.os.curl (chmod 600), une ligne : user = "admin:<mot de passe>"
#
# Les alertes NON gérées par le SOAR (PowerShell Empire, Brute Force, etc.)
# restent ouvertes pour investigation par l'analyste SOC.
# Lors de l'ajout d'un nouveau flow SOAR, ce script le prend en compte
# automatiquement : aucune modification requise.

PSQL="docker exec $(docker ps -q -f name=utmstack_postgres) psql -U postgres -d utmstack"

# -------------------------------------------------------
# 1. Fermeture des alertes gérées par le SOAR actif
# -------------------------------------------------------
ALERT_NAMES=$($PSQL -t -A -c \
"SELECT rule_conditions FROM utm_alert_response_rule WHERE rule_active = true;" 2>/dev/null \
| python3 -c "
import sys, json
names = set()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        conditions = json.loads(line)
        for c in conditions:
            if c.get('field') == 'name' and c.get('operator') == 'IS':
                names.add(c.get('value', ''))
    except: pass
for n in sorted(names):
    if n: print(n)
" 2>/dev/null)

if [ -n "$ALERT_NAMES" ]; then
    JSON_NAMES=$(echo "$ALERT_NAMES" | while read name; do
        echo "\"$name\""
    done | paste -sd ',' -)

    RESULT=$(docker exec -i $(docker ps -q -f name=utmstack_node1) curl -sk -K - \
      -X POST "https://localhost:9200/v11-alert-*/_update_by_query" \
      -H "Content-Type: application/json" \
      -d '{
        "query": {
          "bool": {
            "must": [
              {"term": {"status": 2}},
              {"terms": {"name.keyword": ['"$JSON_NAMES"']}},
              {"range": {"@timestamp": {"lt": "now-15m"}}}
            ]
          }
        },
        "script": {
          "source": "ctx._source.status = 5; ctx._source.statusLabel = \"Completed\"; ctx._source.statusObservation = \"Auto-closed : SOAR processed (CrowdSec ban)\"",
          "lang": "painless"
        }
      }' < /root/.os.curl 2>/dev/null)

    UPDATED=$(echo "$RESULT" | python3 -c "import sys,json; print(json.load(sys.stdin).get('updated',0))" 2>/dev/null)
    if [ "$UPDATED" != "0" ] && [ -n "$UPDATED" ]; then
        echo "$(date) ALERTS CLOSED: $UPDATED (types: $JSON_NAMES)"
    fi
fi

# -------------------------------------------------------
# 2. Purger les PENDING SOAR de plus de 3 minutes
# -------------------------------------------------------
$PSQL -c "
UPDATE utm_alert_response_rule_execution
SET execution_status = 'COMPLETED', command_result = 'cleared-pending'
WHERE execution_status = 'PENDING'
AND execution_date < NOW() - INTERVAL '3 minutes';" 2>/dev/null | grep -v "^UPDATE 0" | while read line; do
  echo "$(date) PENDING cleared: $line"
done
