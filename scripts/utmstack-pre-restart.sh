#!/bin/bash
# utmstack-pre-restart.sh : redémarre le backend UTMStack sans rejeu du SOAR
# À lancer à la place de « docker service update --force utmstack_backend »
# Durée totale : environ 6 minutes
#
# Au redémarrage du backend, les alertes encore ouvertes qui correspondent à un flow SOAR
# sont rejouées. Seules ces alertes sont fermées : celles des autres règles restent ouvertes.
# Identifiants OpenSearch : /root/.os.curl (chmod 600), une ligne : user = "admin:<mot de passe>"
# 5000, 5001, 5002 : identifiants des flows SOAR du lab, à adapter.

PSQL="docker exec $(docker ps -q -f name=utmstack_postgres) psql -U postgres -d utmstack"

# 0. Noms des alertes qui déclenchent un flow SOAR (lus avant la désactivation des flows)
SOAR_NAMES_JSON=$($PSQL -t -A -c \
"SELECT rule_conditions::jsonb::text FROM utm_alert_response_rule WHERE id IN (5000, 5001, 5002);" 2>/dev/null \
| python3 -c "
import sys, json
names = set()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        for c in json.loads(line):
            if c.get('field') == 'name' and c.get('operator') == 'IS' and c.get('value'):
                names.add(c['value'])
    except Exception: pass
print(json.dumps(sorted(names)) if names else '')
" 2>/dev/null)
if [ -z "$SOAR_NAMES_JSON" ]; then
    echo "$(date) ERREUR : aucun nom d'alerte SOAR trouvé, arrêt sans rien modifier"
    exit 1
fi
echo "$(date) : Alertes SOAR concernées : $SOAR_NAMES_JSON"

echo "$(date) === utmstack-pre-restart.sh démarré ==="

# 1. Désactiver les flows SOAR
echo "$(date) : Désactivation des flows SOAR..."
$PSQL -c "UPDATE utm_alert_response_rule SET rule_active = false WHERE id IN (5000, 5001, 5002);"

# 2. Purger les exécutions SOAR en attente
echo "$(date) : Purge des exécutions en attente..."
$PSQL -c "
UPDATE utm_alert_response_rule_execution
SET execution_status = 'COMPLETED', command_result = 'cleared-pending'
WHERE execution_status = 'PENDING';"

# 3. Fermer les alertes ouvertes des flows SOAR
echo "$(date) : Fermeture des alertes SOAR ouvertes..."
docker exec -i $(docker ps -q -f name=utmstack_node1) curl -sk -K - \
  -X POST "https://localhost:9200/v11-alert-*/_update_by_query" \
  -H "Content-Type: application/json" \
  -d '{
    "query": {"bool": {"filter": [{"term": {"status": 2}}, {"terms": {"name.keyword": '"$SOAR_NAMES_JSON"'}}]}},
    "script": {
      "source": "ctx._source.status = 5; ctx._source.statusLabel = \"Completed\"; ctx._source.statusObservation = \"Pre-restart close\"",
      "lang": "painless"
    }
  }' < /root/.os.curl

echo ""
sleep 5

# 4. Redémarrer le backend
echo "$(date) : Redémarrage de utmstack_backend..."
docker service update --force utmstack_backend > /dev/null 2>&1
echo "$(date) : Attente de 5 minutes (vidage de la file)..."
sleep 300

# 5. Seconde fermeture : alertes arrivées pendant le redémarrage
echo "$(date) : Seconde fermeture..."
docker exec -i $(docker ps -q -f name=utmstack_node1) curl -sk -K - \
  -X POST "https://localhost:9200/v11-alert-*/_update_by_query" \
  -H "Content-Type: application/json" \
  -d '{
    "query": {"bool": {"filter": [{"term": {"status": 2}}, {"terms": {"name.keyword": '"$SOAR_NAMES_JSON"'}}]}},
    "script": {
      "source": "ctx._source.status = 5; ctx._source.statusLabel = \"Completed\"; ctx._source.statusObservation = \"Post-restart queue flush\"",
      "lang": "painless"
    }
  }' < /root/.os.curl

echo ""

# 6. Purger les exécutions créées pendant le redémarrage
echo "$(date) : Purge après redémarrage..."
$PSQL -c "
UPDATE utm_alert_response_rule_execution
SET execution_status = 'COMPLETED', command_result = 'cleared-pending'
WHERE execution_status = 'PENDING';"

# 7. Réactiver les flows SOAR
echo "$(date) : Réactivation des flows SOAR..."
$PSQL -c "UPDATE utm_alert_response_rule SET rule_active = true WHERE id IN (5000, 5001, 5002);"

# 8. Vérification
$PSQL -c "SELECT id, rule_name, rule_active FROM utm_alert_response_rule WHERE id IN (5000, 5001, 5002);"
$PSQL -c "SELECT COUNT(*) AS pending FROM utm_alert_response_rule_execution WHERE execution_status = 'PENDING';"

echo "$(date) === Terminé ==="
