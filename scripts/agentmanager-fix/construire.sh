#!/bin/bash
# construire.sh : fabrique l'image corrigée d'agent-manager, sans rien déployer
# À lancer en root sur la VM UTMStack, dans le dossier qui contient Dockerfile et agent-stream.patch
set -euo pipefail
cd "$(dirname "$0")"
IMAGE="agent-manager-corrige:11.4.11"

ACTUELLE=$(docker service inspect utmstack_agentmanager -f '{{.Spec.TaskTemplate.ContainerSpec.Image}}')
echo "Image en service : $ACTUELLE"
case "$ACTUELLE" in
    agent-manager-corrige:*) echo "La version corrigée est déjà en service."; exit 1 ;;
    *11.4.11*) ;;
    *) echo "ARRÊT : le correctif est prévu pour la v11.4.11 seulement."; exit 1 ;;
esac

LIBRE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
DISQUE=$(df -Pm /var/lib/docker | awk 'NR==2 {print $4}')
echo "Mémoire disponible : ${LIBRE} Mo, disque libre : ${DISQUE} Mo"
if [ "$LIBRE" -lt 3000 ] || [ "$DISQUE" -lt 8000 ]; then
    echo "ARRÊT : il faut 3 Go de mémoire et 8 Go de disque libres."; exit 1
fi

# Référence de retour arrière, puis image de base prise sur le conteneur en service
[ -f image-origine.txt ] || echo "$ACTUELLE" > image-origine.txt
CONTENEUR=$(docker ps -q -f name=utmstack_agentmanager | head -1)
docker tag "$(docker inspect -f '{{.Image}}' "$CONTENEUR")" agent-manager-origine:local

docker build --progress=plain -t "$IMAGE" .
echo
echo "Image prête : $IMAGE (rien n'est encore déployé)"
