#!/usr/bin/env bash
# Deploys EDEL.TRAUD.AI on the server: fetch, build, restart, health check.
#
#   sudo /opt/edeltraud/ai-check/deploy/update.sh          # latest main
#   sudo /opt/edeltraud/ai-check/deploy/update.sh 1a2b3c4  # a specific commit (rollback)
#
# Needs: git, docker compose, /opt/edeltraud/api.env (see deploy/README.md).
set -euo pipefail

cd "$(dirname "$0")/.."
REF="${1:-main}"
COMPOSE=(docker compose -f deploy/compose.yaml)
ENV_FILE=/opt/edeltraud/api.env

[ -r "$ENV_FILE" ] || { echo "missing $ENV_FILE (see deploy/README.md)"; exit 1; }
before="$(git rev-parse --short HEAD)"

git fetch --quiet origin
if git show-ref --verify --quiet "refs/remotes/origin/$REF"; then
  git checkout --quiet "$REF"
  git merge --quiet --ff-only "origin/$REF"
else
  git checkout --quiet --detach "$REF"
fi
after="$(git rev-parse --short HEAD)"
echo "deploying $after (was $before)"

# Build first, restart afterwards: a failed build leaves the running version untouched.
"${COMPOSE[@]}" build api targets
"${COMPOSE[@]}" --profile jobs --profile watch build jobs watch

# compose.yaml puts the API into the proxy's Docker network (alias "edeltraud-api"), so a
# recreate never drops it. PROXY_NETWORK in api.env names that network (default: proxy).
PROXY_NETWORK="$( (grep -E '^PROXY_NETWORK=' "$ENV_FILE" || true) | tail -1 | cut -d= -f2- | tr -d '"'"'"' ')"
export PROXY_NETWORK="${PROXY_NETWORK:-proxy}"
if ! docker network inspect "$PROXY_NETWORK" >/dev/null 2>&1; then
  echo "Docker network $PROXY_NETWORK missing (docker network ls; set PROXY_NETWORK in $ENV_FILE)"; exit 1
fi

# One-time switch from the old project name "deploy" (folder name) to "edeltraud": remove any
# container built from our images that belongs to another project; otherwise it keeps port 8787
# (and an old jobs worker would keep taking jobs). Identified by image name, not by folder label.
old_ids=""
for id in $(docker ps -aq); do
  info="$(docker inspect -f '{{.Config.Image}}|{{index .Config.Labels "com.docker.compose.project"}}|{{.Name}}' "$id" 2>/dev/null || true)"
  img="${info%%|*}"; rest="${info#*|}"; proj="${rest%%|*}"; name="${rest#*|}"
  case "$img" in
    edeltraud-api|edeltraud-worker)
      if [ "$proj" != "edeltraud" ]; then old_ids="$old_ids $id"; echo "removing old container ${name#/} (project: ${proj:-none})"; fi ;;
  esac
done
if [ -n "$old_ids" ]; then
  docker rm -f $old_ids >/dev/null
  docker network rm deploy_default deploy_egress >/dev/null 2>&1 || true
fi

# One-time cleanup: the old service "vuln" (PR #23) still holds port 8788, so "targets" stays at "Created".
docker rm -f edeltraud-vuln-1 >/dev/null 2>&1 || true

"${COMPOSE[@]}" up -d api targets   # targets: scanner test targets, see github.com/muka-dev/target.m-ko.de

if grep -Eq '^STRIPE_SECRET_KEY=.+' "$ENV_FILE" && grep -Eq '^STRIPE_WEBHOOK_SECRET=.+' "$ENV_FILE"; then
  "${COMPOSE[@]}" --profile jobs up -d jobs
fi

for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8787/health >/dev/null 2>&1; then
    echo "ok: $after is live (health check passed after ${i}s)"
    docker image prune -f >/dev/null
    exit 0
  fi
  sleep 1
done

echo "health check failed – last log lines:"
"${COMPOSE[@]}" logs --tail 50 api
echo "roll back with: $0 $before"
exit 1
