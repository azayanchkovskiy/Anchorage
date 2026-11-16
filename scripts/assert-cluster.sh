#!/bin/sh
# Guard against a runner from the wrong cluster: every node must be named <site>-prod-k8s-*.
#   assert-cluster.sh <site>
set -eu
prefix="$1-prod-k8s-"
nodes="$(kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')"
bad="$(printf '%s\n' "$nodes" | grep -v "^${prefix}" || true)"
if [ -z "$nodes" ] || [ -n "$bad" ]; then
  echo "ERROR: runner is not in cluster $1-prod-k8s (nodes: $(printf '%s' "$nodes" | tr '\n' ' '))" >&2
  exit 1
fi
echo "cluster ok: $1-prod-k8s ($(printf '%s\n' "$nodes" | wc -l | tr -d ' ') nodes)"
